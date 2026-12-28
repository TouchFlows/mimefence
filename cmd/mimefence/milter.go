package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/TouchFlows/mimefence/internal/adapter/milter"
	"github.com/TouchFlows/mimefence/internal/policy"
	"github.com/TouchFlows/mimefence/internal/telemetry"
)

const milterUsage = "usage: mimefence milter [--config path] [--socket path] [--mode shadow|enforce|quarantine] [--scan-timeout duration] [--max-message-bytes n] [--max-connections n] [--audit-log path] [--audit-redact-recipients] [--metrics-addr addr] [--block-min-severity medium|high] [--block-rules ids] [--classifier off|onnx] [--model path] [--tokenizer path] [--threads n] [--timeout duration] [--total-timeout duration]"

func runMilter(ctx context.Context, args []string, stderr io.Writer) int {
	fs := flag.NewFlagSet("milter", flag.ContinueOnError)
	fs.SetOutput(stderr)
	scanF := addScanFlags(fs)
	socketFlag := fs.String("socket", "", "Unix socket path (default from config)")
	modeFlag := fs.String("mode", "", "milter mode: shadow, enforce or quarantine (default from config)")
	scanTimeoutFlag := fs.Duration("scan-timeout", 0, "whole-scan timeout per message (default from config)")
	maxMessageFlag := fs.Int("max-message-bytes", 0, "maximum buffered message bytes (0 uses the default from config)")
	maxConnectionsFlag := fs.Int("max-connections", 0, "maximum concurrent Milter connections (0 uses the default from config)")
	auditLogFlag := fs.String("audit-log", "", "path to audit log file (JSON lines; empty disables)")
	metricsAddrFlag := fs.String("metrics-addr", "", "HTTP listen address for /metrics (e.g. 127.0.0.1:9090; empty disables)")
	auditRedactFlag := fs.Bool("audit-redact-recipients", false, "hide recipient local parts in the audit log")
	blockMinSeverityFlag := fs.String("block-min-severity", "", "minimum finding severity that blocks mail: medium or high (default from config)")
	blockRulesFlag := fs.String("block-rules", "", "comma-separated rule IDs that block mail (empty allows all rules)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintln(stderr, milterUsage)
		return 2
	}
	set := make(map[string]bool)
	fs.Visit(func(fl *flag.Flag) { set[fl.Name] = true })

	cfg, err := loadConfig(*scanF.configPath)
	if err != nil {
		fmt.Fprintf(stderr, "mimefence: %v\n", err)
		return 2
	}
	if set["socket"] {
		cfg.Milter.Socket = *socketFlag
	}
	if set["mode"] {
		cfg.Milter.Mode = *modeFlag
	}
	if strings.TrimSpace(cfg.Milter.Socket) == "" {
		fmt.Fprintln(stderr, "mimefence: milter socket must not be empty")
		return 2
	}
	if cfg.Milter.Mode == "" {
		cfg.Milter.Mode = policy.ModeShadow
	}
	if !policy.ValidMode(cfg.Milter.Mode) {
		fmt.Fprintf(stderr, "mimefence: milter mode must be shadow, enforce or quarantine, got %q\n", cfg.Milter.Mode)
		return 2
	}
	opts, closer, err := resolveScanner(cfg, fs, scanF, true)
	if err != nil {
		fmt.Fprintf(stderr, "mimefence: %v\n", err)
		return 2
	}
	if closer != nil {
		defer func() { _ = closer.Close() }()
	}
	scanTimeout, err := time.ParseDuration(cfg.Milter.ScanTimeout)
	if err != nil {
		fmt.Fprintf(stderr, "mimefence: config: milter scan_timeout: %v\n", err)
		return 2
	}
	if set["scan-timeout"] {
		if *scanTimeoutFlag <= 0 {
			fmt.Fprintf(stderr, "mimefence: --scan-timeout must be > 0, got %s\n", *scanTimeoutFlag)
			return 2
		}
		scanTimeout = *scanTimeoutFlag
	}
	if scanTimeout <= 0 {
		fmt.Fprintf(stderr, "mimefence: config: milter scan_timeout must be > 0, got %s\n", cfg.Milter.ScanTimeout)
		return 2
	}
	if set["max-message-bytes"] {
		if *maxMessageFlag < 0 {
			fmt.Fprintf(stderr, "mimefence: --max-message-bytes must be >= 0, got %d\n", *maxMessageFlag)
			return 2
		}
		if *maxMessageFlag > 0 {
			cfg.Milter.MaxMessageBytes = *maxMessageFlag
		}
	}
	if set["max-connections"] {
		if *maxConnectionsFlag < 0 {
			fmt.Fprintf(stderr, "mimefence: --max-connections must be >= 0, got %d\n", *maxConnectionsFlag)
			return 2
		}
		if *maxConnectionsFlag > 0 {
			cfg.Milter.MaxConnections = *maxConnectionsFlag
		}
	}
	if set["audit-log"] {
		cfg.Milter.AuditLog = *auditLogFlag
	}
	if set["metrics-addr"] {
		cfg.Milter.MetricsAddr = *metricsAddrFlag
	}
	if set["audit-redact-recipients"] {
		cfg.Milter.AuditRedactRecipients = *auditRedactFlag
	}
	if set["block-min-severity"] {
		if *blockMinSeverityFlag != "medium" && *blockMinSeverityFlag != "high" {
			fmt.Fprintf(stderr, "mimefence: --block-min-severity must be medium or high, got %q\n", *blockMinSeverityFlag)
			return 2
		}
		cfg.Milter.BlockMinSeverity = *blockMinSeverityFlag
	}
	if set["block-rules"] {
		cfg.Milter.BlockRules = nil
		for _, id := range strings.Split(*blockRulesFlag, ",") {
			if id = strings.TrimSpace(id); id != "" {
				cfg.Milter.BlockRules = append(cfg.Milter.BlockRules, id)
			}
		}
	}
	if cfg.Milter.MaxMessageBytes <= 0 {
		fmt.Fprintf(stderr, "mimefence: config: milter max_message_bytes must be > 0, got %d\n", cfg.Milter.MaxMessageBytes)
		return 2
	}
	if cfg.Milter.MaxConnections <= 0 {
		fmt.Fprintf(stderr, "mimefence: config: milter max_connections must be > 0, got %d\n", cfg.Milter.MaxConnections)
		return 2
	}

	logger := log.New(stderr, "mimefence-milter: ", log.LstdFlags|log.LUTC)

	audit := &auditSink{}
	if err := audit.Set(cfg.Milter.AuditLog, cfg.Milter.AuditRedactRecipients, false); err != nil {
		fmt.Fprintf(stderr, "mimefence: audit log: %v\n", err)
		return 2
	}
	defer func() { _ = audit.Close() }()

	srv, err := milter.New(milter.Config{
		Socket: cfg.Milter.Socket,
		Mode:   cfg.Milter.Mode,
		RecipientPolicies: func() []policy.RecipientRule {
			out := make([]policy.RecipientRule, 0, len(cfg.Milter.RecipientPolicies))
			for _, p := range cfg.Milter.RecipientPolicies {
				out = append(out, policy.RecipientRule{Pattern: p.Match, Mode: p.Mode})
			}
			return out
		}(),
		ScanTimeout:      scanTimeout,
		MaxMessageBytes:  cfg.Milter.MaxMessageBytes,
		MaxConnections:   cfg.Milter.MaxConnections,
		BlockMinSeverity: cfg.Milter.BlockMinSeverity,
		BlockRules:       cfg.Milter.BlockRules,
		Scan:             milter.Scanner(opts),
		Ready: func() {
			if err := sdNotify("READY=1"); err != nil {
				logger.Printf("systemd notify: %v", err)
			}
		},
		Logf:     logger.Printf,
		AuditLog: audit.Log,
	})
	if err != nil {
		fmt.Fprintf(stderr, "mimefence: %v\n", err)
		return 2
	}

	// SIGHUP reopens the audit log (for rotation) and reloads the settings
	// that can change without dropping the socket or the classifier.
	current := cfg
	reloadConfig := func() (milter.Config, error) {
		if strings.TrimSpace(*scanF.configPath) == "" {
			return milter.Config{}, fmt.Errorf("--config is not set")
		}
		fresh, err := loadConfig(*scanF.configPath)
		if err != nil {
			return milter.Config{}, err
		}
		next := current
		if !set["mode"] {
			next.Milter.Mode = fresh.Milter.Mode
		}
		if !set["scan-timeout"] {
			next.Milter.ScanTimeout = fresh.Milter.ScanTimeout
		}
		if !set["max-message-bytes"] {
			next.Milter.MaxMessageBytes = fresh.Milter.MaxMessageBytes
		}
		if !set["max-connections"] {
			next.Milter.MaxConnections = fresh.Milter.MaxConnections
		}
		if !set["block-min-severity"] {
			next.Milter.BlockMinSeverity = fresh.Milter.BlockMinSeverity
		}
		if !set["block-rules"] {
			next.Milter.BlockRules = fresh.Milter.BlockRules
		}
		if !set["audit-log"] {
			next.Milter.AuditLog = fresh.Milter.AuditLog
		}
		if !set["audit-redact-recipients"] {
			next.Milter.AuditRedactRecipients = fresh.Milter.AuditRedactRecipients
		}
		if !set["metrics-addr"] {
			next.Milter.MetricsAddr = fresh.Milter.MetricsAddr
		}
		next.Milter.RecipientPolicies = fresh.Milter.RecipientPolicies
		timeout, err := time.ParseDuration(next.Milter.ScanTimeout)
		if err != nil || timeout <= 0 {
			return milter.Config{}, fmt.Errorf("milter scan_timeout must be > 0, got %q", next.Milter.ScanTimeout)
		}
		out := milter.Config{
			Mode:             next.Milter.Mode,
			ScanTimeout:      timeout,
			MaxMessageBytes:  next.Milter.MaxMessageBytes,
			MaxConnections:   next.Milter.MaxConnections,
			BlockMinSeverity: next.Milter.BlockMinSeverity,
			BlockRules:       next.Milter.BlockRules,
		}
		for _, p := range next.Milter.RecipientPolicies {
			out.RecipientPolicies = append(out.RecipientPolicies, policy.RecipientRule{Pattern: p.Match, Mode: p.Mode})
		}
		current = next
		return out, nil
	}
	metrics := newMetricsServer(srv, logger.Printf)
	defer metrics.Close()
	if err := metrics.Apply(cfg.Milter.MetricsAddr); err != nil {
		logger.Printf("metrics server: %v", err)
	} else if strings.TrimSpace(cfg.Milter.MetricsAddr) != "" {
		logger.Printf("serving metrics on %s/metrics", cfg.Milter.MetricsAddr)
	}

	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	defer signal.Stop(hup)
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case <-hup:
				next, err := reloadConfig()
				if err != nil {
					logger.Printf("reload config: %v", err)
					continue
				}
				if err := audit.Set(current.Milter.AuditLog, current.Milter.AuditRedactRecipients, true); err != nil {
					logger.Printf("reload audit log: %v", err)
				} else if strings.TrimSpace(current.Milter.AuditLog) != "" {
					logger.Printf("reloaded audit log %s", current.Milter.AuditLog)
				}
				if err := metrics.Apply(current.Milter.MetricsAddr); err != nil {
					logger.Printf("reload metrics: %v", err)
				}
				if err := srv.Update(next); err != nil {
					logger.Printf("reload config: %v", err)
				} else {
					logger.Printf("reloaded config from %s", *scanF.configPath)
				}
			}
		}
	}()
	logger.Printf("listening on %s (mode=%s)", cfg.Milter.Socket, cfg.Milter.Mode)
	if err := srv.Run(ctx); err != nil {
		fmt.Fprintf(stderr, "mimefence: milter: %v\n", err)
		return 2
	}
	logger.Printf("stopped")
	return 0
}

// auditSink is the Milter audit destination. SIGHUP can change its path and
// recipient redaction without replacing the callback held by the server.
// It is safe for concurrent use.
type auditSink struct {
	mu     sync.Mutex
	path   string
	redact bool
	file   *telemetry.FileLogger
}

// Set applies path and recipient redaction. An unchanged non-empty path with
// reopen true is reopened for rotation. A new path is opened before the old
// file is closed, so a failure keeps the previous destination and redaction.
func (s *auditSink) Set(path string, redact, reopen bool) error {
	path = strings.TrimSpace(path)
	s.mu.Lock()
	defer s.mu.Unlock()
	if path == "" {
		if s.file != nil {
			_ = s.file.Close()
		}
		s.file = nil
		s.path = ""
		s.redact = redact
		return nil
	}
	if path == s.path && s.file != nil && !reopen {
		s.redact = redact
		return nil
	}
	next, err := telemetry.OpenAuditFile(path)
	if err != nil {
		return err
	}
	old := s.file
	s.file = next
	s.path = path
	s.redact = redact
	if old != nil {
		_ = old.Close()
	}
	return nil
}

// Log writes one event, with recipients redacted when redaction is on.
func (s *auditSink) Log(e telemetry.AuditEvent) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.file == nil {
		return
	}
	if s.redact {
		e.Recipients = telemetry.RedactRecipients(e.Recipients)
	}
	s.file.Log(e)
}

// Close closes the current audit file.
func (s *auditSink) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.file == nil {
		return nil
	}
	err := s.file.Close()
	s.file = nil
	s.path = ""
	return err
}
