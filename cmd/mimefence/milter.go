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
	"github.com/TouchFlows/mimefence/internal/trap"
)

const milterUsage = "usage: mimefence milter [--config path] [--socket path] [--mode shadow|enforce|quarantine] [--deep-documents] [--scan-timeout duration] [--max-message-bytes n] [--max-connections n] [--connection-timeout duration] [--unavailable-action continue|tempfail] [--audit-log path] [--audit-redact-recipients] [--metrics-addr addr] [--block-min-severity medium|high] [--block-rules ids] [--classifier off|onnx] [--model path] [--tokenizer path] [--threads n] [--timeout duration] [--total-timeout duration]"

func parseConnectionTimeouts(readRaw, idleRaw, writeRaw string) (time.Duration, time.Duration, time.Duration, error) {
	readTimeout, err := time.ParseDuration(readRaw)
	if err != nil {
		return 0, 0, 0, fmt.Errorf("milter read_timeout: %w", err)
	}
	if readTimeout <= 0 {
		return 0, 0, 0, fmt.Errorf("milter read_timeout must be > 0, got %s", readRaw)
	}
	idleTimeout, err := time.ParseDuration(idleRaw)
	if err != nil {
		return 0, 0, 0, fmt.Errorf("milter idle_timeout: %w", err)
	}
	if idleTimeout <= 0 {
		return 0, 0, 0, fmt.Errorf("milter idle_timeout must be > 0, got %s", idleRaw)
	}
	writeTimeout, err := time.ParseDuration(writeRaw)
	if err != nil {
		return 0, 0, 0, fmt.Errorf("milter write_timeout: %w", err)
	}
	if writeTimeout <= 0 {
		return 0, 0, 0, fmt.Errorf("milter write_timeout must be > 0, got %s", writeRaw)
	}
	return readTimeout, idleTimeout, writeTimeout, nil
}

func runMilter(ctx context.Context, args []string, stderr io.Writer) int {
	fs := flag.NewFlagSet("milter", flag.ContinueOnError)
	fs.SetOutput(stderr)
	scanF := addScanFlags(fs)
	socketFlag := fs.String("socket", "", "Unix socket path (default from config)")
	modeFlag := fs.String("mode", "", "milter mode: shadow, enforce or quarantine (default from config)")
	deepDocumentsFlag := fs.Bool("deep-documents", false, "scan deeper document layers in attachments (default from config)")
	scanTimeoutFlag := fs.Duration("scan-timeout", 0, "whole-scan timeout per message (default from config)")
	maxMessageFlag := fs.Int("max-message-bytes", 0, "maximum buffered message bytes (0 uses the default from config)")
	maxConnectionsFlag := fs.Int("max-connections", 0, "maximum concurrent Milter connections (0 uses the default from config)")
	connectionTimeoutFlag := fs.Duration("connection-timeout", 0, "idle read/write timeout for a Milter connection (default from config)")
	unavailableActionFlag := fs.String("unavailable-action", "", "action when a scan is unavailable: continue or tempfail (default from config)")
	auditLogFlag := fs.String("audit-log", "", "path to audit log file (JSON lines; empty disables)")
	metricsAddrFlag := fs.String("metrics-addr", "", "HTTP listen address for /metrics (e.g. 127.0.0.1:9090; empty disables)")
	auditRedactFlag := fs.Bool("audit-redact-recipients", false, "hide recipient local parts in the audit log")
	blockMinSeverityFlag := fs.String("block-min-severity", "", "minimum finding severity that blocks mail or marks it for quarantine: medium or high (default from config)")
	blockRulesFlag := fs.String("block-rules", "", "comma-separated rule IDs that block mail or mark it for quarantine (empty allows all rules)")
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
	for _, warning := range cfg.Warnings {
		fmt.Fprintf(stderr, "mimefence: config: %s\n", warning)
	}
	if set["socket"] {
		cfg.Milter.Socket = *socketFlag
	}
	if set["mode"] {
		cfg.Milter.Mode = *modeFlag
	}
	if set["deep-documents"] {
		cfg.Milter.DeepDocuments = *deepDocumentsFlag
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
	resolved, err := resolveScanner(cfg, fs, scanF, true)
	if err != nil {
		fmt.Fprintf(stderr, "mimefence: %v\n", err)
		return 2
	}
	opts := resolved.opts
	activeClassifier := resolved.classifier
	activeThresholds := opts.Thresholds
	gen := newClassifierGeneration(activeClassifier, resolved.closer, resolved.model)
	scans := newReloadableScanner(documentScanFunc(cfg, opts), gen)
	defer func() { _ = scans.Close() }()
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
	readTimeout, idleTimeout, writeTimeout, err := parseConnectionTimeouts(cfg.Milter.ReadTimeout, cfg.Milter.IdleTimeout, cfg.Milter.WriteTimeout)
	if err != nil {
		fmt.Fprintf(stderr, "mimefence: config: %v\n", err)
		return 2
	}
	if set["unavailable-action"] {
		if *unavailableActionFlag != policy.UnavailableContinue && *unavailableActionFlag != policy.UnavailableTempfail {
			fmt.Fprintf(stderr, "mimefence: --unavailable-action must be continue or tempfail, got %q\n", *unavailableActionFlag)
			return 2
		}
		cfg.Milter.UnavailableAction = *unavailableActionFlag
	}
	if cfg.Milter.UnavailableAction == "" {
		cfg.Milter.UnavailableAction = policy.UnavailableContinue
	}
	if !policy.ValidUnavailableAction(cfg.Milter.UnavailableAction) {
		fmt.Fprintf(stderr, "mimefence: config: milter unavailable_action must be continue or tempfail, got %q\n", cfg.Milter.UnavailableAction)
		return 2
	}
	connectionTimeout, err := time.ParseDuration(cfg.Milter.ConnectionTimeout)
	if err != nil {
		fmt.Fprintf(stderr, "mimefence: config: milter connection_timeout: %v\n", err)
		return 2
	}
	if set["connection-timeout"] {
		if *connectionTimeoutFlag <= 0 {
			fmt.Fprintf(stderr, "mimefence: --connection-timeout must be > 0, got %s\n", *connectionTimeoutFlag)
			return 2
		}
		connectionTimeout = *connectionTimeoutFlag
	}
	if connectionTimeout <= 0 {
		fmt.Fprintf(stderr, "mimefence: config: milter connection_timeout must be > 0, got %s\n", cfg.Milter.ConnectionTimeout)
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
		warnRuleIDProblems(stderr, "--block-rules", cfg.Milter.BlockRules)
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

	shadows := &reloadableShadow{}
	trapMetrics := trap.NewMetrics()
	initialShadow, err := newTrapShadow(cfg, activeClassifier, activeThresholds, trapMetrics, audit.Log)
	if err != nil {
		fmt.Fprintf(stderr, "mimefence: trap: %v\n", err)
		return 2
	}
	if err := shadows.Replace(initialShadow); err != nil {
		fmt.Fprintf(stderr, "mimefence: trap: %v\n", err)
		return 2
	}
	defer shadows.Close()

	srv, err := milter.New(milter.Config{
		Socket: cfg.Milter.Socket,
		Mode:   cfg.Milter.Mode,
		RecipientPolicies: func() []policy.RecipientRule {
			out := make([]policy.RecipientRule, 0, len(cfg.Milter.RecipientPolicies))
			for _, p := range cfg.Milter.RecipientPolicies {
				out = append(out, policy.RecipientRule{Pattern: p.Match, Mode: p.Mode, BlockMinSeverity: p.BlockMinSeverity, BlockRules: append([]string(nil), p.BlockRules...)})
			}
			return out
		}(),
		ScanTimeout:       scanTimeout,
		ReadTimeout:       readTimeout,
		IdleTimeout:       idleTimeout,
		WriteTimeout:      writeTimeout,
		MaxMessageBytes:   cfg.Milter.MaxMessageBytes,
		MaxConnections:    cfg.Milter.MaxConnections,
		ConnectionTimeout: connectionTimeout,
		UnavailableAction: cfg.Milter.UnavailableAction,
		BlockMinSeverity:  cfg.Milter.BlockMinSeverity,
		BlockRules:        cfg.Milter.BlockRules,
		Scan:              scans.Scan,
		Ready: func() {
			if err := sdNotify("READY=1"); err != nil {
				logger.Printf("systemd notify: %v", err)
			}
		},
		Logf:     logger.Printf,
		AuditLog: audit.Log,
		PostScan: func(ev milter.PostScanEvent) {
			shadows.Enqueue(ev.QueueID, ev.Raw, ev.Verdict)
		},
	})
	if err != nil {
		fmt.Fprintf(stderr, "mimefence: %v\n", err)
		return 2
	}

	// SIGHUP reopens the audit log (for rotation), reloads Milter settings and
	// rebuilds the classifier so a changed model, tokenizer, thresholds or
	// timeout takes effect without dropping the socket.
	current := cfg
	reload := func() {
		if strings.TrimSpace(*scanF.configPath) == "" {
			logger.Printf("reload config: --config is not set")
			return
		}
		fresh, err := loadConfig(*scanF.configPath)
		if err != nil {
			logger.Printf("reload config: %v", err)
			return
		}
		for _, warning := range fresh.Warnings {
			logger.Printf("reload config: %s", warning)
		}
		next := current
		if !set["mode"] {
			next.Milter.Mode = fresh.Milter.Mode
		}
		if !set["deep-documents"] {
			next.Milter.DeepDocuments = fresh.Milter.DeepDocuments
		}
		fresh.Milter.DeepDocuments = next.Milter.DeepDocuments
		if !set["scan-timeout"] {
			next.Milter.ScanTimeout = fresh.Milter.ScanTimeout
		}
		next.Milter.ReadTimeout = fresh.Milter.ReadTimeout
		next.Milter.IdleTimeout = fresh.Milter.IdleTimeout
		next.Milter.WriteTimeout = fresh.Milter.WriteTimeout
		if !set["max-message-bytes"] {
			next.Milter.MaxMessageBytes = fresh.Milter.MaxMessageBytes
		}
		if !set["max-connections"] {
			next.Milter.MaxConnections = fresh.Milter.MaxConnections
		}
		if !set["connection-timeout"] {
			next.Milter.ConnectionTimeout = fresh.Milter.ConnectionTimeout
		}
		if !set["unavailable-action"] {
			next.Milter.UnavailableAction = fresh.Milter.UnavailableAction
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
			logger.Printf("reload config: milter scan_timeout must be > 0, got %q", next.Milter.ScanTimeout)
		} else if readTimeout, idleTimeout, writeTimeout, err := parseConnectionTimeouts(next.Milter.ReadTimeout, next.Milter.IdleTimeout, next.Milter.WriteTimeout); err != nil {
			logger.Printf("reload config: %v", err)
		} else if connTimeout, err := time.ParseDuration(next.Milter.ConnectionTimeout); err != nil || connTimeout <= 0 {
			logger.Printf("reload config: milter connection_timeout must be > 0, got %q", next.Milter.ConnectionTimeout)
		} else {
			out := milter.Config{
				Mode:              next.Milter.Mode,
				ScanTimeout:       timeout,
				ReadTimeout:       readTimeout,
				IdleTimeout:       idleTimeout,
				WriteTimeout:      writeTimeout,
				MaxMessageBytes:   next.Milter.MaxMessageBytes,
				MaxConnections:    next.Milter.MaxConnections,
				ConnectionTimeout: connTimeout,
				UnavailableAction: next.Milter.UnavailableAction,
				BlockMinSeverity:  next.Milter.BlockMinSeverity,
				BlockRules:        next.Milter.BlockRules,
			}
			for _, p := range next.Milter.RecipientPolicies {
				out.RecipientPolicies = append(out.RecipientPolicies, policy.RecipientRule{Pattern: p.Match, Mode: p.Mode, BlockMinSeverity: p.BlockMinSeverity, BlockRules: append([]string(nil), p.BlockRules...)})
			}
			if err := srv.Update(out); err != nil {
				logger.Printf("reload config: %v", err)
			} else {
				current = next
				logger.Printf("reloaded config from %s", *scanF.configPath)
			}
		}
		newCl, classifierSwapped, err := reloadClassifier(scans, fresh, fs, scanF)
		if err != nil {
			if classifierSwapped {
				logger.Printf("reload classifier: close old classifier: %v", err)
			} else {
				logger.Printf("reload classifier: %v", err)
			}
		} else {
			logger.Printf("reloaded classifier from %s", *scanF.configPath)
		}
		activeClassifier, activeThresholds = classifierAfterReload(activeClassifier, activeThresholds, newCl, classifierSwapped, fresh.Classifier.Thresholds)
		if swapped, err := reloadTrapShadow(shadows, fresh, activeClassifier, activeThresholds, trapMetrics, audit.Log); err != nil {
			if swapped {
				logger.Printf("reload trap: close old shadow worker: %v", err)
			} else {
				logger.Printf("reload trap: %v", err)
			}
		} else {
			logger.Printf("reloaded trap from %s", *scanF.configPath)
		}
	}
	metrics := newMetricsServer(srv, trapMetrics, logger.Printf)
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
				reload()
				if err := audit.Set(current.Milter.AuditLog, current.Milter.AuditRedactRecipients, true); err != nil {
					logger.Printf("reload audit log: %v", err)
				} else if strings.TrimSpace(current.Milter.AuditLog) != "" {
					logger.Printf("reloaded audit log %s", current.Milter.AuditLog)
				}
				if err := metrics.Apply(current.Milter.MetricsAddr); err != nil {
					logger.Printf("reload metrics: %v", err)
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
