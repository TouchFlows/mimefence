package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log"
	"strings"
	"time"

	"github.com/TouchFlows/mimefence/internal/adapter/milter"
	"github.com/TouchFlows/mimefence/internal/policy"
	"github.com/TouchFlows/mimefence/internal/telemetry"
)

const milterUsage = "usage: mimefence milter [--config path] [--socket path] [--mode shadow|enforce|quarantine] [--scan-timeout duration] [--max-message-bytes n] [--max-connections n] [--audit-log path] [--block-min-severity medium|high] [--block-rules ids] [--classifier off|onnx] [--model path] [--tokenizer path] [--threads n] [--timeout duration] [--total-timeout duration]"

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
	auditPath := cfg.Milter.AuditLog
	if set["audit-log"] {
		auditPath = *auditLogFlag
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

	auditLog := func(telemetry.AuditEvent) {}
	var auditCloser io.Closer
	if strings.TrimSpace(auditPath) != "" {
		al, f, err := telemetry.OpenAuditLog(auditPath)
		if err != nil {
			fmt.Fprintf(stderr, "mimefence: audit log: %v\n", err)
			return 2
		}
		auditLog = al.Log
		auditCloser = f
	}
	if auditCloser != nil {
		defer func() { _ = auditCloser.Close() }()
	}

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
		Logf:             logger.Printf,
		AuditLog:         auditLog,
	})
	if err != nil {
		fmt.Fprintf(stderr, "mimefence: %v\n", err)
		return 2
	}
	logger.Printf("listening on %s (mode=%s)", cfg.Milter.Socket, cfg.Milter.Mode)
	if err := srv.Run(ctx); err != nil {
		fmt.Fprintf(stderr, "mimefence: milter: %v\n", err)
		return 2
	}
	logger.Printf("stopped")
	return 0
}
