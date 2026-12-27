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
)

const milterUsage = "usage: mimefence milter [--config path] [--socket path] [--mode shadow] [--scan-timeout duration] [--classifier off|onnx] [--model path] [--tokenizer path] [--threads n] [--timeout duration] [--total-timeout duration]"

func runMilter(ctx context.Context, args []string, stderr io.Writer) int {
	fs := flag.NewFlagSet("milter", flag.ContinueOnError)
	fs.SetOutput(stderr)
	scanF := addScanFlags(fs)
	socketFlag := fs.String("socket", "", "Unix socket path (default from config)")
	modeFlag := fs.String("mode", "", "milter mode: shadow (default from config)")
	scanTimeoutFlag := fs.Duration("scan-timeout", 0, "whole-scan timeout per message (default from config)")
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
		fmt.Fprintf(stderr, "mimefence: milter mode must be shadow, got %q\n", cfg.Milter.Mode)
		return 2
	}
	opts, closer, err := resolveScanner(cfg, fs, scanF)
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

	logger := log.New(stderr, "mimefence-milter: ", log.LstdFlags|log.LUTC)
	srv, err := milter.New(milter.Config{
		Socket:      cfg.Milter.Socket,
		Mode:        cfg.Milter.Mode,
		ScanTimeout: scanTimeout,
		Scan:        milter.Scanner(opts),
		Logf:        logger.Printf,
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
