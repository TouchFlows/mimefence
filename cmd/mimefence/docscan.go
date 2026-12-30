package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/TouchFlows/mimefence/internal/classifier"
	"github.com/TouchFlows/mimefence/internal/config"
	"github.com/TouchFlows/mimefence/internal/document"
	"github.com/TouchFlows/mimefence/internal/inspect"
	"github.com/TouchFlows/mimefence/internal/trap"
	"github.com/TouchFlows/mimefence/internal/verdict"
)

func runDocscan(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("docscan", flag.ContinueOnError)
	fs.SetOutput(stderr)
	scanF := addScanFlags(fs)
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(stderr, usage)
		return 2
	}
	cfg, err := loadConfig(*scanF.configPath)
	if err != nil {
		fmt.Fprintf(stderr, "mimefence: %v\n", err)
		return 2
	}
	resolved, err := resolveScanner(cfg, fs, scanF)
	if err != nil {
		fmt.Fprintf(stderr, "mimefence: %v\n", err)
		return 2
	}
	if resolved.closer != nil {
		defer func() { _ = resolved.closer.Close() }()
	}
	if cfg.Trap.Mode == trap.ModeShadow && resolved.classifier == nil {
		fmt.Fprintln(stderr, "mimefence: trap shadow requires the Fortress-XS classifier (classifier backend onnx)")
		return 2
	}

	path := fs.Arg(0)
	data, err := os.ReadFile(path)
	if err != nil {
		fmt.Fprintf(stderr, "mimefence: %v\n", err)
		return 2
	}
	timeout, err := time.ParseDuration(cfg.Document.ScanTimeout)
	if err != nil || timeout <= 0 {
		fmt.Fprintf(stderr, "mimefence: config: document scan_timeout must be > 0, got %q\n", cfg.Document.ScanTimeout)
		return 2
	}
	scanCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	v, input := scanDocWithLimits(scanCtx, filepath.Base(path), data, resolved.opts, documentLimits(cfg.Document))
	if cfg.Trap.Mode == trap.ModeShadow {
		v = applyDocTrap(ctx, cfg, resolved.classifier, resolved.opts.Thresholds, v, input)
	}
	enc := json.NewEncoder(stdout)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		fmt.Fprintf(stderr, "mimefence: write verdict: %v\n", err)
		return 2
	}
	return 0
}

// scanDocWithLimits extracts and scans one document under a deadline and also
// returns the classifier input for a shadow trap probe.
func scanDocWithLimits(ctx context.Context, name string, data []byte, opts inspect.Options, lim document.Limits) (verdict.Verdict, string) {
	type result struct {
		v     verdict.Verdict
		input string
	}
	ch := make(chan result, 1)
	go func() {
		ex, err := document.ExtractWithLimits(name, data, lim)
		if err != nil {
			ch <- result{v: verdict.Unavailable()}
			return
		}
		v := inspect.ScanExtraction(ctx, ex, opts)
		ch <- result{v: v, input: ex.ClassifierInput}
	}()
	select {
	case r := <-ch:
		return r.v, r.input
	case <-ctx.Done():
		return verdict.Unavailable(), ""
	}
}

// applyDocTrap runs the shadow-only trap for a standalone document scan. It
// only attaches an observational summary and never changes status, findings or
// scores.
func applyDocTrap(ctx context.Context, cfg config.Config, cl classifier.Classifier, thresholds map[string]float64, v verdict.Verdict, input string) verdict.Verdict {
	if cfg.Trap.Mode != trap.ModeShadow || cl == nil {
		return v
	}
	opts := trapOptionsFromConfig(cfg, thresholds)
	if _, ok := trap.InBand(v, opts); !ok {
		return v
	}
	timeout, err := trapTimeoutFromConfig(cfg)
	if err != nil {
		return v
	}
	tctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	res, err := trap.Evaluate(tctx, cl, input, v.Classifier.Scores, opts)
	summary := &verdict.TrapSummary{Mode: trap.ModeShadow}
	if err != nil {
		summary.Status = trap.StatusForError(err)
	} else {
		summary.Status = res.Status
		summary.Score = res.Score
		summary.Signals = res.Signals
		summary.WouldFlag = res.WouldFlag
		summary.WouldSeverity = res.WouldSeverity
	}
	v.Trap = summary
	return v
}
