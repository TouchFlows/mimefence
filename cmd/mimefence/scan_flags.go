package main

import (
	"flag"
	"fmt"
	"io"
	"time"

	"github.com/TouchFlows/mimefence/internal/classifier"
	"github.com/TouchFlows/mimefence/internal/config"
	"github.com/TouchFlows/mimefence/internal/inspect"
	"github.com/TouchFlows/mimefence/internal/policy"
)

type scanFlags struct {
	configPath   *string
	backend      *string
	model        *string
	tokenizer    *string
	threads      *int
	timeout      *time.Duration
	totalTimeout *time.Duration
}

func addScanFlags(fs *flag.FlagSet) *scanFlags {
	return &scanFlags{
		configPath:   fs.String("config", "", "path to JSON config file"),
		backend:      fs.String("classifier", "", "classifier backend: off or onnx (default from config)"),
		model:        fs.String("model", "", "path to ONNX model (default from config)"),
		tokenizer:    fs.String("tokenizer", "", "path to HuggingFace tokenizer.json (default from config)"),
		threads:      fs.Int("threads", 0, "ONNX Runtime thread count (default from config; 0 uses runtime default)"),
		timeout:      fs.Duration("timeout", 0, "per-chunk classifier timeout (default from config)"),
		totalTimeout: fs.Duration("total-timeout", 0, "total classifier timeout per scan (default from config)"),
	}
}

func loadConfig(path string) (config.Config, error) {
	if path == "" {
		return config.Default(), nil
	}
	cfg, err := config.Load(path)
	if err != nil {
		return config.Config{}, fmt.Errorf("config: %w", err)
	}
	return cfg, nil
}

func warnRuleIDProblems(w io.Writer, source string, ruleIDs []string) {
	for _, warning := range policy.RuleIDWarnings(ruleIDs) {
		fmt.Fprintf(w, "mimefence: %s: %s\n", source, warning)
	}
}

type resolvedScanner struct {
	opts       inspect.Options
	classifier classifier.Classifier
	closer     io.Closer
	model      string
}

func resolveScanner(cfg config.Config, fs *flag.FlagSet, f *scanFlags, strict ...bool) (resolvedScanner, error) {
	requireClassifier := len(strict) > 0 && strict[0]
	set := make(map[string]bool)
	fs.Visit(func(fl *flag.Flag) { set[fl.Name] = true })

	backend := cfg.Classifier.Backend
	if *f.backend != "" {
		backend = *f.backend
	}
	model := cfg.Classifier.Model
	if *f.model != "" {
		model = *f.model
	}
	tokenizer := cfg.Classifier.Tokenizer
	if *f.tokenizer != "" {
		tokenizer = *f.tokenizer
	}
	timeout, err := time.ParseDuration(cfg.Classifier.Timeout)
	if err != nil {
		return resolvedScanner{}, fmt.Errorf("config: classifier timeout: %w", err)
	}
	if set["timeout"] {
		if *f.timeout <= 0 {
			return resolvedScanner{}, fmt.Errorf("--timeout must be > 0, got %s", *f.timeout)
		}
		timeout = *f.timeout
	}
	totalTimeout, err := time.ParseDuration(cfg.Classifier.TotalTimeout)
	if err != nil {
		return resolvedScanner{}, fmt.Errorf("config: classifier total_timeout: %w", err)
	}
	if set["total-timeout"] {
		if *f.totalTimeout <= 0 {
			return resolvedScanner{}, fmt.Errorf("--total-timeout must be > 0, got %s", *f.totalTimeout)
		}
		totalTimeout = *f.totalTimeout
	}
	threads := cfg.Classifier.Threads
	if set["threads"] {
		if *f.threads < 0 {
			return resolvedScanner{}, fmt.Errorf("--threads must be >= 0, got %d", *f.threads)
		}
		threads = *f.threads
	}

	cl, closer, err := newClassifier(backend, model, tokenizer, threads, timeout, totalTimeout, requireClassifier)
	if err != nil {
		return resolvedScanner{}, err
	}
	return resolvedScanner{
		opts:       inspect.Options{Thresholds: cfg.Classifier.Thresholds, Classifier: cl},
		classifier: cl,
		closer:     closer,
		model:      model,
	}, nil
}
