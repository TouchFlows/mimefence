// Command mimefence scans one .eml file and prints a structured verdict.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/TouchFlows/mimefence/internal/classifier"
	"github.com/TouchFlows/mimefence/internal/classifier/onnx"
	"github.com/TouchFlows/mimefence/internal/config"
	"github.com/TouchFlows/mimefence/internal/inspect"
	"github.com/TouchFlows/mimefence/internal/message"
)

const usage = "usage: mimefence scan [--config path] [--classifier off|onnx] [--model path] [--tokenizer path] [--threads n] [--timeout duration] [--total-timeout duration] <file.eml>"

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

// run cancels the scan on OS shutdown signals, so termination is requested
// before Close runs.
func run(args []string, stdout, stderr io.Writer) int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return runContext(ctx, args, stdout, stderr)
}

func runContext(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) < 1 || args[0] != "scan" {
		fmt.Fprintln(stderr, usage)
		return 2
	}
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fs.SetOutput(stderr)
	configPath := fs.String("config", "", "path to JSON config file")
	backendFlag := fs.String("classifier", "", "classifier backend: off or onnx (default from config)")
	modelPath := fs.String("model", "", "path to ONNX model (default from config)")
	tokenizerPath := fs.String("tokenizer", "", "path to HuggingFace tokenizer.json (default from config)")
	timeoutFlag := fs.Duration("timeout", 0, "per-chunk classifier timeout (default from config)")
	totalTimeoutFlag := fs.Duration("total-timeout", 0, "total classifier timeout per scan (default from config)")
	threadsFlag := fs.Int("threads", 0, "ONNX Runtime thread count (default from config; 0 uses runtime default)")
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(stderr, usage)
		return 2
	}
	set := make(map[string]bool)
	fs.Visit(func(f *flag.Flag) { set[f.Name] = true })

	cfg := config.Default()
	if *configPath != "" {
		var err error
		cfg, err = config.Load(*configPath)
		if err != nil {
			fmt.Fprintf(stderr, "mimefence: config: %v\n", err)
			return 2
		}
	}
	backend := cfg.Classifier.Backend
	if *backendFlag != "" {
		backend = *backendFlag
	}
	model := cfg.Classifier.Model
	if *modelPath != "" {
		model = *modelPath
	}
	tokenizer := cfg.Classifier.Tokenizer
	if *tokenizerPath != "" {
		tokenizer = *tokenizerPath
	}
	timeout, err := time.ParseDuration(cfg.Classifier.Timeout)
	if err != nil {
		fmt.Fprintf(stderr, "mimefence: config: classifier timeout: %v\n", err)
		return 2
	}
	if set["timeout"] {
		if *timeoutFlag <= 0 {
			fmt.Fprintf(stderr, "mimefence: --timeout must be > 0, got %s\n", *timeoutFlag)
			return 2
		}
		timeout = *timeoutFlag
	}
	totalTimeout, err := time.ParseDuration(cfg.Classifier.TotalTimeout)
	if err != nil {
		fmt.Fprintf(stderr, "mimefence: config: classifier total_timeout: %v\n", err)
		return 2
	}
	if set["total-timeout"] {
		if *totalTimeoutFlag <= 0 {
			fmt.Fprintf(stderr, "mimefence: --total-timeout must be > 0, got %s\n", *totalTimeoutFlag)
			return 2
		}
		totalTimeout = *totalTimeoutFlag
	}
	threads := cfg.Classifier.Threads
	if set["threads"] {
		if *threadsFlag < 0 {
			fmt.Fprintf(stderr, "mimefence: --threads must be >= 0, got %d\n", *threadsFlag)
			return 2
		}
		threads = *threadsFlag
	}

	opts := inspect.Options{Thresholds: cfg.Classifier.Thresholds}
	switch backend {
	case "", "off":
	case "onnx":
		scorer, err := onnx.Open(onnx.Config{ModelPath: model, TokenizerPath: tokenizer, Threads: threads})
		if err != nil {
			scorer = classifier.UnavailableScorer{Backend: "onnx", Err: err}
		} else if closer, ok := scorer.(io.Closer); ok {
			defer func() { _ = closer.Close() }()
		}
		runnerOpts := classifier.DefaultOptions()
		runnerOpts.Timeout = timeout
		runnerOpts.TotalTimeout = totalTimeout
		opts.Classifier = classifier.NewRunner(scorer, runnerOpts)
	default:
		fmt.Fprintf(stderr, "mimefence: unknown classifier backend %q\n", backend)
		return 2
	}

	path := fs.Arg(0)
	data, err := os.ReadFile(path)
	if err != nil {
		fmt.Fprintf(stderr, "mimefence: %v\n", err)
		return 2
	}
	msg, err := message.Parse(data)
	if err != nil {
		fmt.Fprintf(stderr, "mimefence: %s: %v\n", path, err)
		return 2
	}
	v := inspect.ScanWithOptions(ctx, msg, opts)
	enc := json.NewEncoder(stdout)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		fmt.Fprintf(stderr, "mimefence: write verdict: %v\n", err)
		return 2
	}
	return 0
}
