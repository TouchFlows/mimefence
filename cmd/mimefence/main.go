// Command mimefence scans one .eml file and prints a structured verdict.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/TouchFlows/mimefence/internal/classifier"
	"github.com/TouchFlows/mimefence/internal/classifier/onnx"
	"github.com/TouchFlows/mimefence/internal/config"
	"github.com/TouchFlows/mimefence/internal/inspect"
	"github.com/TouchFlows/mimefence/internal/message"
)

const usage = "usage: mimefence scan [--config path] [--classifier off|onnx] [--model path] [--tokenizer path] <file.eml>"

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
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
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(stderr, usage)
		return 2
	}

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

	opts := inspect.Options{Thresholds: cfg.Classifier.Thresholds}
	switch backend {
	case "", "off":
	case "onnx":
		scorer, err := onnx.Open(onnx.Config{ModelPath: model, TokenizerPath: tokenizer})
		if err != nil {
			scorer = classifier.UnavailableScorer{Backend: "onnx", Err: err}
		} else if closer, ok := scorer.(io.Closer); ok {
			defer func() { _ = closer.Close() }()
		}
		opts.Classifier = classifier.NewRunner(scorer, classifier.DefaultOptions())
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
	v := inspect.ScanWithOptions(context.Background(), msg, opts)
	enc := json.NewEncoder(stdout)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		fmt.Fprintf(stderr, "mimefence: write verdict: %v\n", err)
		return 2
	}
	return 0
}
