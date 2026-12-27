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
	"github.com/TouchFlows/mimefence/internal/inspect"
	"github.com/TouchFlows/mimefence/internal/message"
)

const usage = "usage: mimefence scan [--classifier off|onnx] [--threshold score] [--model path] [--tokenizer path] <file.eml>"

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
	backend := fs.String("classifier", "off", "classifier backend: off or onnx")
	threshold := fs.Float64("threshold", classifier.DefaultThreshold, "raw classifier score threshold (not a probability)")
	modelPath := fs.String("model", "", "path to ONNX model")
	tokenizerPath := fs.String("tokenizer", "", "path to HuggingFace tokenizer.json for token-id models")
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(stderr, usage)
		return 2
	}
	if *threshold <= 0 {
		fmt.Fprintln(stderr, "mimefence: threshold must be greater than zero")
		return 2
	}

	opts := inspect.Options{Threshold: *threshold}
	switch *backend {
	case "", "off":
	case "onnx":
		scorer, err := onnx.Open(onnx.Config{ModelPath: *modelPath, TokenizerPath: *tokenizerPath})
		if err != nil {
			scorer = classifier.UnavailableScorer{Backend: "onnx", Err: err}
		} else if closer, ok := scorer.(io.Closer); ok {
			defer func() { _ = closer.Close() }()
		}
		opts.Classifier = classifier.NewRunner(scorer, classifier.DefaultOptions())
	default:
		fmt.Fprintf(stderr, "mimefence: unknown classifier backend %q\n", *backend)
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
