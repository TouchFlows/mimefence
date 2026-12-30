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

	"github.com/TouchFlows/mimefence/internal/inspect"
	"github.com/TouchFlows/mimefence/internal/message"
)

const usage = "usage: mimefence scan [--config path] [--classifier off|onnx] [--model path] [--tokenizer path] [--threads n] [--timeout duration] [--total-timeout duration] <file.eml>\n       mimefence docscan [--config path] [--classifier off|onnx] [--model path] [--tokenizer path] [--threads n] [--timeout duration] [--total-timeout duration] <file>\n       mimefence milter [--config path] [--classifier off|onnx] [--model path] [--tokenizer path] [--threads n] [--timeout duration] [--total-timeout duration] [--socket path] [--mode shadow|enforce|quarantine] [--scan-timeout duration] [--max-message-bytes n] [--max-connections n] [--connection-timeout duration] [--unavailable-action continue|tempfail] [--audit-log path] [--audit-redact-recipients] [--metrics-addr addr] [--block-min-severity medium|high] [--block-rules ids]\n       mimefence report --audit-log path\n       mimefence check [--config path]\n       mimefence version [--json]\n       mimefence health [--socket path]"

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
	if len(args) < 1 {
		fmt.Fprintln(stderr, usage)
		return 2
	}
	switch args[0] {
	case "scan":
		return runScan(ctx, args[1:], stdout, stderr)
	case "docscan":
		return runDocscan(ctx, args[1:], stdout, stderr)
	case "milter":
		return runMilter(ctx, args[1:], stderr)
	case "report":
		return runReport(ctx, args[1:], stdout, stderr)
	case "check":
		return runCheck(args[1:], stdout, stderr)
	case "version":
		return runVersion(args[1:], stdout, stderr)
	case "health":
		return runHealth(ctx, args[1:], stdout, stderr)
	default:
		fmt.Fprintln(stderr, usage)
		return 2
	}
}

func runScan(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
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
	opts := resolved.opts
	if resolved.closer != nil {
		defer func() { _ = resolved.closer.Close() }()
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
