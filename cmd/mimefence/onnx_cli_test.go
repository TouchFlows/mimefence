//go:build onnx && cgo

package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/TouchFlows/mimefence/internal/classifier/onnx/onnxtest"
	"github.com/TouchFlows/mimefence/internal/verdict"
)

func TestCLIExitsPromptlyWithStuckONNXRun(t *testing.T) {
	dir := t.TempDir()
	// The single MatMul runs for about 6 s with default threads, well past
	// the runner's 2 s timeout, so it is still running when Close is called.
	modelPath := filepath.Join(dir, "stuck.onnx")
	if err := os.WriteFile(modelPath, onnxtest.StuckModel(12288), 0o600); err != nil {
		t.Fatal(err)
	}
	tokPath := filepath.Join(dir, "tokenizer.json")
	if err := os.WriteFile(tokPath, []byte(onnxtest.MiniTokenizerJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	emlPath := filepath.Join(dir, "empty.eml")
	if err := os.WriteFile(emlPath, []byte("From: a@example.com\r\nContent-Type: text/plain\r\n\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer
	start := time.Now()
	code := run([]string{"scan", "--classifier", "onnx", "--model", modelPath, "--tokenizer", tokPath, emlPath}, &stdout, &stderr)
	elapsed := time.Since(start)
	if code != 0 {
		t.Fatalf("exit = %d, stderr = %s", code, stderr.String())
	}
	var v verdict.Verdict
	if err := json.Unmarshal(stdout.Bytes(), &v); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, stdout.String())
	}
	if v.Classifier == nil || v.Classifier.Status != "unavailable" {
		t.Fatalf("classifier = %+v, want unavailable after timeout", v.Classifier)
	}
	if !strings.Contains(v.Classifier.Reason, "deadline exceeded") {
		t.Fatalf("reason = %q, want deadline exceeded", v.Classifier.Reason)
	}
	if elapsed > 3*time.Second {
		t.Fatalf("scan took %v; Close waited for the stuck run", elapsed)
	}
}
