//go:build onnx && cgo

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/TouchFlows/mimefence/internal/classifier/onnx/onnxtest"
	"github.com/TouchFlows/mimefence/internal/verdict"
)

// TestRunContextCancelStopsStuckScan checks that a canceled scan returns and
// Close returns promptly while the native ONNX run is still active.
func TestRunContextCancelStopsStuckScan(t *testing.T) {
	dir := t.TempDir()
	modelPath := filepath.Join(dir, "stuck.onnx")
	if err := os.WriteFile(modelPath, onnxtest.StuckModel(6144), 0o600); err != nil {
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

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	type result struct {
		code   int
		stdout string
		stderr string
	}
	done := make(chan result, 1)
	go func() {
		var stdout, stderr bytes.Buffer
		code := runContext(ctx, []string{"scan", "--classifier", "onnx", "--model", modelPath, "--tokenizer", tokPath, "--threads", "1", emlPath}, &stdout, &stderr)
		done <- result{code: code, stdout: stdout.String(), stderr: stderr.String()}
	}()
	// One thread makes the single MatMul run for about 4 s, so the scan is
	// stuck inside native Run when the context is canceled.
	time.Sleep(200 * time.Millisecond)
	select {
	case r := <-done:
		t.Fatalf("scan returned before cancel: exit=%d stderr=%q", r.code, r.stderr)
	default:
	}

	canceledAt := time.Now()
	cancel()
	var r result
	select {
	case r = <-done:
	case <-time.After(time.Second):
		t.Fatal("scan did not return promptly after cancel")
	}
	if elapsed := time.Since(canceledAt); elapsed > time.Second {
		t.Fatalf("scan took %v after cancel", elapsed)
	}
	if r.code != 0 {
		t.Fatalf("exit = %d, stderr = %s", r.code, r.stderr)
	}
	var v verdict.Verdict
	if err := json.Unmarshal([]byte(r.stdout), &v); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, r.stdout)
	}
	if v.Classifier == nil || v.Classifier.Status != "unavailable" {
		t.Fatalf("classifier = %+v, want unavailable after cancel", v.Classifier)
	}
	if !strings.Contains(v.Classifier.Reason, "canceled") && !strings.Contains(v.Classifier.Reason, "deadline exceeded") {
		t.Fatalf("reason = %q, want canceled or deadline exceeded", v.Classifier.Reason)
	}
}
