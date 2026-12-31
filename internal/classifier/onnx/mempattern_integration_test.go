//go:build onnx && cgo

package onnx

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/TouchFlows/mimefence/internal/classifier/onnx/onnxtest"
)

func TestSessionDisablesMemPattern(t *testing.T) {
	dir := t.TempDir()
	modelPath := filepath.Join(dir, "model.onnx")
	if err := os.WriteFile(modelPath, onnxtest.SlowModel(), 0o600); err != nil {
		t.Fatal(err)
	}
	tokPath := filepath.Join(dir, "tokenizer.json")
	if err := os.WriteFile(tokPath, []byte(onnxtest.MiniTokenizerJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := Open(Config{ModelPath: modelPath, TokenizerPath: tokPath, Threads: 1})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	closeOnCleanup(t, s)

	if got := s.(*scorer).memPatternEnabled(); got != 0 {
		t.Fatalf("memPatternEnabled = %d, want 0 (disabled)", got)
	}
}
