//go:build onnx && cgo

package onnx

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/TouchFlows/mimefence/internal/classifier"
	"github.com/TouchFlows/mimefence/internal/classifier/onnx/onnxtest"
)

func TestScoreTimeoutTerminatesONNXRuntime(t *testing.T) {
	dir := t.TempDir()
	modelPath := filepath.Join(dir, "slow.onnx")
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

	const timeout = 200 * time.Millisecond
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	result := make(chan error, 1)
	go func() {
		_, err := s.Score(ctx, classifier.Chunk{})
		result <- err
	}()
	select {
	case err := <-result:
		t.Fatalf("Score returned before the timeout: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	select {
	case err := <-result:
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("Score err = %v, want context deadline exceeded", err)
		}
	case <-time.After(time.Second):
		t.Fatal("Score did not return after the timeout")
	}
	if sc := s.(*scorer); sc.stuck {
		t.Fatal("normal termination marked the scorer stuck")
	}
}
