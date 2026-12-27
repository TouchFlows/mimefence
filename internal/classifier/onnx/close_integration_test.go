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

func waitForActiveScore(t *testing.T, s *scorer, result <-chan error) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		s.mu.Lock()
		active := s.active
		s.mu.Unlock()
		if active > 0 {
			return
		}
		select {
		case err := <-result:
			t.Fatalf("Score returned before it was active: %v", err)
		default:
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("Score did not start")
}

func TestCloseDoesNotWaitForStuckRun(t *testing.T) {
	modelPath := filepath.Join(t.TempDir(), "stuck.onnx")
	if err := os.WriteFile(modelPath, onnxtest.StuckModel(4096), 0o600); err != nil {
		t.Fatal(err)
	}
	tokPath := filepath.Join(t.TempDir(), "tokenizer.json")
	if err := os.WriteFile(tokPath, []byte(onnxtest.MiniTokenizerJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := Open(Config{ModelPath: modelPath, TokenizerPath: tokPath, Threads: 1})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	closeOnCleanup(t, s)
	sc := s.(*scorer)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	result := make(chan error, 1)
	go func() {
		_, err := s.Score(ctx, classifier.Chunk{})
		result <- err
	}()
	waitForActiveScore(t, sc, result)
	// Let the native run enter the MatMul kernel before requesting termination.
	time.Sleep(100 * time.Millisecond)

	cancel()
	time.Sleep(50 * time.Millisecond)
	select {
	case err := <-result:
		t.Fatalf("native run returned before Close: %v", err)
	default:
	}

	start := time.Now()
	if err := sc.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if elapsed := time.Since(start); elapsed > 100*time.Millisecond {
		t.Fatalf("Close took %v while a native run was stuck", elapsed)
	}
	if err := sc.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}

	select {
	case err := <-result:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Score err = %v, want context canceled", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Score did not return after the kernel finished")
	}
}
