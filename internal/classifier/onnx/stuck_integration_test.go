//go:build onnx && cgo

package onnx

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/TouchFlows/mimefence/internal/classifier"
	"github.com/TouchFlows/mimefence/internal/classifier/onnx/onnxtest"
)

func openStuckScorer(t *testing.T, size int) (*scorer, classifier.Scorer) {
	t.Helper()
	dir := t.TempDir()
	modelPath := filepath.Join(dir, "stuck.onnx")
	if err := os.WriteFile(modelPath, onnxtest.StuckModel(size), 0o600); err != nil {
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
	return s.(*scorer), s
}

func waitForStuck(t *testing.T, sc *scorer) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		sc.mu.Lock()
		stuck := sc.stuck
		sc.mu.Unlock()
		if stuck {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("scorer was not marked stuck after termination request")
}

func TestScoreRefusesNewRunAfterStuckRun(t *testing.T) {
	sc, s := openStuckScorer(t, 4096)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	first := make(chan error, 1)
	go func() {
		_, err := s.Score(ctx, classifier.Chunk{})
		first <- err
	}()
	waitForActiveScore(t, sc, first)
	time.Sleep(100 * time.Millisecond)
	cancel()

	waitForStuck(t, sc)

	start := time.Now()
	if _, err := s.Score(context.Background(), classifier.Chunk{}); !errors.Is(err, errRunStuck) {
		t.Fatalf("second Score err = %v, want errRunStuck", err)
	}
	if elapsed := time.Since(start); elapsed > 100*time.Millisecond {
		t.Fatalf("second Score took %v, want prompt failure", elapsed)
	}

	start = time.Now()
	if err := sc.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if elapsed := time.Since(start); elapsed > 100*time.Millisecond {
		t.Fatalf("Close took %v while a native run was stuck", elapsed)
	}

	select {
	case err := <-first:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("first Score err = %v, want context canceled", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("first Score did not return after the kernel finished")
	}
}

func TestScoreRecoversAfterStuckRunReturns(t *testing.T) {
	sc, s := openStuckScorer(t, 4096)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	first := make(chan error, 1)
	go func() {
		_, err := s.Score(ctx, classifier.Chunk{})
		first <- err
	}()
	waitForActiveScore(t, sc, first)
	time.Sleep(100 * time.Millisecond)
	cancel()
	waitForStuck(t, sc)

	select {
	case <-first:
	case <-time.After(10 * time.Second):
		t.Fatal("first Score did not return after the kernel finished")
	}
	scores, err := s.Score(context.Background(), classifier.Chunk{})
	if err != nil {
		t.Fatalf("Score after recovery: %v", err)
	}
	if len(scores) != 2 {
		t.Fatalf("scores = %v, want 2 outputs", scores)
	}
}

func TestConcurrentScoreAndClose(t *testing.T) {
	sc, s := openStuckScorer(t, 2048)
	const workers = 4

	var wg sync.WaitGroup
	results := make(chan error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			scores, err := s.Score(context.Background(), classifier.Chunk{})
			if err == nil && len(scores) != 2 {
				err = errors.New("missing scores")
			}
			results <- err
		}()
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		sc.mu.Lock()
		active := sc.active
		sc.mu.Unlock()
		if active == workers {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("active = %d, want %d", active, workers)
		}
		time.Sleep(time.Millisecond)
	}

	start := time.Now()
	if err := sc.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if elapsed := time.Since(start); elapsed > 100*time.Millisecond {
		t.Fatalf("Close took %v with active runs", elapsed)
	}
	wg.Wait()
	close(results)
	for err := range results {
		if err != nil {
			t.Fatalf("Score: %v", err)
		}
	}

	sc.mu.Lock()
	defer sc.mu.Unlock()
	if !sc.closed || sc.active != 0 || sc.session != nil {
		t.Fatalf("after Close: closed=%v active=%d session=%v", sc.closed, sc.active, sc.session)
	}
}
