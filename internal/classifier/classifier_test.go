package classifier

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"
)

type fakeScorer struct {
	name string
	fn   func(context.Context, Chunk) (Scores, error)
}

func (f fakeScorer) Name() string { return f.name }
func (f fakeScorer) Score(ctx context.Context, chunk Chunk) (Scores, error) {
	return f.fn(ctx, chunk)
}

func TestChunkText(t *testing.T) {
	if got := ChunkText("", 4, 1); got != nil {
		t.Fatalf("empty text = %+v, want nil", got)
	}
	chunks := ChunkText("abcdefghij", 4, 1)
	want := []Chunk{
		{Text: "abcd", Start: 0, End: 4},
		{Text: "defg", Start: 3, End: 7},
		{Text: "ghij", Start: 6, End: 10},
	}
	if len(chunks) != len(want) {
		t.Fatalf("chunks = %+v, want %+v", chunks, want)
	}
	for i := range want {
		if chunks[i] != want[i] {
			t.Errorf("chunk %d = %+v, want %+v", i, chunks[i], want[i])
		}
	}

	uni := ChunkText("éééééé", 2, 0)
	if len(uni) != 3 || uni[0].Start != 0 || uni[0].End != 2 || uni[2].Start != 4 || uni[2].End != 6 {
		t.Fatalf("rune offsets = %+v", uni)
	}
	if got := ChunkText("abc", 2, 9); len(got) != 2 {
		t.Fatalf("overlap clamp chunks = %+v", got)
	}
}

func TestRunnerSelectsHighestChunkPerOutput(t *testing.T) {
	scorer := fakeScorer{name: "fake", fn: func(_ context.Context, c Chunk) (Scores, error) {
		return Scores{
			OutputAttack:  float64(c.Start),
			OutputHarmful: float64(10 - c.Start),
		}, nil
	}}
	r := NewRunner(scorer, Options{ChunkRunes: 2, OverlapRunes: 0, Workers: 2, QueueSize: 2, Timeout: time.Second})
	if r.Name() != "fake" {
		t.Fatalf("name = %q", r.Name())
	}
	res, err := r.Classify(context.Background(), "abcdefghij")
	if err != nil {
		t.Fatal(err)
	}
	if res.Chunks != 5 || len(res.Outputs) != 2 {
		t.Fatalf("result = %+v", res)
	}
	attack, harmful := res.Outputs[0], res.Outputs[1]
	if attack.Name != OutputAttack || attack.Score != 8 || attack.Chunk.Start != 8 || attack.Chunk.End != 10 {
		t.Fatalf("attack output = %+v", attack)
	}
	if harmful.Name != OutputHarmful || harmful.Score != 10 || harmful.Chunk.Start != 0 || harmful.Chunk.End != 2 {
		t.Fatalf("harmful output = %+v", harmful)
	}
}

func TestRunnerConcurrencyIsBounded(t *testing.T) {
	var inFlight, maxInFlight atomic.Int32
	scorer := fakeScorer{name: "slow", fn: func(ctx context.Context, c Chunk) (Scores, error) {
		cur := inFlight.Add(1)
		defer inFlight.Add(-1)
		for {
			old := maxInFlight.Load()
			if cur <= old || maxInFlight.CompareAndSwap(old, cur) {
				break
			}
		}
		select {
		case <-time.After(15 * time.Millisecond):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		return Scores{OutputAttack: float64(c.Start)}, nil
	}}
	r := NewRunner(scorer, Options{ChunkRunes: 2, OverlapRunes: 0, Workers: 2, QueueSize: 2, Timeout: time.Second})
	if _, err := r.Classify(context.Background(), "abcdefghij"); err != nil {
		t.Fatal(err)
	}
	if got := maxInFlight.Load(); got > 2 {
		t.Fatalf("max in flight = %d, want <= 2", got)
	}
}

func TestRunnerTimeout(t *testing.T) {
	scorer := fakeScorer{name: "stuck", fn: func(ctx context.Context, _ Chunk) (Scores, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	}}
	r := NewRunner(scorer, Options{ChunkRunes: 4, OverlapRunes: 0, Workers: 1, QueueSize: 1, Timeout: 20 * time.Millisecond})
	_, err := r.Classify(context.Background(), "abcdef")
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v, want deadline exceeded", err)
	}
}

func TestRunnerTimeoutWithStuckScorer(t *testing.T) {
	release := make(chan struct{})
	defer close(release)
	scorer := fakeScorer{name: "stuck", fn: func(context.Context, Chunk) (Scores, error) {
		<-release // Ignore context cancellation, like a stuck native call.
		return nil, nil
	}}
	r := NewRunner(scorer, Options{ChunkRunes: 4, OverlapRunes: 0, Workers: 1, QueueSize: 1, Timeout: 20 * time.Millisecond})
	done := make(chan error, 1)
	go func() {
		_, err := r.Classify(context.Background(), "abcdef")
		done <- err
	}()
	select {
	case err := <-done:
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("err = %v, want deadline exceeded", err)
		}
	case <-time.After(time.Second):
		t.Fatal("Classify did not return after the timeout")
	}
}

func TestRunnerTotalTimeout(t *testing.T) {
	var scored atomic.Int32
	scorer := fakeScorer{name: "slow", fn: func(ctx context.Context, _ Chunk) (Scores, error) {
		scored.Add(1)
		select {
		case <-time.After(50 * time.Millisecond):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		return Scores{OutputAttack: 1}, nil
	}}
	r := NewRunner(scorer, Options{
		ChunkRunes: 2, OverlapRunes: 0, Workers: 2, QueueSize: 2,
		Timeout: time.Second, TotalTimeout: 30 * time.Millisecond,
	})
	start := time.Now()
	_, err := r.Classify(context.Background(), "abcdefghij")
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v, want deadline exceeded", err)
	}
	if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
		t.Fatalf("Classify took %v after the total timeout", elapsed)
	}
	if got := scored.Load(); got >= 5 {
		t.Fatalf("scored %d chunks, want the total timeout to stop the scan early", got)
	}
}

func TestRunnerScoresEmptyTextOnce(t *testing.T) {
	called := 0
	scorer := fakeScorer{name: "fake", fn: func(_ context.Context, c Chunk) (Scores, error) {
		called++
		if c.Text != "" || c.Start != 0 || c.End != 0 {
			t.Errorf("chunk = %+v, want empty 0-0", c)
		}
		return Scores{OutputAttack: -1.5}, nil
	}}
	res, err := NewRunner(scorer, DefaultOptions()).Classify(context.Background(), "")
	if err != nil {
		t.Fatal(err)
	}
	if called != 1 || res.Chunks != 1 || len(res.Outputs) != 1 || res.Outputs[0].Score != -1.5 || res.Outputs[0].Chunk.Start != 0 || res.Outputs[0].Chunk.End != 0 {
		t.Fatalf("called=%d result=%+v", called, res)
	}
}

func TestRunnerUnavailable(t *testing.T) {
	r := NewRunner(UnavailableScorer{Backend: "onnx", Err: errors.New("not built")}, DefaultOptions())
	if r.Name() != "onnx" {
		t.Fatalf("name = %q, want onnx", r.Name())
	}
	_, err := r.Classify(context.Background(), "text")
	if !errors.Is(err, ErrUnavailable) {
		t.Fatalf("err = %v, want ErrUnavailable", err)
	}
	if _, err := NewRunner(nil, DefaultOptions()).Classify(context.Background(), "text"); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("nil scorer err = %v, want ErrUnavailable", err)
	}
	// Empty text must not hide an unavailable backend.
	if _, err := r.Classify(context.Background(), ""); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("empty text err = %v, want ErrUnavailable", err)
	}
}
