// Package classifier defines the optional prompt-injection classifier boundary.
// The core scanner builds and runs without CGO or a model runtime.
package classifier

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"
)

// ErrUnavailable means no classifier backend is available.
var ErrUnavailable = errors.New("classifier unavailable")

const (
	DefaultChunkRunes   = 1800
	DefaultOverlapRunes = 200
	DefaultWorkers      = 2
	DefaultQueueSize    = 8
	DefaultTimeout      = 2 * time.Second
	// DefaultThreshold applies to a raw model score, not a probability.
	DefaultThreshold = 0.5
)

// Chunk is one slice of classifier input. Start and End are rune offsets into
// the original text; End is exclusive.
type Chunk struct {
	Text  string
	Start int
	End   int
}

// Result is the highest-score chunk from one classifier run.
type Result struct {
	// Score is a raw model score, not a probability.
	Score  float64
	Chunk  Chunk
	Chunks int
}

// Scorer scores one chunk. Raw scores are not probabilities.
type Scorer interface {
	Name() string
	Score(ctx context.Context, chunk Chunk) (float64, error)
}

// Classifier scores a whole text. The deterministic core depends on this
// interface, never on a specific backend.
type Classifier interface {
	Name() string
	Classify(ctx context.Context, text string) (Result, error)
}

// Options controls chunking, bounded concurrency, timeout and score threshold.
type Options struct {
	ChunkRunes   int
	OverlapRunes int
	Workers      int
	QueueSize    int
	Timeout      time.Duration
	Threshold    float64
}

// DefaultOptions returns the default runner limits.
func DefaultOptions() Options {
	return Options{
		ChunkRunes:   DefaultChunkRunes,
		OverlapRunes: DefaultOverlapRunes,
		Workers:      DefaultWorkers,
		QueueSize:    DefaultQueueSize,
		Timeout:      DefaultTimeout,
		Threshold:    DefaultThreshold,
	}
}

// UnavailableScorer is used when a requested backend is not available.
type UnavailableScorer struct {
	Backend string
	Err     error
}

func (u UnavailableScorer) Name() string {
	if u.Backend == "" {
		return "unavailable"
	}
	return u.Backend
}

func (u UnavailableScorer) Score(context.Context, Chunk) (float64, error) {
	if u.Err == nil {
		return 0, ErrUnavailable
	}
	if errors.Is(u.Err, ErrUnavailable) {
		return 0, u.Err
	}
	return 0, fmt.Errorf("%w: %v", ErrUnavailable, u.Err)
}

// Runner adds chunking with overlap and offset mapping, bounded queue and
// concurrency, and a per-chunk timeout around a Scorer.
type Runner struct {
	scorer Scorer
	opts   Options
}

// NewRunner wraps a scorer. A nil scorer is allowed and behaves as
// unavailable.
func NewRunner(scorer Scorer, opts Options) *Runner {
	if opts.ChunkRunes <= 0 {
		opts.ChunkRunes = DefaultChunkRunes
	}
	if opts.OverlapRunes < 0 {
		opts.OverlapRunes = 0
	}
	if opts.OverlapRunes >= opts.ChunkRunes {
		opts.OverlapRunes = opts.ChunkRunes / 4
	}
	if opts.Workers <= 0 {
		opts.Workers = DefaultWorkers
	}
	if opts.QueueSize <= 0 {
		opts.QueueSize = opts.Workers
	}
	if opts.Timeout <= 0 {
		opts.Timeout = DefaultTimeout
	}
	return &Runner{scorer: scorer, opts: opts}
}

func (r *Runner) Name() string {
	if r == nil || r.scorer == nil {
		return "unavailable"
	}
	return r.scorer.Name()
}

type scoredChunk struct {
	chunk Chunk
	score float64
	err   error
}

// Classify splits text into overlapping chunks, scores them with bounded
// concurrency and returns the highest raw score and its source chunk.
func (r *Runner) Classify(ctx context.Context, text string) (Result, error) {
	if r == nil || r.scorer == nil {
		return Result{}, ErrUnavailable
	}
	chunks := ChunkText(text, r.opts.ChunkRunes, r.opts.OverlapRunes)
	if len(chunks) == 0 {
		// Score empty input once so an available backend returns a real score
		// and an unavailable backend reports its error.
		chunks = []Chunk{{}}
	}

	workerCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	jobs := make(chan Chunk, r.opts.QueueSize)
	out := make(chan scoredChunk, len(chunks))
	var wg sync.WaitGroup

	for i := 0; i < r.opts.Workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for chunk := range jobs {
				if workerCtx.Err() != nil {
					return
				}
				callCtx, cancelCall := context.WithTimeout(workerCtx, r.opts.Timeout)
				score, err := r.scorer.Score(callCtx, chunk)
				cancelCall()
				if err != nil {
					if !errors.Is(err, ErrUnavailable) {
						err = fmt.Errorf("score chunk %d-%d: %w", chunk.Start, chunk.End, err)
					}
					cancel()
				}
				out <- scoredChunk{chunk: chunk, score: score, err: err}
			}
		}()
	}

	wg.Add(1)
	go func() {
		defer wg.Done()
		defer close(jobs)
		for _, chunk := range chunks {
			select {
			case jobs <- chunk:
			case <-workerCtx.Done():
				return
			}
		}
	}()

	wg.Wait()
	close(out)

	result := Result{Chunks: len(chunks)}
	count := 0
	haveBest := false
	var firstErr error
	for s := range out {
		count++
		if s.err != nil {
			if firstErr == nil {
				firstErr = s.err
			}
			continue
		}
		if !haveBest || s.score > result.Score {
			result.Score = s.score
			result.Chunk = s.chunk
			haveBest = true
		}
	}
	if firstErr != nil {
		return Result{}, firstErr
	}
	if err := ctx.Err(); err != nil {
		return Result{}, err
	}
	if count != len(chunks) {
		return Result{}, workerCtx.Err()
	}
	return result, nil
}

// ChunkText splits text into overlapping rune windows and returns rune
// offsets. Empty text returns nil.
func ChunkText(text string, size, overlap int) []Chunk {
	if size <= 0 {
		return nil
	}
	runes := []rune(text)
	if len(runes) == 0 {
		return nil
	}
	if overlap < 0 {
		overlap = 0
	}
	if overlap >= size {
		overlap = size - 1
	}
	step := size - overlap
	var chunks []Chunk
	for start := 0; start < len(runes); start += step {
		end := start + size
		if end > len(runes) {
			end = len(runes)
		}
		chunks = append(chunks, Chunk{Text: string(runes[start:end]), Start: start, End: end})
		if end == len(runes) {
			break
		}
	}
	return chunks
}
