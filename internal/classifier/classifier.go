// Package classifier defines the optional prompt-injection classifier boundary.
// The core scanner builds and runs without CGO or a model runtime.
package classifier

import (
	"context"
	"errors"
	"fmt"
	"sort"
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
	DefaultTotalTimeout = 30 * time.Second

	OutputAttack  = "attack"
	OutputHarmful = "harmful"

	// Fortress-XS v1 thresholds at 1% false positives. These are raw
	// log-odds scores, not probabilities.
	DefaultAttackThreshold  = 2.7634
	DefaultHarmfulThreshold = 1.1479
)

// DefaultThresholds returns the Fortress-XS v1 calibrated threshold for each
// output. Callers get a fresh map.
func DefaultThresholds() map[string]float64 {
	return map[string]float64{
		OutputAttack:  DefaultAttackThreshold,
		OutputHarmful: DefaultHarmfulThreshold,
	}
}

// Chunk is one slice of classifier input. Start and End are rune offsets into
// the original text; End is exclusive.
type Chunk struct {
	Text  string
	Start int
	End   int
}

// Scores maps an output name to a raw model score. Raw scores are not
// probabilities.
type Scores map[string]float64

// OutputResult is the highest-score chunk for one output.
type OutputResult struct {
	Name  string
	Score float64
	Chunk Chunk
}

// Result is the highest-score chunk for each classifier output.
type Result struct {
	Outputs []OutputResult
	Chunks  int
}

// Scorer scores one chunk. Raw scores are not probabilities.
type Scorer interface {
	Name() string
	Score(ctx context.Context, chunk Chunk) (Scores, error)
}

// Classifier scores a whole text. The deterministic core depends on this
// interface, never on a specific backend.
type Classifier interface {
	Name() string
	Classify(ctx context.Context, text string) (Result, error)
}

// Options controls chunking, bounded concurrency and timeouts.
type Options struct {
	ChunkRunes   int
	OverlapRunes int
	Workers      int
	QueueSize    int
	Timeout      time.Duration
	TotalTimeout time.Duration
}

// DefaultOptions returns the default runner limits.
func DefaultOptions() Options {
	return Options{
		ChunkRunes:   DefaultChunkRunes,
		OverlapRunes: DefaultOverlapRunes,
		Workers:      DefaultWorkers,
		QueueSize:    DefaultQueueSize,
		Timeout:      DefaultTimeout,
		TotalTimeout: DefaultTotalTimeout,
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

func (u UnavailableScorer) Score(context.Context, Chunk) (Scores, error) {
	if u.Err == nil {
		return nil, ErrUnavailable
	}
	if errors.Is(u.Err, ErrUnavailable) {
		return nil, u.Err
	}
	return nil, fmt.Errorf("%w: %v", ErrUnavailable, u.Err)
}

// Runner adds chunking with overlap and offset mapping, bounded queue and
// concurrency, a per-chunk timeout around a Scorer and a total scan timeout.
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
	if opts.TotalTimeout <= 0 {
		opts.TotalTimeout = DefaultTotalTimeout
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
	chunk  Chunk
	scores Scores
	err    error
}

// Classify splits text into overlapping chunks, scores them with bounded
// concurrency and returns the highest raw score and source chunk per output.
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

	scanCtx, cancelScan := context.WithTimeout(ctx, r.opts.TotalTimeout)
	defer cancelScan()
	workerCtx, cancel := context.WithCancel(scanCtx)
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
				resultCh := make(chan scoredChunk, 1)
				go func(chunk Chunk, ctx context.Context) {
					scores, err := r.scorer.Score(ctx, chunk)
					resultCh <- scoredChunk{chunk: chunk, scores: scores, err: err}
				}(chunk, callCtx)
				res := scoredChunk{chunk: chunk}
				select {
				case res = <-resultCh:
				case <-callCtx.Done():
					res.err = callCtx.Err()
				}
				cancelCall()
				if res.err != nil {
					if !errors.Is(res.err, ErrUnavailable) {
						res.err = fmt.Errorf("score chunk %d-%d: %w", chunk.Start, chunk.End, res.err)
					}
					cancel()
				}
				out <- res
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
	best := make(map[string]OutputResult)
	var firstErr error
	for s := range out {
		count++
		if s.err != nil {
			if firstErr == nil || errors.Is(s.err, context.DeadlineExceeded) {
				firstErr = s.err
			}
			continue
		}
		for name, score := range s.scores {
			if cur, ok := best[name]; !ok || score > cur.Score {
				best[name] = OutputResult{Name: name, Score: score, Chunk: s.chunk}
			}
		}
	}
	if firstErr != nil {
		return Result{}, firstErr
	}
	if err := scanCtx.Err(); err != nil {
		return Result{}, err
	}
	if count != len(chunks) {
		return Result{}, workerCtx.Err()
	}
	names := make([]string, 0, len(best))
	for name := range best {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		result.Outputs = append(result.Outputs, best[name])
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
