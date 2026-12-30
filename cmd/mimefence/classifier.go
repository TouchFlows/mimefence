package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"sync"
	"time"

	"github.com/TouchFlows/mimefence/internal/adapter/milter"
	"github.com/TouchFlows/mimefence/internal/classifier"
	"github.com/TouchFlows/mimefence/internal/classifier/onnx"
	"github.com/TouchFlows/mimefence/internal/config"
	"github.com/TouchFlows/mimefence/internal/verdict"
)

// newClassifier builds the configured classifier. A requested but unavailable
// ONNX backend becomes an UnavailableScorer so deterministic findings remain
// and an empty scan is reported as unavailable, never clean.
func newClassifier(backend, model, tokenizer string, threads int, timeout, totalTimeout time.Duration, strict ...bool) (classifier.Classifier, io.Closer, error) {
	requireClassifier := len(strict) > 0 && strict[0]
	switch backend {
	case "", "off":
		return nil, nil, nil
	case "onnx":
		scorer, err := onnx.Open(onnx.Config{ModelPath: model, TokenizerPath: tokenizer, Threads: threads})
		var closer io.Closer
		if err != nil {
			if requireClassifier {
				return nil, nil, fmt.Errorf("classifier: onnx backend cannot load: %w", err)
			}
			scorer = classifier.UnavailableScorer{Backend: "onnx", Err: err}
		} else if c, ok := scorer.(io.Closer); ok {
			closer = c
		}
		runnerOpts := classifier.DefaultOptions()
		runnerOpts.Timeout = timeout
		runnerOpts.TotalTimeout = totalTimeout
		return classifier.NewRunner(scorer, runnerOpts), closer, nil
	default:
		return nil, nil, fmt.Errorf("unknown classifier backend %q", backend)
	}
}

// classifierGeneration owns one loaded classifier and its closer. The active
// scanner uses it until retired. Trap jobs add a job reference for the
// generation that produced their base scores. Retiring stops new jobs from
// using it, but keeps it open until existing jobs finish.
type classifierGeneration struct {
	cl     classifier.Classifier
	closer io.Closer
	model  string

	mu      sync.Mutex
	jobs    int
	retired bool
}

func newClassifierGeneration(cl classifier.Classifier, closer io.Closer, model string) *classifierGeneration {
	if cl == nil {
		return nil
	}
	return &classifierGeneration{cl: cl, closer: closer, model: model}
}

func (g *classifierGeneration) Name() string {
	return g.cl.Name()
}

func (g *classifierGeneration) Classify(ctx context.Context, text string) (classifier.Result, error) {
	return g.cl.Classify(ctx, text)
}

// Model returns the model file name for trap audit records.
func (g *classifierGeneration) Model() string {
	return g.model
}

// Acquire adds one job reference. It returns false after the generation is
// retired, so a queued verdict from an old scan cannot start probes on a new
// classifier or on a closed old one.
func (g *classifierGeneration) Acquire() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.retired {
		return false
	}
	g.jobs++
	return true
}

// Release drops one job reference and closes the classifier when the retired
// generation has no jobs left.
func (g *classifierGeneration) Release() {
	g.mu.Lock()
	if g.jobs > 0 {
		g.jobs--
	}
	closer := g.takeCloserLocked()
	g.mu.Unlock()
	if closer != nil {
		_ = closer.Close()
	}
}

// retire stops new Acquire calls. The closer runs when existing jobs finish.
func (g *classifierGeneration) retire() error {
	g.mu.Lock()
	if g.retired {
		g.mu.Unlock()
		return nil
	}
	g.retired = true
	closer := g.takeCloserLocked()
	g.mu.Unlock()
	if closer != nil {
		return closer.Close()
	}
	return nil
}

func (g *classifierGeneration) takeCloserLocked() io.Closer {
	if !g.retired || g.jobs != 0 || g.closer == nil {
		return nil
	}
	closer := g.closer
	g.closer = nil
	return closer
}

// reloadableScanner holds the active Milter scan function and its classifier
// generation. Scans hold a read lock for their whole lifetime, so a SIGHUP
// reload never retires a generation while a scan is using it.
type reloadableScanner struct {
	mu   sync.RWMutex
	scan milter.ScanFunc
	gen  *classifierGeneration
}

func newReloadableScanner(scan milter.ScanFunc, gen *classifierGeneration) *reloadableScanner {
	if scan == nil {
		scan = func(context.Context, []byte) verdict.Verdict { return verdict.Unavailable() }
	}
	return &reloadableScanner{scan: scan, gen: gen}
}

func (r *reloadableScanner) Scan(ctx context.Context, raw []byte) verdict.Verdict {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.scan == nil {
		return verdict.Unavailable()
	}
	v := r.scan(ctx, raw)
	if r.gen != nil && v.Classifier != nil {
		v.Classifier.Origin = r.gen
	}
	return v
}

// Replace swaps in a new scan function and classifier generation. The old
// generation is retired after active scans finish and closes when its last
// trap job releases it.
func (r *reloadableScanner) Replace(scan milter.ScanFunc, gen *classifierGeneration) error {
	if scan == nil {
		return fmt.Errorf("replacement scanner must not be nil")
	}
	r.mu.Lock()
	old := r.gen
	r.scan = scan
	r.gen = gen
	r.mu.Unlock()
	if old != nil {
		return old.retire()
	}
	return nil
}

func (r *reloadableScanner) Close() error {
	r.mu.Lock()
	gen := r.gen
	r.scan = nil
	r.gen = nil
	r.mu.Unlock()
	if gen != nil {
		return gen.retire()
	}
	return nil
}

// reloadClassifier builds a scanner from cfg with CLI overrides and swaps it
// in. A build failure leaves the active scanner unchanged. swapped reports
// whether the new scanner became active. cl is the new classifier when swapped
// is true.
func reloadClassifier(scans *reloadableScanner, cfg config.Config, fs *flag.FlagSet, f *scanFlags) (cl classifier.Classifier, swapped bool, err error) {
	resolved, err := resolveScanner(cfg, fs, f, true)
	if err != nil {
		return nil, false, err
	}
	gen := newClassifierGeneration(resolved.classifier, resolved.closer, resolved.model)
	if err := scans.Replace(documentScanFunc(cfg, resolved.opts), gen); err != nil {
		return resolved.classifier, true, err
	}
	return resolved.classifier, true, nil
}

// classifierAfterReload returns the classifier and thresholds that are active
// after a reload attempt. A failed swap keeps the previous active values.
func classifierAfterReload(active classifier.Classifier, activeThresholds map[string]float64, newCl classifier.Classifier, swapped bool, freshThresholds map[string]float64) (classifier.Classifier, map[string]float64) {
	if !swapped {
		return active, activeThresholds
	}
	return newCl, freshThresholds
}
