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

// reloadableScanner holds the active Milter scan function and its classifier
// closer. Scans hold a read lock for their whole lifetime, so a SIGHUP reload
// never closes a classifier while a scan is using it.
type reloadableScanner struct {
	mu     sync.RWMutex
	scan   milter.ScanFunc
	closer io.Closer
	closed bool
}

func newReloadableScanner(scan milter.ScanFunc, closer io.Closer) *reloadableScanner {
	if scan == nil {
		scan = func(context.Context, []byte) verdict.Verdict { return verdict.Unavailable() }
	}
	return &reloadableScanner{scan: scan, closer: closer}
}

func (r *reloadableScanner) Scan(ctx context.Context, raw []byte) verdict.Verdict {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.scan == nil {
		return verdict.Unavailable()
	}
	return r.scan(ctx, raw)
}

// Replace swaps in a new scan function and closes the old classifier. A
// non-nil error means the swap happened but closing the old classifier failed.
func (r *reloadableScanner) Replace(scan milter.ScanFunc, closer io.Closer) error {
	if scan == nil {
		return fmt.Errorf("replacement scanner must not be nil")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	old := r.closer
	r.scan = scan
	r.closer = closer
	r.closed = false
	if old != nil {
		return old.Close()
	}
	return nil
}

func (r *reloadableScanner) Close() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.scan = nil
	if r.closed || r.closer == nil {
		return nil
	}
	r.closed = true
	closer := r.closer
	r.closer = nil
	return closer.Close()
}

// reloadClassifier builds a scanner from cfg with CLI overrides and swaps it
// in. A build failure leaves the active scanner unchanged. swapped reports
// whether the new scanner became active.
func reloadClassifier(scans *reloadableScanner, cfg config.Config, fs *flag.FlagSet, f *scanFlags) (swapped bool, err error) {
	opts, closer, err := resolveScanner(cfg, fs, f, true)
	if err != nil {
		return false, err
	}
	if err := scans.Replace(milter.Scanner(opts), closer); err != nil {
		return true, err
	}
	return true, nil
}
