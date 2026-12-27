package main

import (
	"fmt"
	"io"
	"time"

	"github.com/TouchFlows/mimefence/internal/classifier"
	"github.com/TouchFlows/mimefence/internal/classifier/onnx"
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
