// Package onnx is the optional ONNX Runtime classifier backend. The core
// scanner never imports CGO; this package reports unavailable unless built
// with the onnx build tag.
package onnx

import "github.com/TouchFlows/mimefence/internal/classifier"

// Config selects a Fortress-compatible model and tokenizer.
type Config struct {
	ModelPath     string
	TokenizerPath string
	Threads       int
	// MaxTokens includes the special tokens; default 512.
	MaxTokens int
	// OutputIndex selects the logit column; default 0 (attack). Output 1 is
	// harmful for Fortress.
	OutputIndex int
}

// Open returns the optional scorer, or an error wrapping
// classifier.ErrUnavailable when the ONNX backend is not built or cannot load.
func Open(cfg Config) (classifier.Scorer, error) {
	return open(cfg)
}
