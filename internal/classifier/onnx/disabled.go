//go:build !onnx

package onnx

import (
	"fmt"

	"github.com/TouchFlows/mimefence/internal/classifier"
)

func open(Config) (classifier.Scorer, error) {
	return nil, fmt.Errorf("%w: ONNX backend not built (use -tags onnx with CGO enabled)", classifier.ErrUnavailable)
}

// RuntimeVersion reports that the optional backend is not built.
func RuntimeVersion() string { return "unavailable" }
