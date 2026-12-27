//go:build onnx && !cgo

package onnx

import (
	"fmt"

	"github.com/TouchFlows/mimefence/internal/classifier"
)

func open(Config) (classifier.Scorer, error) {
	return nil, fmt.Errorf("%w: ONNX backend requires CGO", classifier.ErrUnavailable)
}
