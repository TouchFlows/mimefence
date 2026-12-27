package onnx

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/TouchFlows/mimefence/internal/classifier"
)

func TestOpenUnavailable(t *testing.T) {
	existing := filepath.Join(t.TempDir(), "model.onnx")
	if err := os.WriteFile(existing, []byte("not a model"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"", "model.onnx", existing} {
		scorer, err := Open(Config{ModelPath: path})
		if scorer != nil {
			t.Fatalf("scorer = %v, want nil", scorer)
		}
		if !errors.Is(err, classifier.ErrUnavailable) {
			t.Fatalf("path %q: err = %v, want ErrUnavailable", path, err)
		}
	}
}
