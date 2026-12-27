package milter

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/TouchFlows/mimefence/internal/inspect"
	"github.com/TouchFlows/mimefence/internal/verdict"
)

func TestScannerParsesAndInspectsFixtures(t *testing.T) {
	tests := []struct {
		path string
		want verdict.Status
	}{
		{filepath.Join("..", "..", "..", "testdata", "benign", "plain.eml"), verdict.StatusClean},
		{filepath.Join("..", "..", "..", "testdata", "attacks", "hidden-instruction.eml"), verdict.StatusSuspicious},
	}
	for _, tc := range tests {
		data, err := os.ReadFile(tc.path)
		if err != nil {
			t.Fatal(err)
		}
		got := Scanner(inspect.Options{})(context.Background(), data)
		if got.Status != tc.want {
			t.Fatalf("Scanner(%s) status = %s, want %s", tc.path, got.Status, tc.want)
		}
	}
}

func TestScannerMalformedMessageIsUnavailable(t *testing.T) {
	got := Scanner(inspect.Options{})(context.Background(), []byte("not a message"))
	if got.Status != verdict.StatusUnavailable {
		t.Fatalf("malformed status = %s, want unavailable", got.Status)
	}
}
