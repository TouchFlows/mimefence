//go:build onnx && cgo

package onnx

import (
	"context"
	"os"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/TouchFlows/mimefence/internal/classifier"
)

const (
	largeScanBytes    = 150_000
	maxFirstScanStep  = 120 << 20
	maxSecondScanStep = 32 << 20
)

func processRSSBytes(t *testing.T) uint64 {
	t.Helper()
	data, err := os.ReadFile("/proc/self/statm")
	if err != nil {
		t.Skipf("cannot read process RSS: %v", err)
	}
	fields := strings.Fields(string(data))
	if len(fields) < 2 {
		t.Fatalf("statm has %d fields, want at least 2", len(fields))
	}
	pages, err := strconv.ParseUint(fields[1], 10, 64)
	if err != nil {
		t.Fatalf("statm resident pages: %v", err)
	}
	return pages * uint64(os.Getpagesize())
}

func largeFortressScanText() string {
	var b strings.Builder
	for b.Len() < largeScanBytes {
		b.WriteString("Quarterly report notes: the team reviewed the schedule, budget and delivery plan for the next release. ")
	}
	return b.String()[:largeScanBytes]
}

func rssDeltaMiB(after, before uint64) float64 {
	if after < before {
		return -float64(before-after) / (1 << 20)
	}
	return float64(after-before) / (1 << 20)
}

// TestFortressLargeScanMemoryStep guards the disabled ONNX Runtime memory
// pattern. A 150 KB clean scan through the Fortress-XS int8 model with two
// workers must not reproduce the old ~139 MB first-scan RSS step. With the
// memory pattern disabled the step was about 87 to 92 MB in production and
// about 99 MiB in this test with the race detector.
func TestFortressLargeScanMemoryStep(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("RSS measurement uses /proc/self/statm")
	}
	model, tokPath := fortressModelPaths(t)
	scorer, err := Open(Config{ModelPath: model, TokenizerPath: tokPath, Threads: 2})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	closeOnCleanup(t, scorer)

	opts := classifier.DefaultOptions()
	opts.Timeout = 10 * time.Second
	opts.TotalTimeout = 2 * time.Minute
	runner := classifier.NewRunner(scorer, opts)
	text := largeFortressScanText()

	before := processRSSBytes(t)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	res, err := runner.Classify(ctx, text)
	if err != nil {
		t.Fatalf("first large scan: %v", err)
	}
	if res.Chunks < 80 {
		t.Fatalf("first large scan had %d chunks, want the 150 KB multi-chunk case", res.Chunks)
	}
	afterFirst := processRSSBytes(t)
	firstStep := rssDeltaMiB(afterFirst, before)
	t.Logf("first large scan: chunks=%d rss_before=%d rss_after=%d step=%.1f MiB", res.Chunks, before, afterFirst, firstStep)
	if firstStep > float64(maxFirstScanStep)/(1<<20) {
		t.Errorf("first large scan added %.1f MiB RSS, want at most %.0f MiB (with the memory pattern disabled the step was about 90 MiB; the old pattern added about 139 MB)", firstStep, float64(maxFirstScanStep)/(1<<20))
	}

	if _, err := runner.Classify(ctx, text); err != nil {
		t.Fatalf("second large scan: %v", err)
	}
	afterSecond := processRSSBytes(t)
	secondStep := rssDeltaMiB(afterSecond, afterFirst)
	t.Logf("second large scan: rss_before=%d rss_after=%d step=%.1f MiB total_first_plus_second=%.1f MiB", afterFirst, afterSecond, secondStep, rssDeltaMiB(afterSecond, before))
	if secondStep > float64(maxSecondScanStep)/(1<<20) {
		t.Errorf("second large scan added another %.1f MiB RSS, want at most %.0f MiB", secondStep, float64(maxSecondScanStep)/(1<<20))
	}
}
