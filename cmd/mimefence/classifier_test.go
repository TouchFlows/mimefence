package main

import (
	"context"
	"encoding/json"
	"flag"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TouchFlows/mimefence/internal/classifier"
	"github.com/TouchFlows/mimefence/internal/config"
	"github.com/TouchFlows/mimefence/internal/verdict"
)

type testCloser struct {
	n   atomic.Int32
	err error
}

func (c *testCloser) Close() error {
	c.n.Add(1)
	return c.err
}

type testProbeClassifier struct {
	name  string
	score float64
	fn    func(context.Context, string) (classifier.Result, error)
}

func (c *testProbeClassifier) Name() string { return c.name }

func (c *testProbeClassifier) Classify(ctx context.Context, text string) (classifier.Result, error) {
	if c.fn != nil {
		return c.fn(ctx, text)
	}
	return classifier.Result{Outputs: []classifier.OutputResult{{Name: classifier.OutputAttack, Score: c.score}}}, nil
}

func TestReloadableScannerReplaceAndClose(t *testing.T) {
	oldCloser, newCloser := &testCloser{}, &testCloser{}
	oldGen := newClassifierGeneration(&testProbeClassifier{name: "old"}, oldCloser, "old.onnx")
	newGen := newClassifierGeneration(&testProbeClassifier{name: "new"}, newCloser, "new.onnx")
	scans := newReloadableScanner(func(context.Context, []byte) verdict.Verdict {
		return verdict.New(nil)
	}, oldGen)
	if v := scans.Scan(context.Background(), nil); v.Status != verdict.StatusClean {
		t.Fatalf("initial status = %q, want clean", v.Status)
	}

	err := scans.Replace(func(context.Context, []byte) verdict.Verdict {
		return verdict.New([]verdict.Finding{{RuleID: "PI-001", Severity: verdict.SeverityHigh}})
	}, newGen)
	if err != nil {
		t.Fatalf("Replace: %v", err)
	}
	if oldCloser.n.Load() != 1 {
		t.Fatalf("old closer calls = %d, want 1", oldCloser.n.Load())
	}
	if v := scans.Scan(context.Background(), nil); v.Status != verdict.StatusSuspicious {
		t.Fatalf("replaced status = %q, want suspicious", v.Status)
	}
	if err := scans.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if newCloser.n.Load() != 1 {
		t.Fatalf("new closer calls = %d, want 1", newCloser.n.Load())
	}
	if err := scans.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
	if newCloser.n.Load() != 1 {
		t.Fatalf("second Close called closer again: %d", newCloser.n.Load())
	}
	if v := scans.Scan(context.Background(), nil); v.Status != verdict.StatusUnavailable {
		t.Fatalf("closed status = %q, want unavailable", v.Status)
	}
}

func TestReloadableScannerWaitsForInflightScan(t *testing.T) {
	entered := make(chan struct{})
	release := make(chan struct{})
	oldCloser, newCloser := &testCloser{}, &testCloser{}
	oldGen := newClassifierGeneration(&testProbeClassifier{name: "old"}, oldCloser, "old.onnx")
	newGen := newClassifierGeneration(&testProbeClassifier{name: "new"}, newCloser, "new.onnx")
	scans := newReloadableScanner(func(context.Context, []byte) verdict.Verdict {
		close(entered)
		<-release
		return verdict.New(nil)
	}, oldGen)

	result := make(chan verdict.Verdict, 1)
	go func() { result <- scans.Scan(context.Background(), nil) }()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("scan did not start")
	}

	replaceDone := make(chan error, 1)
	go func() {
		replaceDone <- scans.Replace(func(context.Context, []byte) verdict.Verdict {
			return verdict.Unavailable()
		}, newGen)
	}()
	select {
	case err := <-replaceDone:
		t.Fatalf("Replace finished while scan was active: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	if oldCloser.n.Load() != 0 {
		t.Fatalf("old closer called while scan was active: %d", oldCloser.n.Load())
	}

	close(release)
	select {
	case v := <-result:
		if v.Status != verdict.StatusClean {
			t.Fatalf("in-flight scan status = %q, want clean", v.Status)
		}
	case <-time.After(time.Second):
		t.Fatal("scan did not finish")
	}
	select {
	case err := <-replaceDone:
		if err != nil {
			t.Fatalf("Replace: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("Replace did not finish after scan")
	}
	if oldCloser.n.Load() != 1 {
		t.Fatalf("old closer calls = %d, want 1", oldCloser.n.Load())
	}
	if v := scans.Scan(context.Background(), nil); v.Status != verdict.StatusUnavailable {
		t.Fatalf("new scan status = %q, want unavailable", v.Status)
	}
	if err := scans.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if newCloser.n.Load() != 1 {
		t.Fatalf("new closer calls = %d, want 1", newCloser.n.Load())
	}
}

func TestReloadableScannerMarksClassifierOrigin(t *testing.T) {
	closer := &testCloser{}
	gen := newClassifierGeneration(&testProbeClassifier{name: "onnx"}, closer, "old.onnx")
	scans := newReloadableScanner(func(context.Context, []byte) verdict.Verdict {
		v := verdict.New(nil)
		v.Classifier = &verdict.ClassifierSummary{Status: "ok", Backend: "onnx", Scores: map[string]float64{"attack": 1}}
		return v
	}, gen)
	v := scans.Scan(context.Background(), nil)
	if v.Classifier == nil || v.Classifier.Origin != gen {
		t.Fatalf("classifier origin = %#v, want generation", v.Classifier)
	}
	encoded, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), "origin") || strings.Contains(string(encoded), "testProbeClassifier") {
		t.Fatalf("verdict JSON leaked classifier origin: %s", encoded)
	}
	if err := scans.Replace(nil, nil); err == nil {
		t.Fatal("Replace with nil scanner succeeded")
	}
	if err := scans.Close(); err != nil {
		t.Fatal(err)
	}
	if gen.Acquire() {
		t.Fatal("closed scanner generation still accepted a job reference")
	}
}

func TestReloadClassifierKeepsOldOnBuildError(t *testing.T) {
	oldCloser := &testCloser{}
	oldGen := newClassifierGeneration(&testProbeClassifier{name: "old"}, oldCloser, "old.onnx")
	scans := newReloadableScanner(func(context.Context, []byte) verdict.Verdict {
		return verdict.New(nil)
	}, oldGen)
	fs := flag.NewFlagSet("test", flag.ContinueOnError)
	scanF := addScanFlags(fs)

	bad := config.Default()
	bad.Classifier.Backend = "bogus"
	cl, swapped, err := reloadClassifier(scans, bad, fs, scanF)
	if err == nil || swapped || cl != nil {
		t.Fatalf("reloadClassifier bad backend = (%v, %v, %v), want error and not swapped", cl, swapped, err)
	}
	if oldCloser.n.Load() != 0 {
		t.Fatalf("old closer called after failed reload: %d", oldCloser.n.Load())
	}
	if v := scans.Scan(context.Background(), nil); v.Status != verdict.StatusClean {
		t.Fatalf("status after failed reload = %q, want clean", v.Status)
	}

	good := config.Default()
	cl, swapped, err = reloadClassifier(scans, good, fs, scanF)
	if err != nil || !swapped || cl != nil {
		t.Fatalf("reloadClassifier good config = (%v, %v, %v), want swapped to off and no error", cl, swapped, err)
	}
	if oldCloser.n.Load() != 1 {
		t.Fatalf("old closer calls = %d, want 1", oldCloser.n.Load())
	}
	if err := scans.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
}

func TestClassifierThresholdsStayActiveAfterFailedReload(t *testing.T) {
	oldCl := &testProbeClassifier{name: "old"}
	oldThresholds := map[string]float64{classifier.OutputAttack: 4.0}
	scans := newReloadableScanner(func(context.Context, []byte) verdict.Verdict {
		return verdict.New(nil)
	}, newClassifierGeneration(oldCl, nil, "old.onnx"))
	defer func() { _ = scans.Close() }()
	fs := flag.NewFlagSet("test", flag.ContinueOnError)
	scanF := addScanFlags(fs)

	bad := config.Default()
	bad.Classifier.Backend = "bogus"
	bad.Classifier.Thresholds = map[string]float64{classifier.OutputAttack: 9.0}
	newCl, swapped, err := reloadClassifier(scans, bad, fs, scanF)
	if err == nil || swapped || newCl != nil {
		t.Fatalf("bad reload = (%v, %v, %v), want error and no swap", newCl, swapped, err)
	}
	activeCl, activeThresholds := classifierAfterReload(oldCl, oldThresholds, newCl, swapped, bad.Classifier.Thresholds)
	if activeCl != oldCl || activeThresholds[classifier.OutputAttack] != 4.0 {
		t.Fatalf("failed reload changed active state: cl=%v thresholds=%v", activeCl, activeThresholds)
	}

	good := config.Default()
	good.Classifier.Thresholds = map[string]float64{classifier.OutputAttack: 6.0}
	newCl, swapped, err = reloadClassifier(scans, good, fs, scanF)
	if err != nil || !swapped {
		t.Fatalf("good reload = (%v, %v, %v), want swap", newCl, swapped, err)
	}
	activeCl, activeThresholds = classifierAfterReload(activeCl, activeThresholds, newCl, swapped, good.Classifier.Thresholds)
	if activeCl != nil || activeThresholds[classifier.OutputAttack] != 6.0 {
		t.Fatalf("successful reload did not apply new state: cl=%v thresholds=%v", activeCl, activeThresholds)
	}
}
