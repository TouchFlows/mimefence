package main

import (
	"context"
	"flag"
	"sync/atomic"
	"testing"
	"time"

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

func TestReloadableScannerReplaceAndClose(t *testing.T) {
	oldCloser, newCloser := &testCloser{}, &testCloser{}
	scans := newReloadableScanner(func(context.Context, []byte) verdict.Verdict {
		return verdict.New(nil)
	}, oldCloser)
	if v := scans.Scan(context.Background(), nil); v.Status != verdict.StatusClean {
		t.Fatalf("initial status = %q, want clean", v.Status)
	}

	err := scans.Replace(func(context.Context, []byte) verdict.Verdict {
		return verdict.New([]verdict.Finding{{RuleID: "PI-001", Severity: verdict.SeverityHigh}})
	}, newCloser)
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
	scans := newReloadableScanner(func(context.Context, []byte) verdict.Verdict {
		close(entered)
		<-release
		return verdict.New(nil)
	}, oldCloser)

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
		}, newCloser)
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

func TestReloadClassifierKeepsOldOnBuildError(t *testing.T) {
	oldCloser := &testCloser{}
	scans := newReloadableScanner(func(context.Context, []byte) verdict.Verdict {
		return verdict.New(nil)
	}, oldCloser)
	fs := flag.NewFlagSet("test", flag.ContinueOnError)
	scanF := addScanFlags(fs)

	bad := config.Default()
	bad.Classifier.Backend = "bogus"
	swapped, err := reloadClassifier(scans, bad, fs, scanF)
	if err == nil || swapped {
		t.Fatalf("reloadClassifier bad backend = (%v, %v), want error and not swapped", swapped, err)
	}
	if oldCloser.n.Load() != 0 {
		t.Fatalf("old closer called after failed reload: %d", oldCloser.n.Load())
	}
	if v := scans.Scan(context.Background(), nil); v.Status != verdict.StatusClean {
		t.Fatalf("status after failed reload = %q, want clean", v.Status)
	}

	good := config.Default()
	swapped, err = reloadClassifier(scans, good, fs, scanF)
	if err != nil || !swapped {
		t.Fatalf("reloadClassifier good config = (%v, %v), want swapped and no error", swapped, err)
	}
	if oldCloser.n.Load() != 1 {
		t.Fatalf("old closer calls = %d, want 1", oldCloser.n.Load())
	}
	if err := scans.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
}
