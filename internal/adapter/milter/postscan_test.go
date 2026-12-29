package milter

import (
	"bytes"
	"context"
	"sync"
	"testing"
	"time"

	"github.com/TouchFlows/mimefence/internal/policy"
	"github.com/TouchFlows/mimefence/internal/verdict"
)

func TestPostScanRunsAfterResponseAndCannotChangeVerdict(t *testing.T) {
	entered := make(chan struct{})
	release := make(chan struct{})
	var (
		mu    sync.Mutex
		event PostScanEvent
		got   bool
	)
	sock := startTestServer(t, Config{
		Scan: func(context.Context, []byte) verdict.Verdict { return verdict.New(nil) },
		PostScan: func(ev PostScanEvent) {
			mu.Lock()
			event = PostScanEvent{QueueID: ev.QueueID, Raw: append([]byte(nil), ev.Raw...), Verdict: ev.Verdict}
			got = true
			mu.Unlock()
			close(entered)
			<-release
		},
	})
	c := newTestClient(t, sock)
	responses := c.message("25", "", []testHeader{{"Content-Type", "text/plain"}}, []byte("Hello"), 1)
	if responses[len(responses)-1].cmd != respContinue {
		t.Fatalf("last response = %+v, want continue", responses[len(responses)-1])
	}
	adds := addedMap(responses)
	if adds[policy.HeaderStatusName] != string(verdict.StatusClean) || adds[policy.HeaderDecisionName] != policy.DecisionContinue {
		t.Fatalf("response headers = %+v, want clean continue", adds)
	}
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("PostScan was not called")
	}
	close(release)
	mu.Lock()
	defer mu.Unlock()
	if !got || event.QueueID != "QID123" {
		t.Fatalf("event = %+v, got %v", event, got)
	}
	if !bytes.Contains(event.Raw, []byte("Hello")) || event.Verdict.Status != verdict.StatusClean {
		t.Fatalf("event raw/verdict = %q / %+v", event.Raw, event.Verdict)
	}
}

func TestPostScanNotCalledForNonExternalMail(t *testing.T) {
	var calls int
	var mu sync.Mutex
	sock := startTestServer(t, Config{
		Scan: func(context.Context, []byte) verdict.Verdict { return verdict.New(nil) },
		PostScan: func(PostScanEvent) {
			mu.Lock()
			calls++
			mu.Unlock()
		},
	})
	c := newTestClient(t, sock)
	_ = c.message("587", "", []testHeader{{"Content-Type", "text/plain"}}, []byte("Hello"), 1)
	time.Sleep(20 * time.Millisecond)
	mu.Lock()
	defer mu.Unlock()
	if calls != 0 {
		t.Fatalf("PostScan calls = %d for non-external mail", calls)
	}
}

func TestPostScanPanicIsContained(t *testing.T) {
	sock := startTestServer(t, Config{
		Scan:     func(context.Context, []byte) verdict.Verdict { return verdict.New(nil) },
		PostScan: func(PostScanEvent) { panic("hook bug") },
	})
	c := newTestClient(t, sock)
	first := c.message("25", "", []testHeader{{"Content-Type", "text/plain"}}, []byte("Hello"), 1)
	if first[len(first)-1].cmd != respContinue {
		t.Fatalf("first response = %+v", first[len(first)-1])
	}
	second := c.message("25", "", []testHeader{{"Content-Type", "text/plain"}}, []byte("Again"), 1)
	if second[len(second)-1].cmd != respContinue {
		t.Fatalf("second response = %+v, want continue after hook panic", second[len(second)-1])
	}
	if addedMap(second)[policy.HeaderStatusName] != string(verdict.StatusClean) {
		t.Fatalf("second response status = %+v", addedMap(second))
	}
}
