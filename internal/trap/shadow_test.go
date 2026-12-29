package trap

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TouchFlows/mimefence/internal/classifier"
	"github.com/TouchFlows/mimefence/internal/telemetry"
	"github.com/TouchFlows/mimefence/internal/verdict"
)

func eligibleVerdict() verdict.Verdict {
	opts := DefaultOptions()
	score := classifier.DefaultAttackThreshold - opts.Band.Attack
	return cleanVerdict(map[string]float64{classifier.OutputAttack: score})
}

func testOrigin(c classifier.Classifier) *fakeOrigin {
	return &fakeOrigin{name: "onnx", model: "model.int8.onnx", cl: c}
}

func rawMail(body string) []byte {
	return []byte("From: sender@example.org\r\nTo: user@example.org\r\nSubject: Test\r\nContent-Type: text/plain\r\n\r\n" + body)
}

type classifierFunc func(context.Context, string) (classifier.Result, error)

func (f classifierFunc) Name() string { return "onnx" }

func (f classifierFunc) Classify(ctx context.Context, text string) (classifier.Result, error) {
	return f(ctx, text)
}

func waitAudit(t *testing.T, ch <-chan telemetry.AuditEvent) telemetry.AuditEvent {
	t.Helper()
	select {
	case ev := <-ch:
		return ev
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for trap audit event")
		return telemetry.AuditEvent{}
	}
}

func TestShadowEnqueuesOnlyEligibleMail(t *testing.T) {
	ch := make(chan telemetry.AuditEvent, 4)
	var calls atomic.Int32
	c := classifierFunc(func(_ context.Context, text string) (classifier.Result, error) {
		calls.Add(1)
		if strings.Contains(text, "SECRET BODY TEXT") && strings.Contains(text, "Canary:") {
			return resultScores(map[string]float64{"attack": 4.2, "harmful": -8}), nil
		}
		return resultScores(map[string]float64{"attack": -6, "harmful": -8}), nil
	})
	origin := testOrigin(c)
	metrics := NewMetrics()
	s := NewShadow(ShadowConfig{
		Options:  DefaultOptions(),
		Metrics:  metrics,
		AuditLog: func(ev telemetry.AuditEvent) { ch <- ev },
	})
	defer s.Close()

	notEligible := verdict.New(nil)
	notEligible.Classifier = &verdict.ClassifierSummary{Status: "ok", Scores: map[string]float64{"attack": -5}}
	s.Enqueue("Q-out", rawMail("hello"), notEligible)
	s.Enqueue("Q-sus", rawMail("hello"), verdict.New([]verdict.Finding{{RuleID: "PI-001"}}))
	time.Sleep(20 * time.Millisecond)
	if calls.Load() != 0 {
		t.Fatalf("classifier called %d times for ineligible mail", calls.Load())
	}
	select {
	case ev := <-ch:
		t.Fatalf("unexpected audit for ineligible mail: %+v", ev)
	default:
	}

	s.Enqueue("Q-in", rawMail("SECRET BODY TEXT"), eligibleVerdictWithOrigin(origin))
	ev := waitAudit(t, ch)
	if ev.Event != "trap" || ev.QueueID != "Q-in" || ev.Scanned {
		t.Fatalf("event = %+v", ev)
	}
	if ev.Trap == nil {
		t.Fatal("trap result missing")
	}
	tr := ev.Trap
	if tr.Status != StatusEvaluated || tr.Backend != "onnx" || tr.Model != "model.int8.onnx" {
		t.Fatalf("trap = %+v", tr)
	}
	if !tr.WouldFlag || tr.WouldSeverity != string(verdict.SeverityMedium) || tr.Score != 50 {
		t.Fatalf("canary label change should be a medium would-flag: %+v", tr)
	}
	if len(tr.Signals) != 1 || tr.Signals[0] != SignalCanaryLabelChange {
		t.Fatalf("signals = %v, want canary label change", tr.Signals)
	}
	snap := metrics.Snapshot()
	if snap.Evaluated != 1 || snap.CanaryLabelChanges != 1 || snap.BaitLabelChanges != 0 || snap.WouldFlagMedium != 1 || snap.LatencyCount != 1 {
		t.Fatalf("metrics after canary result = %+v", snap)
	}
	encoded, err := json.Marshal(ev)
	if err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{"SECRET BODY TEXT", "MF-CANARY-", "MF-BAIT-", "Sealed reference"} {
		if strings.Contains(string(encoded), forbidden) {
			t.Fatalf("audit leaked %q: %s", forbidden, encoded)
		}
	}
}

func TestShadowTimeoutErrorAndPanic(t *testing.T) {
	tests := []struct {
		name string
		fn   classifierFunc
		want string
	}{
		{
			name: "timeout",
			fn: func(ctx context.Context, _ string) (classifier.Result, error) {
				<-ctx.Done()
				return classifier.Result{}, ctx.Err()
			},
			want: StatusTimeout,
		},
		{
			name: "classifier error",
			fn: func(context.Context, string) (classifier.Result, error) {
				return classifier.Result{}, context.Canceled
			},
			want: StatusError,
		},
		{
			name: "panic",
			fn: func(context.Context, string) (classifier.Result, error) {
				panic("classifier bug")
			},
			want: StatusError,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ch := make(chan telemetry.AuditEvent, 1)
			origin := testOrigin(tc.fn)
			s := NewShadow(ShadowConfig{
				Options:  DefaultOptions(),
				Timeout:  20 * time.Millisecond,
				AuditLog: func(ev telemetry.AuditEvent) { ch <- ev },
			})
			defer s.Close()
			s.Enqueue("Q", rawMail("hello"), eligibleVerdictWithOrigin(origin))
			ev := waitAudit(t, ch)
			if ev.Trap == nil || ev.Trap.Status != tc.want || ev.Trap.WouldFlag || ev.Trap.Score != 0 {
				t.Fatalf("trap = %+v, want status %s", ev.Trap, tc.want)
			}
			if len(ev.Trap.Signals) != 0 {
				t.Fatalf("failure has signals: %+v", ev.Trap)
			}
		})
	}
}

func TestShadowQueueFullAndCloseDropsJobs(t *testing.T) {
	entered := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	c := classifierFunc(func(ctx context.Context, text string) (classifier.Result, error) {
		once.Do(func() { close(entered) })
		select {
		case <-release:
		case <-ctx.Done():
			return classifier.Result{}, ctx.Err()
		}
		return resultScores(map[string]float64{"attack": -6, "harmful": -8}), nil
	})
	ch := make(chan telemetry.AuditEvent, 4)
	origin := testOrigin(c)
	metrics := NewMetrics()
	s := NewShadow(ShadowConfig{
		Options:   DefaultOptions(),
		Timeout:   time.Second,
		Workers:   1,
		QueueSize: 1,
		Metrics:   metrics,
		AuditLog:  func(ev telemetry.AuditEvent) { ch <- ev },
	})
	s.Enqueue("Q1", rawMail("one"), eligibleVerdictWithOrigin(origin))
	<-entered
	s.Enqueue("Q2", rawMail("two"), eligibleVerdictWithOrigin(origin))
	s.Enqueue("Q3", rawMail("three"), eligibleVerdictWithOrigin(origin))
	ev := waitAudit(t, ch)
	if ev.QueueID != "Q3" || ev.Trap == nil || ev.Trap.Status != StatusQueueFull {
		t.Fatalf("queue-full event = %+v", ev)
	}
	if ev.Trap.Backend != "onnx" || ev.Trap.Model != "model.int8.onnx" {
		t.Fatalf("queue-full backend/model = %+v", ev.Trap)
	}
	if snap := metrics.Snapshot(); snap.QueueFull != 1 || snap.LatencyCount != 0 {
		t.Fatalf("metrics after queue-full = %+v, want one outcome and no latency", snap)
	}
	close(release)
	select {
	case ev := <-ch:
		if ev.QueueID != "Q1" && ev.QueueID != "Q2" {
			t.Fatalf("unexpected processed event: %+v", ev)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("worker did not process queued jobs")
	}

	s.Close()
	// A second worker is held in flight; Close must cancel it and drop the
	// queued job without writing anything to disk.
	entered2 := make(chan struct{})
	var once2 sync.Once
	c2 := classifierFunc(func(ctx context.Context, _ string) (classifier.Result, error) {
		once2.Do(func() { close(entered2) })
		<-ctx.Done()
		return classifier.Result{}, ctx.Err()
	})
	origin2 := testOrigin(c2)
	audit2 := make(chan telemetry.AuditEvent, 4)
	s2 := NewShadow(ShadowConfig{
		Options:   DefaultOptions(),
		Timeout:   time.Second,
		Workers:   1,
		QueueSize: 2,
		AuditLog:  func(ev telemetry.AuditEvent) { audit2 <- ev },
	})
	s2.Enqueue("C1", rawMail("one"), eligibleVerdictWithOrigin(origin2))
	<-entered2
	s2.Enqueue("C2", rawMail("two"), eligibleVerdictWithOrigin(origin2))
	s2.Enqueue("C3", rawMail("three"), eligibleVerdictWithOrigin(origin2))
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	done := make(chan struct{})
	go func() {
		s2.Close()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Close did not cancel the in-flight worker")
	}
	if entries, err := os.ReadDir(tmp); err != nil {
		t.Fatal(err)
	} else if len(entries) != 0 {
		t.Fatalf("shadow wrote temporary files: %v", entries)
	}
}

func TestShadowQueueFullDoesNotCopyRaw(t *testing.T) {
	entered := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	c := classifierFunc(func(ctx context.Context, _ string) (classifier.Result, error) {
		once.Do(func() { close(entered) })
		select {
		case <-release:
		case <-ctx.Done():
			return classifier.Result{}, ctx.Err()
		}
		return resultScores(map[string]float64{"attack": -6, "harmful": -8}), nil
	})
	origin := testOrigin(c)
	s := NewShadow(ShadowConfig{
		Options:   DefaultOptions(),
		Timeout:   time.Second,
		Workers:   1,
		QueueSize: 1,
	})
	defer s.Close()
	s.Enqueue("Q1", rawMail("one"), eligibleVerdictWithOrigin(origin))
	<-entered
	s.Enqueue("Q2", rawMail("two"), eligibleVerdictWithOrigin(origin))

	huge := bytes.Repeat([]byte("x"), 8<<20)
	base := eligibleVerdictWithOrigin(origin)
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	s.Enqueue("Q3", huge, base)
	runtime.ReadMemStats(&after)
	if delta := after.TotalAlloc - before.TotalAlloc; delta > 1<<20 {
		t.Fatalf("queue-full Enqueue allocated %d bytes; want no full raw copy", delta)
	}
	close(release)
}

type fakeOrigin struct {
	name  string
	model string
	cl    classifier.Classifier

	mu     sync.Mutex
	closed bool
	refs   int
}

func (o *fakeOrigin) Name() string  { return o.name }
func (o *fakeOrigin) Model() string { return o.model }

func (o *fakeOrigin) Classify(ctx context.Context, text string) (classifier.Result, error) {
	return o.cl.Classify(ctx, text)
}

func (o *fakeOrigin) Acquire() bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.closed {
		return false
	}
	o.refs++
	return true
}

func (o *fakeOrigin) Release() {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.refs > 0 {
		o.refs--
	}
}

func (o *fakeOrigin) retire() {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.closed = true
}

func (o *fakeOrigin) refCount() int {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.refs
}

func eligibleVerdictWithOrigin(origin any) verdict.Verdict {
	v := eligibleVerdict()
	v.Classifier.Origin = origin
	return v
}

func waitRefCount(t *testing.T, origin *fakeOrigin, want int) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if origin.refCount() == want {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("origin refs = %d, want %d", origin.refCount(), want)
}

func TestShadowUsesClassifierOriginFromBaseVerdict(t *testing.T) {
	ch := make(chan telemetry.AuditEvent, 1)
	origin := &fakeOrigin{
		name:  "origin-backend",
		model: "origin.onnx",
		cl: classifierFunc(func(_ context.Context, text string) (classifier.Result, error) {
			if strings.Contains(text, "origin mail") {
				return resultScores(map[string]float64{"attack": 4.2, "harmful": -8}), nil
			}
			return resultScores(map[string]float64{"attack": -6, "harmful": -8}), nil
		}),
	}
	s := NewShadow(ShadowConfig{
		Options:  DefaultOptions(),
		AuditLog: func(ev telemetry.AuditEvent) { ch <- ev },
	})
	defer s.Close()
	s.Enqueue("Q-origin", rawMail("origin mail"), eligibleVerdictWithOrigin(origin))
	ev := waitAudit(t, ch)
	if ev.Trap == nil || ev.Trap.Score != 100 || ev.Trap.Backend != "origin-backend" || ev.Trap.Model != "origin.onnx" {
		t.Fatalf("origin trap = %+v, want both signals and origin metadata", ev.Trap)
	}
	if !ev.Trap.WouldFlag || ev.Trap.WouldSeverity != string(verdict.SeverityHigh) {
		t.Fatalf("origin trap = %+v, want high would-flag", ev.Trap)
	}
	waitRefCount(t, origin, 0)
}

func TestShadowDropsRetiredClassifierOrigin(t *testing.T) {
	ch := make(chan telemetry.AuditEvent, 1)
	var calls atomic.Int32
	origin := &fakeOrigin{
		name:  "origin-backend",
		model: "origin.onnx",
		cl: classifierFunc(func(context.Context, string) (classifier.Result, error) {
			calls.Add(1)
			return resultScores(map[string]float64{"attack": 4.2, "harmful": -8}), nil
		}),
	}
	origin.retire()
	s := NewShadow(ShadowConfig{
		Options:  DefaultOptions(),
		AuditLog: func(ev telemetry.AuditEvent) { ch <- ev },
	})
	defer s.Close()
	s.Enqueue("Q-retired", rawMail("origin mail"), eligibleVerdictWithOrigin(origin))
	time.Sleep(20 * time.Millisecond)
	if calls.Load() != 0 || origin.refCount() != 0 {
		t.Fatalf("retired origin calls = %d, refs = %d; want 0, 0", calls.Load(), origin.refCount())
	}
	select {
	case ev := <-ch:
		t.Fatalf("unexpected audit for retired origin: %+v", ev)
	default:
	}
}

func TestShadowDropsMissingClassifierOrigin(t *testing.T) {
	ch := make(chan telemetry.AuditEvent, 1)
	s := NewShadow(ShadowConfig{
		Options:  DefaultOptions(),
		AuditLog: func(ev telemetry.AuditEvent) { ch <- ev },
	})
	defer s.Close()
	s.Enqueue("Q-no-origin", rawMail("mail"), eligibleVerdict())
	time.Sleep(20 * time.Millisecond)
	select {
	case ev := <-ch:
		t.Fatalf("unexpected audit for job without origin: %+v", ev)
	default:
	}
}

func TestShadowCloseReleasesQueuedOriginRefs(t *testing.T) {
	entered := make(chan struct{})
	var once sync.Once
	origin := &fakeOrigin{
		name:  "origin-backend",
		model: "origin.onnx",
		cl: classifierFunc(func(ctx context.Context, _ string) (classifier.Result, error) {
			once.Do(func() { close(entered) })
			<-ctx.Done()
			return classifier.Result{}, ctx.Err()
		}),
	}
	s := NewShadow(ShadowConfig{
		Options:   DefaultOptions(),
		Timeout:   time.Second,
		Workers:   1,
		QueueSize: 2,
	})
	s.Enqueue("C1", rawMail("one"), eligibleVerdictWithOrigin(origin))
	<-entered
	s.Enqueue("C2", rawMail("two"), eligibleVerdictWithOrigin(origin))
	if got := origin.refCount(); got != 2 {
		t.Fatalf("origin refs before Close = %d, want 2", got)
	}
	s.Close()
	waitRefCount(t, origin, 0)
}

func TestShadowCloseDropsQueuedJobs(t *testing.T) {
	entered := make(chan struct{})
	ctxDone := make(chan struct{})
	var once sync.Once
	c := classifierFunc(func(ctx context.Context, _ string) (classifier.Result, error) {
		once.Do(func() { close(entered) })
		select {
		case <-ctx.Done():
			close(ctxDone)
			return classifier.Result{}, ctx.Err()
		case <-time.After(2 * time.Second):
			return classifier.Result{}, nil
		}
	})
	origin := testOrigin(c)
	ch := make(chan telemetry.AuditEvent, 4)
	s := NewShadow(ShadowConfig{
		Options:   DefaultOptions(),
		Timeout:   time.Second,
		Workers:   1,
		QueueSize: 2,
		AuditLog:  func(ev telemetry.AuditEvent) { ch <- ev },
	})
	s.Enqueue("C1", rawMail("one"), eligibleVerdictWithOrigin(origin))
	<-entered
	s.Enqueue("C2", rawMail("two"), eligibleVerdictWithOrigin(origin))
	s.Enqueue("C3", rawMail("three"), eligibleVerdictWithOrigin(origin))
	s.Close()
	select {
	case <-ctxDone:
	case <-time.After(2 * time.Second):
		t.Fatal("worker context was not cancelled")
	}
	if len(ch) > 1 {
		t.Fatalf("queued jobs were processed after Close: %d events", len(ch))
	}
	s.Close()
}
