package main

import (
	"io"
	"net"
	"net/http/httptest"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/TouchFlows/mimefence/internal/adapter/milter"
	"github.com/TouchFlows/mimefence/internal/trap"
	"github.com/TouchFlows/mimefence/internal/verdict"
)

func TestWriteMetrics(t *testing.T) {
	m := milter.Metrics{
		Scans:         4,
		Clean:         2,
		Suspicious:    1,
		Unavailable:   1,
		Rejected:      1,
		Quarantined:   0,
		Tempfailed:    2,
		DurationCount: 3,
		DurationSumMs: 1065,
		DurationBuckets: []milter.DurationBucket{
			{UpperBoundMs: 10, Count: 1},
			{UpperBoundMs: 50, Count: 0},
			{UpperBoundMs: 100, Count: 1},
			{UpperBoundMs: 1000, Count: 0},
			{UpperBoundMs: 30000, Count: 1},
		},
		RuleMatches: []milter.RuleMatchCount{
			{Mode: "enforce", RuleID: "PI-001", Count: 1},
			{Mode: "shadow", RuleID: "PI-001", Count: 2},
		},
		Decisions: []milter.DecisionCount{
			{Mode: "enforce", Decision: "reject", Count: 1},
			{Mode: "shadow", Decision: "continue", Count: 3},
		},
	}
	trapSnap := trap.MetricsSnapshot{
		Evaluated:          3,
		Skipped:            1,
		Timeout:            1,
		Error:              1,
		QueueFull:          2,
		CanaryLabelChanges: 2,
		BaitLabelChanges:   1,
		WouldFlagMedium:    1,
		WouldFlagHigh:      1,
		LatencyCount:       5,
		LatencySumMs:       1065,
		LatencyBuckets: []trap.LatencyBucket{
			{UpperBoundMs: 10, Count: 1},
			{UpperBoundMs: 50, Count: 0},
			{UpperBoundMs: 100, Count: 1},
			{UpperBoundMs: 1000, Count: 2},
			{UpperBoundMs: 5000, Count: 1},
		},
	}
	var b strings.Builder
	writeMetrics(&b, m, trapSnap, 123456789)
	out := b.String()
	for _, want := range []string{
		"mimefence_milter_scans_total 4\n",
		"mimefence_milter_unavailable_total 1\n",
		"mimefence_milter_tempfailed_total 2\n",
		"# TYPE mimefence_process_resident_memory_bytes gauge\n",
		"mimefence_process_resident_memory_bytes 123456789\n",
		"mimefence_milter_scan_duration_ms_bucket{le=\"10\"} 1\n",
		"mimefence_milter_scan_duration_ms_bucket{le=\"50\"} 1\n",
		"mimefence_milter_scan_duration_ms_bucket{le=\"100\"} 2\n",
		"mimefence_milter_scan_duration_ms_bucket{le=\"1000\"} 2\n",
		"mimefence_milter_scan_duration_ms_bucket{le=\"30000\"} 3\n",
		"mimefence_milter_scan_duration_ms_sum 1065\n",
		"mimefence_milter_scan_duration_ms_count 3\n",
		`mimefence_milter_rule_matches_total{mode="enforce",rule="PI-001"} 1` + "\n",
		`mimefence_milter_rule_matches_total{mode="shadow",rule="PI-001"} 2` + "\n",
		`mimefence_milter_decisions_total{mode="enforce",decision="reject"} 1` + "\n",
		`mimefence_milter_decisions_total{mode="shadow",decision="continue"} 3` + "\n",
		"mimefence_trap_outcomes_total{status=\"evaluated\"} 3\n",
		"mimefence_trap_outcomes_total{status=\"skipped\"} 1\n",
		"mimefence_trap_outcomes_total{status=\"timeout\"} 1\n",
		"mimefence_trap_outcomes_total{status=\"error\"} 1\n",
		"mimefence_trap_outcomes_total{status=\"queue_full\"} 2\n",
		"mimefence_trap_label_changes_total{signal=\"canary\"} 2\n",
		"mimefence_trap_label_changes_total{signal=\"bait\"} 1\n",
		"mimefence_trap_would_flag_total{severity=\"medium\"} 1\n",
		"mimefence_trap_would_flag_total{severity=\"high\"} 1\n",
		"mimefence_trap_latency_ms_bucket{le=\"10\"} 1\n",
		"mimefence_trap_latency_ms_bucket{le=\"100\"} 2\n",
		"mimefence_trap_latency_ms_bucket{le=\"1000\"} 4\n",
		"mimefence_trap_latency_ms_bucket{le=\"5000\"} 5\n",
		"mimefence_trap_latency_ms_sum 1065\n",
		"mimefence_trap_latency_ms_count 5\n",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("metrics output missing %q:\n%s", want, out)
		}
	}
}

func TestWriteMetricsEscapesLabels(t *testing.T) {
	m := milter.Metrics{
		RuleMatches: []milter.RuleMatchCount{{Mode: `sh\adow`, RuleID: "PI-\"1\"\n", Count: 1}},
		Decisions:   []milter.DecisionCount{{Mode: "shadow", Decision: "continue", Count: 1}},
	}
	var b strings.Builder
	writeMetrics(&b, m, trap.MetricsSnapshot{}, 0)
	out := b.String()
	for _, want := range []string{
		`mimefence_milter_rule_matches_total{mode="sh\\adow",rule="PI-\"1\"\n"} 1` + "\n",
		`mimefence_milter_decisions_total{mode="shadow",decision="continue"} 1` + "\n",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("metrics output missing %q:\n%s", want, out)
		}
	}
}

func TestMetricsHandler(t *testing.T) {
	srv, err := milter.New(milter.Config{})
	if err != nil {
		t.Fatal(err)
	}
	tm := trap.NewMetrics()
	tm.Record(trap.Result{
		Status:        trap.StatusEvaluated,
		Signals:       []string{trap.SignalCanaryLabelChange},
		WouldFlag:     true,
		WouldSeverity: verdict.SeverityMedium,
	}, 42*time.Millisecond)
	req := httptest.NewRequest("GET", "/metrics", nil)
	rec := httptest.NewRecorder()
	newMetricsHandler(srv, tm).ServeHTTP(rec, req)
	resp := rec.Result()
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	out := string(body)
	for _, want := range []string{
		"mimefence_milter_scans_total 0",
		"mimefence_process_resident_memory_bytes ",
		"mimefence_trap_outcomes_total{status=\"evaluated\"} 1",
		"mimefence_trap_label_changes_total{signal=\"canary\"} 1",
		"mimefence_trap_would_flag_total{severity=\"medium\"} 1",
		"mimefence_trap_latency_ms_sum 42",
		"mimefence_trap_latency_ms_count 1",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("body missing %q:\n%s", want, out)
		}
	}
}

func TestProcessRSSBytes(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("reads /proc/self/statm")
	}
	rss, err := processRSSBytes()
	if err != nil {
		t.Fatal(err)
	}
	if rss == 0 {
		t.Fatal("resident memory = 0")
	}
}

func TestMetricsServerApplyMovesAndKeepsOldOnFailure(t *testing.T) {
	srv, err := milter.New(milter.Config{})
	if err != nil {
		t.Fatal(err)
	}
	ms := newMetricsServer(srv, trap.NewMetrics(), nil)
	t.Cleanup(ms.Close)
	addrA := freeTCPAddr(t)
	addrB := freeTCPAddr(t)
	if err := ms.Apply(addrA); err != nil {
		t.Fatal(err)
	}
	if body, err := fetchMetrics(addrA); err != nil || !strings.Contains(body, "mimefence_milter_scans_total") {
		t.Fatalf("metrics on %s: body %q, err %v", addrA, body, err)
	}
	if err := ms.Apply(addrB); err != nil {
		t.Fatal(err)
	}
	if _, err := fetchMetrics(addrB); err != nil {
		t.Fatalf("metrics on %s after move: %v", addrB, err)
	}
	waitFor(t, "old metrics listener to stop", func() bool {
		_, err := fetchMetrics(addrA)
		return err != nil
	})
	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	if err := ms.Apply(busy.Addr().String()); err == nil {
		t.Fatal("Apply accepted a busy address")
	}
	if _, err := fetchMetrics(addrB); err != nil {
		t.Fatalf("metrics on %s after failed move: %v", addrB, err)
	}
	if err := ms.Apply(""); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "metrics listener to stop", func() bool {
		_, err := fetchMetrics(addrB)
		return err != nil
	})
}

func TestMetricsHTTPServerTimeouts(t *testing.T) {
	srv, err := milter.New(milter.Config{})
	if err != nil {
		t.Fatal(err)
	}
	httpSrv := newMetricsHTTPServer("127.0.0.1:0", srv, trap.NewMetrics())
	if httpSrv.Addr != "127.0.0.1:0" || httpSrv.Handler == nil {
		t.Fatalf("server = %+v", httpSrv)
	}
	if httpSrv.ReadHeaderTimeout <= 0 || httpSrv.ReadTimeout <= 0 || httpSrv.WriteTimeout <= 0 || httpSrv.IdleTimeout <= 0 {
		t.Fatalf("timeouts must all be positive: header=%s read=%s write=%s idle=%s",
			httpSrv.ReadHeaderTimeout, httpSrv.ReadTimeout, httpSrv.WriteTimeout, httpSrv.IdleTimeout)
	}
}
