package milter

import (
	"bytes"
	"context"
	"net"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/TouchFlows/mimefence/internal/policy"
	"github.com/TouchFlows/mimefence/internal/verdict"
)

func TestRecordDurationHistogram(t *testing.T) {
	srv, err := New(Config{})
	if err != nil {
		t.Fatal(err)
	}
	srv.recordDuration(5 * time.Millisecond)
	srv.recordDuration(60 * time.Millisecond)
	srv.recordDuration(time.Second)

	m := srv.Metrics()
	if m.DurationCount != 3 {
		t.Fatalf("duration count = %d, want 3", m.DurationCount)
	}
	if m.DurationSumMs != 1065 {
		t.Fatalf("duration sum ms = %d, want 1065", m.DurationSumMs)
	}
	if len(m.DurationBuckets) != len(scanDurationBucketsMs)+1 {
		t.Fatalf("bucket len = %d, want %d", len(m.DurationBuckets), len(scanDurationBucketsMs)+1)
	}
	// 5ms -> <=10, 60ms -> <=100, 1000ms -> <=1000.
	perBucket := map[float64]uint64{}
	for _, b := range m.DurationBuckets {
		perBucket[b.UpperBoundMs] = b.Count
	}
	if perBucket[10] != 1 || perBucket[100] != 1 || perBucket[1000] != 1 {
		t.Fatalf("buckets = %+v", m.DurationBuckets)
	}
}

func TestMetricRuleID(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{"empty", "", ""},
		{"spaces", " \t\n", ""},
		{"normal", " PI-001 ", "PI-001"},
		{"control", "PI-\x00\t\n001", "PI-???001"},
		{"non-ascii", "PÍ-规则", "P?-??"},
		{"long", strings.Repeat("A", 70), strings.Repeat("A", 64)},
		{"long non-ascii", strings.Repeat("é", 70), strings.Repeat("?", 64)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := metricRuleID(tt.in); got != tt.want {
				t.Fatalf("metricRuleID(%q) = %q, want %q", tt.in, got, tt.want)
			}
		})
	}
}

func TestRuleAndDecisionMetrics(t *testing.T) {
	scan := func(_ context.Context, raw []byte) verdict.Verdict {
		if bytes.Contains(raw, []byte("two-rules")) {
			return verdict.New([]verdict.Finding{
				{RuleID: "PI-001", Severity: verdict.SeverityMedium},
				{RuleID: "PI-001", Severity: verdict.SeverityHigh},
				{RuleID: `CLF-002"`, Severity: verdict.SeverityMedium},
			})
		}
		return verdict.New([]verdict.Finding{{RuleID: "PI-001", Severity: verdict.SeverityMedium}})
	}
	srv, err := New(Config{Mode: policy.ModeEnforce, Scan: scan})
	if err != nil {
		t.Fatal(err)
	}
	sock := filepath.Join(t.TempDir(), "mimefence.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ctx, ln) }()
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Error("milter server did not stop")
		}
	})

	c := newTestClient(t, sock)
	responses := c.message("25", "", []testHeader{{"Content-Type", "text/plain"}}, []byte("two-rules"), 1)
	if responses[len(responses)-1].cmd != respReject {
		t.Fatalf("enforce response = %q, want reject", responses[len(responses)-1].cmd)
	}
	// Non-external mail is not scanned and must not add rule or decision counts.
	c.message("587", "", []testHeader{{"Content-Type", "text/plain"}}, []byte("two-rules"), 1)
	if err := srv.Update(Config{Mode: policy.ModeShadow}); err != nil {
		t.Fatal(err)
	}
	responses = c.message("25", "", []testHeader{{"Content-Type", "text/plain"}}, []byte("one-rule"), 1)
	if responses[len(responses)-1].cmd != respContinue {
		t.Fatalf("shadow response = %q, want continue", responses[len(responses)-1].cmd)
	}

	m := srv.Metrics()
	wantRules := []RuleMatchCount{
		{Mode: "enforce", RuleID: `CLF-002"`, Count: 1},
		{Mode: "enforce", RuleID: "PI-001", Count: 1},
		{Mode: "shadow", RuleID: "PI-001", Count: 1},
	}
	if !reflect.DeepEqual(m.RuleMatches, wantRules) {
		t.Fatalf("rule matches = %+v, want %+v", m.RuleMatches, wantRules)
	}
	wantDecisions := []DecisionCount{
		{Mode: "enforce", Decision: "reject", Count: 1},
		{Mode: "shadow", Decision: "continue", Count: 1},
	}
	if !reflect.DeepEqual(m.Decisions, wantDecisions) {
		t.Fatalf("decisions = %+v, want %+v", m.Decisions, wantDecisions)
	}
}
