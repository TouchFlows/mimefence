package milter

import (
	"context"
	"net"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TouchFlows/mimefence/internal/policy"
	"github.com/TouchFlows/mimefence/internal/telemetry"
	"github.com/TouchFlows/mimefence/internal/verdict"
)

func TestEnforceModeRejectsSuspicious(t *testing.T) {
	sock := startTestServer(t, Config{
		Mode: policy.ModeEnforce,
		Scan: realScan,
	})
	headers, body := loadFixture(t, "testdata/attacks/hidden-instruction.eml")
	c := newTestClient(t, sock)
	c.envelope("25", "")
	c.expectContinue(cmdData, nil)
	for _, h := range headers {
		c.header(h)
	}
	c.expectContinue(cmdEOH, nil)
	if len(body) > 0 {
		c.expectContinue(cmdBody, body)
	}
	c.send(cmdBodyEOM, nil)
	foundReject := false
	for {
		cmd, _ := c.read()
		if cmd == respReject {
			foundReject = true
			break
		}
		if cmd == respContinue {
			break
		}
	}
	if !foundReject {
		t.Fatalf("EOM responses did not include a reject")
	}
}

func TestEnforceModeBlocksOnlyAtThreshold(t *testing.T) {
	mediumFinding := func(context.Context, []byte) verdict.Verdict {
		return verdict.New([]verdict.Finding{{RuleID: "PI-001", Severity: verdict.SeverityMedium}})
	}
	sock := startTestServer(t, Config{
		Mode:             policy.ModeEnforce,
		BlockMinSeverity: string(verdict.SeverityHigh),
		Scan:             mediumFinding,
	})
	c := newTestClient(t, sock)
	responses := c.message("25", "", []testHeader{{"Content-Type", "text/plain"}}, []byte("Hello"), 1)
	if responses[len(responses)-1].cmd != respContinue {
		t.Fatalf("medium finding below high threshold: last response = %q, want continue", responses[len(responses)-1].cmd)
	}
	adds := addedMap(responses)
	if adds[policy.HeaderStatusName] != string(verdict.StatusSuspicious) {
		t.Fatalf("medium finding below high threshold: status = %q, want suspicious", adds[policy.HeaderStatusName])
	}
	if adds[policy.HeaderDecisionName] != policy.DecisionContinue {
		t.Fatalf("medium finding below high threshold: decision = %q, want continue (adds: %+v)", adds[policy.HeaderDecisionName], adds)
	}

	sockHigh := startTestServer(t, Config{
		Mode:             policy.ModeEnforce,
		BlockMinSeverity: string(verdict.SeverityHigh),
		Scan: func(context.Context, []byte) verdict.Verdict {
			return verdict.New([]verdict.Finding{{RuleID: "PI-002", Severity: verdict.SeverityHigh}})
		},
	})
	c2 := newTestClient(t, sockHigh)
	responses2 := c2.message("25", "", []testHeader{{"Content-Type", "text/plain"}}, []byte("Hello"), 1)
	if responses2[len(responses2)-1].cmd != respReject {
		t.Fatalf("high finding: last response = %q, want reject", responses2[len(responses2)-1].cmd)
	}
	adds2 := addedMap(responses2)
	if adds2[policy.HeaderStatusName] != string(verdict.StatusSuspicious) || adds2[policy.HeaderDecisionName] != policy.DecisionReject {
		t.Fatalf("high finding: status/decision = %q/%q, want suspicious/reject (adds: %+v)", adds2[policy.HeaderStatusName], adds2[policy.HeaderDecisionName], adds2)
	}
}

func TestEnforceModeBlockRules(t *testing.T) {
	sock := startTestServer(t, Config{
		Mode:       policy.ModeEnforce,
		BlockRules: []string{"CLF-001"},
		Scan: func(context.Context, []byte) verdict.Verdict {
			return verdict.New([]verdict.Finding{{RuleID: "PI-001", Severity: verdict.SeverityHigh}})
		},
	})
	c := newTestClient(t, sock)
	responses := c.message("25", "", []testHeader{{"Content-Type", "text/plain"}}, []byte("Hello"), 1)
	if responses[len(responses)-1].cmd != respContinue {
		t.Fatalf("unlisted rule: last response = %q, want continue", responses[len(responses)-1].cmd)
	}
	adds := addedMap(responses)
	if adds[policy.HeaderStatusName] != string(verdict.StatusSuspicious) || adds[policy.HeaderDecisionName] != policy.DecisionContinue {
		t.Fatalf("unlisted rule: status/decision = %q/%q, want suspicious/continue (adds: %+v)", adds[policy.HeaderStatusName], adds[policy.HeaderDecisionName], adds)
	}
}

func TestUnavailableActionTempfail(t *testing.T) {
	var mu sync.Mutex
	var events []telemetry.AuditEvent
	srv, err := New(Config{
		Mode:              policy.ModeShadow,
		UnavailableAction: policy.UnavailableTempfail,
		Scan: func(context.Context, []byte) verdict.Verdict {
			return verdict.Unavailable()
		},
		AuditLog: func(e telemetry.AuditEvent) {
			mu.Lock()
			events = append(events, e)
			mu.Unlock()
		},
	})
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
	responses := c.message("25", "", []testHeader{{"Content-Type", "text/plain"}}, []byte("Hello"), 1)
	if responses[len(responses)-1].cmd != respTempfail {
		t.Fatalf("unavailable response = %+v, want tempfail", responses[len(responses)-1])
	}
	for _, r := range responses {
		if r.cmd == respAddHeader {
			t.Fatalf("tempfailed message got add-header response: %+v", r)
		}
	}
	if got := srv.Metrics().Tempfailed; got != 1 {
		t.Fatalf("tempfailed metric = %d, want 1", got)
	}

	// Non-external mail is not scanned and must still continue.
	nonExternal := c.message("587", "", []testHeader{{"Content-Type", "text/plain"}}, []byte("Hello"), 1)
	if nonExternal[len(nonExternal)-1].cmd != respContinue {
		t.Fatalf("non-external response = %+v, want continue", nonExternal[len(nonExternal)-1])
	}
	if got := srv.Metrics().Tempfailed; got != 1 {
		t.Fatalf("tempfailed metric after non-external mail = %d, want 1", got)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(events) != 2 {
		t.Fatalf("audit events = %d, want 2", len(events))
	}
	if events[0].Decision != policy.DecisionTempfail || events[0].Status != string(verdict.StatusUnavailable) || events[0].HeadersAdded {
		t.Fatalf("external event = %+v, want tempfail unavailable with no headers", events[0])
	}
	if events[1].Decision != policy.DecisionContinue {
		t.Fatalf("non-external event decision = %q, want continue", events[1].Decision)
	}
}

func TestEnforceModeContinuesClean(t *testing.T) {
	var scanned int32
	sock := startTestServer(t, Config{
		Mode: policy.ModeEnforce,
		Scan: func(context.Context, []byte) verdict.Verdict {
			atomic.AddInt32(&scanned, 1)
			return verdict.New(nil)
		},
	})
	c := newTestClient(t, sock)
	responses := c.message("25", "", []testHeader{
		{"From", "alice@example.org"},
		{"Content-Type", "text/plain; charset=utf-8"},
	}, []byte("Hello Bob, no action needed."), 1)
	if got := atomic.LoadInt32(&scanned); got != 1 {
		t.Fatalf("scan calls = %d, want 1", got)
	}
	adds := addedMap(responses)
	if adds[policy.HeaderStatusName] != string(verdict.StatusClean) {
		t.Fatalf("status = %q, want clean (adds: %+v)", adds[policy.HeaderStatusName], adds)
	}
	if responses[len(responses)-1].cmd != respContinue {
		t.Fatalf("last response = %+v, want continue", responses[len(responses)-1])
	}
}
