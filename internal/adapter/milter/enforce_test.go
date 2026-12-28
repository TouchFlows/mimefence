package milter

import (
	"context"
	"sync/atomic"
	"testing"

	"github.com/TouchFlows/mimefence/internal/policy"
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
