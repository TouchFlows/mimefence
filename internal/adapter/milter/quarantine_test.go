package milter

import (
	"context"
	"sync"
	"testing"

	"github.com/TouchFlows/mimefence/internal/policy"
	"github.com/TouchFlows/mimefence/internal/telemetry"
	"github.com/TouchFlows/mimefence/internal/verdict"
)

func TestQuarantineModeRespectsBlockThreshold(t *testing.T) {
	tests := []struct {
		name           string
		ruleID         string
		severity       verdict.Severity
		minSeverity    string
		blockRules     []string
		wantDecision   string
		wantQuarantine uint64
	}{
		{
			name:           "medium_below_high",
			ruleID:         "UNI-ZW",
			severity:       verdict.SeverityMedium,
			minSeverity:    string(verdict.SeverityHigh),
			wantDecision:   policy.DecisionContinue,
			wantQuarantine: 0,
		},
		{
			name:           "high_at_high",
			ruleID:         "PI-001",
			severity:       verdict.SeverityHigh,
			minSeverity:    string(verdict.SeverityHigh),
			wantDecision:   policy.DecisionQuarantine,
			wantQuarantine: 1,
		},
		{
			name:           "medium_default",
			ruleID:         "UNI-ZW",
			severity:       verdict.SeverityMedium,
			wantDecision:   policy.DecisionQuarantine,
			wantQuarantine: 1,
		},
		{
			name:           "outside_block_rules",
			ruleID:         "PI-001",
			severity:       verdict.SeverityHigh,
			minSeverity:    string(verdict.SeverityHigh),
			blockRules:     []string{"CLF-001"},
			wantDecision:   policy.DecisionContinue,
			wantQuarantine: 0,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var mu sync.Mutex
			var events []telemetry.AuditEvent
			srv, sock := startTestServerWithServer(t, Config{
				Mode:             policy.ModeQuarantine,
				BlockMinSeverity: tc.minSeverity,
				BlockRules:       tc.blockRules,
				AuditLog: func(e telemetry.AuditEvent) {
					mu.Lock()
					events = append(events, e)
					mu.Unlock()
				},
				Scan: func(context.Context, []byte) verdict.Verdict {
					return verdict.New([]verdict.Finding{{RuleID: tc.ruleID, Severity: tc.severity}})
				},
			})
			c := newTestClient(t, sock)
			responses := c.message("25", "", []testHeader{{"Content-Type", "text/plain"}}, []byte("Hello"), 1)
			if responses[len(responses)-1].cmd != respContinue {
				t.Fatalf("last response = %q, want continue", responses[len(responses)-1].cmd)
			}
			adds := addedMap(responses)
			if adds[policy.HeaderModeName] != policy.ModeQuarantine {
				t.Fatalf("mode = %q, want quarantine", adds[policy.HeaderModeName])
			}
			if adds[policy.HeaderStatusName] != string(verdict.StatusSuspicious) {
				t.Fatalf("status = %q, want suspicious", adds[policy.HeaderStatusName])
			}
			if adds[policy.HeaderDecisionName] != tc.wantDecision {
				t.Fatalf("decision = %q, want %q (adds: %+v)", adds[policy.HeaderDecisionName], tc.wantDecision, adds)
			}
			mu.Lock()
			if len(events) != 1 {
				mu.Unlock()
				t.Fatalf("audit events = %d, want 1", len(events))
			}
			decision := events[0].Decision
			mu.Unlock()
			if decision != tc.wantDecision {
				t.Fatalf("audit decision = %q, want %q", decision, tc.wantDecision)
			}
			if got := srv.Metrics().Quarantined; got != tc.wantQuarantine {
				t.Fatalf("quarantined metric = %d, want %d", got, tc.wantQuarantine)
			}
		})
	}
}

func TestQuarantineRecipientBlockThresholdOverride(t *testing.T) {
	sock := startTestServer(t, Config{
		Mode:             policy.ModeQuarantine,
		BlockMinSeverity: string(verdict.SeverityMedium),
		Scan: func(context.Context, []byte) verdict.Verdict {
			return verdict.New([]verdict.Finding{{RuleID: "UNI-ZW", Severity: verdict.SeverityMedium}})
		},
		RecipientPolicies: []policy.RecipientRule{
			{Pattern: "@example.com", Mode: policy.ModeQuarantine, BlockMinSeverity: string(verdict.SeverityHigh)},
		},
	})
	c := newTestClient(t, sock)
	c.envelopeTo("25", "", "<user@example.com>")
	c.expectContinue(cmdData, nil)
	c.header(testHeader{"From", "a@b.com"})
	c.expectContinue(cmdEOH, nil)
	c.expectContinue(cmdBody, []byte("hello"))
	responses := c.eom()
	if responses[len(responses)-1].cmd != respContinue {
		t.Fatalf("last response = %q, want continue", responses[len(responses)-1].cmd)
	}
	adds := addedMap(responses)
	if adds[policy.HeaderDecisionName] != policy.DecisionContinue {
		t.Fatalf("decision = %q, want continue (adds: %+v)", adds[policy.HeaderDecisionName], adds)
	}
}
