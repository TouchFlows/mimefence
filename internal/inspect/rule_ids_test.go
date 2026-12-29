package inspect

import (
	"testing"

	"github.com/TouchFlows/mimefence/internal/classifier"
	"github.com/TouchFlows/mimefence/internal/policy"
	"github.com/TouchFlows/mimefence/internal/trap"
)

func TestKnownRuleIDsMatchScannerRules(t *testing.T) {
	emitted := make(map[string]bool)
	for _, rule := range patternRules {
		emitted[rule.ID] = true
	}
	for _, f := range scanUnicode("a\u200Bb \u202E \U000E0020") {
		emitted[f.RuleID] = true
	}
	for name := range classifier.DefaultThresholds() {
		if id, _, ok := classifierFinding(name); ok {
			emitted[id] = true
		}
	}
	emitted[trap.RuleID] = true

	known := make(map[string]bool)
	for _, id := range policy.KnownRuleIDs() {
		known[id] = true
		if !emitted[id] {
			t.Errorf("policy known rule ID %q is not emitted by the scanner", id)
		}
	}
	for id := range emitted {
		if !known[id] {
			t.Errorf("scanner rule ID %q is missing from policy known rule IDs", id)
		}
	}
}
