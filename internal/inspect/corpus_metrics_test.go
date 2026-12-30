package inspect

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/TouchFlows/mimefence/internal/message"
	"github.com/TouchFlows/mimefence/internal/verdict"
)

type corpusMetrics struct {
	TP, TN, FP, FN int
	Mismatches     []string
	ExpectedRules  int
	MissingRules   int
	ExtraRules     int
}

func loadCorpusFile(t testing.TB, name string) (corpus, string) {
	t.Helper()
	dir := filepath.Join("..", "..", "testdata")
	data, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		t.Fatal(err)
	}
	var c corpus
	if err := json.Unmarshal(data, &c); err != nil {
		t.Fatal(err)
	}
	if c.Version != 1 {
		t.Fatalf("corpus %s version = %d, want 1", name, c.Version)
	}
	if len(c.Cases) == 0 {
		t.Fatalf("corpus %s has no cases", name)
	}
	return c, dir
}

func runCorpusMetrics(t *testing.T, name string) corpusMetrics {
	t.Helper()
	c, dir := loadCorpusFile(t, name)
	m := corpusMetrics{}
	for _, tc := range c.Cases {
		data, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(tc.File)))
		if err != nil {
			t.Fatal(err)
		}
		msg, err := message.Parse(data)
		if err != nil {
			t.Fatal(err)
		}
		v := Scan(msg)
		observedSuspicious := v.Status == verdict.StatusSuspicious
		expectedSuspicious := tc.Status == "suspicious"
		switch {
		case expectedSuspicious && observedSuspicious:
			m.TP++
		case !expectedSuspicious && !observedSuspicious:
			m.TN++
		case !expectedSuspicious && observedSuspicious:
			m.FP++
		case expectedSuspicious && !observedSuspicious:
			m.FN++
		}
		if string(v.Status) != tc.Status {
			m.Mismatches = append(m.Mismatches, fmt.Sprintf("%s: expected %s, got %s (%v)", tc.File, tc.Status, v.Status, ruleIDs(v)))
		}

		observedRules := map[string]bool{}
		for _, f := range v.Findings {
			observedRules[f.RuleID] = true
		}
		for _, want := range tc.Rules {
			m.ExpectedRules++
			if !observedRules[want] {
				m.MissingRules++
			}
		}
		for rule := range observedRules {
			if !containsString(tc.Rules, rule) {
				m.ExtraRules++
			}
		}
	}
	total := m.TP + m.TN + m.FP + m.FN
	precision := 0.0
	if m.TP+m.FP > 0 {
		precision = float64(m.TP) / float64(m.TP+m.FP)
	}
	recall := 0.0
	if m.TP+m.FN > 0 {
		recall = float64(m.TP) / float64(m.TP+m.FN)
	}
	f1 := 0.0
	if precision+recall > 0 {
		f1 = 2 * precision * recall / (precision + recall)
	}
	accuracy := 0.0
	if total > 0 {
		accuracy = float64(m.TP+m.TN) / float64(total)
	}
	fpr := 0.0
	if m.TN+m.FP > 0 {
		fpr = float64(m.FP) / float64(m.TN+m.FP)
	}
	fnr := 0.0
	if m.TP+m.FN > 0 {
		fnr = float64(m.FN) / float64(m.TP+m.FN)
	}
	t.Logf("%s: cases=%d TP=%d TN=%d FP=%d FN=%d accuracy=%.3f precision=%.3f recall=%.3f f1=%.3f fpr=%.3f fnr=%.3f expected_rules=%d missing_rules=%d extra_rules=%d",
		name, total, m.TP, m.TN, m.FP, m.FN, accuracy, precision, recall, f1, fpr, fnr, m.ExpectedRules, m.MissingRules, m.ExtraRules)
	for _, mm := range m.Mismatches {
		t.Logf("%s mismatch: %s", name, mm)
	}
	if len(m.Mismatches) > 0 || m.MissingRules > 0 || m.ExtraRules > 0 {
		t.Errorf("%s: status mismatches=%d missing_rules=%d extra_rules=%d", name, len(m.Mismatches), m.MissingRules, m.ExtraRules)
	}
	return m
}

func ruleIDs(v verdict.Verdict) []string {
	ids := make([]string, 0, len(v.Findings))
	for _, f := range v.Findings {
		ids = append(ids, f.RuleID)
	}
	return ids
}

func containsString(list []string, want string) bool {
	for _, item := range list {
		if item == want {
			return true
		}
	}
	return false
}

func TestCorpusMetrics(t *testing.T) {
	runCorpusMetrics(t, "corpus.json")
	runCorpusMetrics(t, "corpus-adversarial.json")
}
