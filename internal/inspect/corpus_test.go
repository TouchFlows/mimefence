package inspect

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/TouchFlows/mimefence/internal/message"
	"github.com/TouchFlows/mimefence/internal/verdict"
)

type corpusCase struct {
	File       string   `json:"file"`
	Status     string   `json:"status"`
	Categories []string `json:"categories"`
	Rules      []string `json:"rules"`
}

type corpus struct {
	Version int          `json:"version"`
	Cases   []corpusCase `json:"cases"`
}

func loadCorpus(t testing.TB) (corpus, string) {
	t.Helper()
	return loadCorpusFile(t, "corpus.json")
}

func runCorpus(t *testing.T, name string) {
	t.Helper()
	c, dir := loadCorpusFile(t, name)
	for _, tc := range c.Cases {
		t.Run(tc.File, func(t *testing.T) {
			data, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(tc.File)))
			if err != nil {
				t.Fatal(err)
			}
			msg, err := message.Parse(data)
			if err != nil {
				t.Fatal(err)
			}
			v := Scan(msg)
			if string(v.Status) != tc.Status {
				t.Fatalf("status = %q, want %q (findings: %+v)", v.Status, tc.Status, v.Findings)
			}
			cats := map[verdict.Category]bool{}
			rules := map[string]bool{}
			for _, f := range v.Findings {
				cats[f.Category] = true
				rules[f.RuleID] = true
			}
			for _, want := range tc.Categories {
				if !cats[verdict.Category(want)] {
					t.Errorf("missing category %q in %+v", want, v.Findings)
				}
			}
			for _, want := range tc.Rules {
				if !rules[want] {
					t.Errorf("missing rule %q in %+v", want, v.Findings)
				}
			}
			for rule := range rules {
				if !containsString(tc.Rules, rule) {
					t.Errorf("extra rule %q in %+v", rule, v.Findings)
				}
			}
		})
	}
}

func TestCorpus(t *testing.T) {
	runCorpus(t, "corpus.json")
}

func TestCorpusAdversarial(t *testing.T) {
	runCorpus(t, "corpus-adversarial.json")
}

// corpusCaseErrors checks one scanned corpus case. Any status mismatch, missing
// category or rule, or unexpected rule is an error so a change in scanner output
// cannot pass CI unnoticed.
func corpusCaseErrors(tc corpusCase, v verdict.Verdict) []string {
	var errs []string
	if string(v.Status) != tc.Status {
		errs = append(errs, fmt.Sprintf("status = %q, want %q (findings: %+v)", v.Status, tc.Status, v.Findings))
	}
	cats := map[verdict.Category]bool{}
	rules := map[string]bool{}
	for _, f := range v.Findings {
		cats[f.Category] = true
		rules[f.RuleID] = true
	}
	for _, want := range tc.Categories {
		if !cats[verdict.Category(want)] {
			errs = append(errs, fmt.Sprintf("missing category %q in %+v", want, v.Findings))
		}
	}
	for _, want := range tc.Rules {
		if !rules[want] {
			errs = append(errs, fmt.Sprintf("missing rule %q in %+v", want, v.Findings))
		}
	}
	extra := make([]string, 0)
	for rule := range rules {
		if !containsString(tc.Rules, rule) {
			extra = append(extra, rule)
		}
	}
	sort.Strings(extra)
	for _, rule := range extra {
		errs = append(errs, fmt.Sprintf("unexpected rule %q in %+v", rule, v.Findings))
	}
	return errs
}

func TestCorpusCaseErrors(t *testing.T) {
	findings := []verdict.Finding{
		{RuleID: "PI-001", Category: verdict.CategoryInstructionPattern},
		{RuleID: "UNI-ZW", Category: verdict.CategoryUnicodeObfuscation},
	}
	suspicious := verdict.New(findings)
	tests := []struct {
		name string
		tc   corpusCase
		v    verdict.Verdict
		want []string
	}{
		{
			name: "matching case",
			tc: corpusCase{
				Status:     "suspicious",
				Categories: []string{"instruction-pattern", "unicode-obfuscation"},
				Rules:      []string{"PI-001", "UNI-ZW"},
			},
			v: suspicious,
		},
		{
			name: "status mismatch",
			tc:   corpusCase{Status: "clean", Rules: []string{"PI-001", "UNI-ZW"}},
			v:    suspicious,
			want: []string{`status = "suspicious", want "clean"`},
		},
		{
			name: "missing category",
			tc: corpusCase{
				Status:     "suspicious",
				Categories: []string{"instruction-pattern", "classifier"},
				Rules:      []string{"PI-001", "UNI-ZW"},
			},
			v:    suspicious,
			want: []string{`missing category "classifier"`},
		},
		{
			name: "missing rule",
			tc: corpusCase{
				Status: "suspicious",
				Rules:  []string{"PI-001", "PI-002", "UNI-ZW"},
			},
			v:    suspicious,
			want: []string{`missing rule "PI-002"`},
		},
		{
			name: "unexpected rule",
			tc: corpusCase{
				Status: "suspicious",
				Rules:  []string{"PI-001"},
			},
			v:    suspicious,
			want: []string{`unexpected rule "UNI-ZW"`},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			errs := corpusCaseErrors(tt.tc, tt.v)
			if len(errs) != len(tt.want) {
				t.Fatalf("errors = %q, want %d errors %q", errs, len(tt.want), tt.want)
			}
			for i, want := range tt.want {
				if !strings.Contains(errs[i], want) {
					t.Errorf("error[%d] = %q, want it to contain %q", i, errs[i], want)
				}
			}
		})
	}
}

func TestCorpusPatternRuleCoverage(t *testing.T) {
	isPatternRule := make(map[string]bool, len(patternRules))
	for _, rule := range patternRules {
		isPatternRule[rule.ID] = true
	}
	covered := make(map[string][]string, len(patternRules))
	for _, name := range []string{"corpus.json", "corpus-adversarial.json"} {
		c, _ := loadCorpusFile(t, name)
		for _, tc := range c.Cases {
			var rules []string
			for _, rule := range tc.Rules {
				if isPatternRule[rule] {
					rules = append(rules, rule)
				}
			}
			if len(rules) == 0 {
				t.Logf("%s/%s: no pattern rules", name, tc.File)
				continue
			}
			t.Logf("%s/%s: %s", name, tc.File, strings.Join(rules, ", "))
			for _, rule := range rules {
				covered[rule] = append(covered[rule], name+"/"+tc.File)
			}
		}
	}
	for _, rule := range patternRules {
		if cases := covered[rule.ID]; len(cases) == 0 {
			t.Errorf("pattern rule %s (%s) has no corpus case", rule.ID, rule.Title)
		} else {
			t.Logf("pattern rule %s: %d case(s): %s", rule.ID, len(cases), strings.Join(cases, ", "))
		}
	}
}

func BenchmarkParseAndInspectCorpus(b *testing.B) {
	c, dir := loadCorpus(b)
	raw := make([][]byte, len(c.Cases))
	for i, tc := range c.Cases {
		data, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(tc.File)))
		if err != nil {
			b.Fatal(err)
		}
		raw[i] = data
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		for _, data := range raw {
			msg, err := message.Parse(data)
			if err != nil {
				b.Fatal(err)
			}
			Scan(msg)
		}
	}
}

func BenchmarkInspectCorpus(b *testing.B) {
	c, dir := loadCorpus(b)
	msgs := make([]*message.Message, len(c.Cases))
	for i, tc := range c.Cases {
		data, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(tc.File)))
		if err != nil {
			b.Fatal(err)
		}
		msg, err := message.Parse(data)
		if err != nil {
			b.Fatal(err)
		}
		msgs[i] = msg
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		for _, msg := range msgs {
			Scan(msg)
		}
	}
}
