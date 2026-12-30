package document

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/TouchFlows/mimefence/internal/inspect"
	"github.com/TouchFlows/mimefence/internal/verdict"
)

type corpusCase struct {
	File       string   `json:"file"`
	Status     string   `json:"status"`
	Categories []string `json:"categories"`
	Rules      []string `json:"rules"`
	Part       string   `json:"part"`
	Sheet      string   `json:"sheet"`
	Slide      int      `json:"slide"`
	Page       int      `json:"page"`
	Feature    string   `json:"feature"`
}

type corpus struct {
	Version int          `json:"version"`
	Cases   []corpusCase `json:"cases"`
}

func loadDocumentCorpus(t testing.TB, name string) (corpus, string) {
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

func TestDocumentCorpus(t *testing.T) {
	c, dir := loadDocumentCorpus(t, "corpus-documents.json")
	for _, tc := range c.Cases {
		t.Run(tc.File, func(t *testing.T) {
			data, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(tc.File)))
			if err != nil {
				t.Fatal(err)
			}
			v := Scan(t.Context(), filepath.Base(tc.File), data, inspect.Options{})
			for _, err := range documentCaseErrors(tc, v) {
				t.Error(err)
			}
		})
	}
}

func documentCaseErrors(tc corpusCase, v verdict.Verdict) []string {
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
	var extra []string
	for rule := range rules {
		if !containsString(tc.Rules, rule) {
			extra = append(extra, rule)
		}
	}
	sort.Strings(extra)
	for _, rule := range extra {
		errs = append(errs, fmt.Sprintf("unexpected rule %q in %+v", rule, v.Findings))
	}
	if tc.Part != "" || tc.Sheet != "" || tc.Slide != 0 || tc.Page != 0 || tc.Feature != "" {
		matched := false
		for _, f := range v.Findings {
			if tc.Part != "" && f.Location.Part != tc.Part {
				continue
			}
			if tc.Sheet != "" && f.Location.Sheet != tc.Sheet {
				continue
			}
			if tc.Slide != 0 && f.Location.Slide != tc.Slide {
				continue
			}
			if tc.Page != 0 && f.Location.Page != tc.Page {
				continue
			}
			if tc.Feature != "" && f.Location.Feature != tc.Feature {
				continue
			}
			matched = true
			break
		}
		if !matched {
			errs = append(errs, fmt.Sprintf("no finding matches location part=%q sheet=%q slide=%d page=%d feature=%q in %+v",
				tc.Part, tc.Sheet, tc.Slide, tc.Page, tc.Feature, v.Findings))
		}
	}
	return errs
}

func containsString(list []string, want string) bool {
	for _, item := range list {
		if item == want {
			return true
		}
	}
	return false
}

// documentCorpusFeatures lists every hidden-document feature that must have
// an attack case in corpus-documents.json.
func documentCorpusFeatures() []string {
	return []string{
		FeatureComment, FeatureTrackedChange, FeatureHeader, FeatureFooter,
		FeatureFootnote, FeatureEndnote, FeatureAltText, FeatureHiddenSheet,
		FeatureCellComment, FeatureFormula, FeatureDefinedName, FeatureHeaderFooter,
		FeatureNotes, FeatureOffSlide, FeatureHiddenSlide, FeatureEmbeddedObject,
		FeaturePDFHiddenText, FeaturePDFLayer, FeaturePDFAnnotation, FeaturePDFOffPage,
	}
}

func TestDocumentCorpusFeatureCoverage(t *testing.T) {
	c, _ := loadDocumentCorpus(t, "corpus-documents.json")
	known := make(map[string]bool, len(documentCorpusFeatures()))
	for _, f := range documentCorpusFeatures() {
		known[f] = true
	}
	covered := make(map[string]bool)
	for _, tc := range c.Cases {
		if tc.Feature == "" {
			continue
		}
		if !known[tc.Feature] {
			t.Errorf("corpus case %s uses unknown feature %q", tc.File, tc.Feature)
		}
		if tc.Status == "suspicious" {
			covered[tc.Feature] = true
		}
	}
	for _, f := range documentCorpusFeatures() {
		if !covered[f] {
			t.Errorf("corpus has no suspicious attack case for feature %q", f)
		}
	}
}

func TestDocumentCaseErrors(t *testing.T) {
	v := verdict.New([]verdict.Finding{{
		RuleID:   "PI-001",
		Category: verdict.CategoryInstructionPattern,
		Location: verdict.Location{Part: "word/document.xml"},
	}})
	tests := []struct {
		name string
		tc   corpusCase
		want string
	}{
		{
			name: "matching",
			tc:   corpusCase{Status: "suspicious", Categories: []string{"instruction-pattern"}, Rules: []string{"PI-001"}, Part: "word/document.xml"},
		},
		{
			name: "status mismatch",
			tc:   corpusCase{Status: "clean", Rules: []string{"PI-001"}},
			want: `status = "suspicious", want "clean"`,
		},
		{
			name: "missing rule",
			tc:   corpusCase{Status: "suspicious", Rules: []string{"PI-001", "PI-002"}},
			want: `missing rule "PI-002"`,
		},
		{
			name: "unexpected rule",
			tc:   corpusCase{Status: "suspicious", Rules: []string{"PI-002"}},
			want: `unexpected rule "PI-001"`,
		},
		{
			name: "location mismatch",
			tc:   corpusCase{Status: "suspicious", Rules: []string{"PI-001"}, Part: "word/comments.xml"},
			want: "no finding matches location",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			errs := documentCaseErrors(tt.tc, v)
			if tt.want == "" {
				if len(errs) != 0 {
					t.Fatalf("unexpected errors: %v", errs)
				}
				return
			}
			found := false
			for _, err := range errs {
				if strings.Contains(err, tt.want) {
					found = true
				}
			}
			if !found {
				t.Fatalf("errors = %v, want one containing %q", errs, tt.want)
			}
		})
	}
}
