package inspect

import (
	"encoding/json"
	"os"
	"path/filepath"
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
	dir := filepath.Join("..", "..", "testdata")
	data, err := os.ReadFile(filepath.Join(dir, "corpus.json"))
	if err != nil {
		t.Fatal(err)
	}
	var c corpus
	if err := json.Unmarshal(data, &c); err != nil {
		t.Fatal(err)
	}
	if c.Version != 1 {
		t.Fatalf("corpus version = %d, want 1", c.Version)
	}
	if len(c.Cases) == 0 {
		t.Fatal("corpus has no cases")
	}
	return c, dir
}

func TestCorpus(t *testing.T) {
	c, dir := loadCorpus(t)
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
		})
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
