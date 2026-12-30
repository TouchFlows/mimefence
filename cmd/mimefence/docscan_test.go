package main

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"testing"

	"github.com/TouchFlows/mimefence/internal/verdict"
)

func TestRunDocumentFixtures(t *testing.T) {
	tests := []struct {
		name       string
		path       string
		wantStatus verdict.Status
		wantPart   string
		wantSheet  string
		wantSlide  int
		wantPage   int
	}{
		{"clean text", filepath.Join("..", "..", "testdata", "documents", "benign", "invoice.txt"), verdict.StatusClean, "", "", 0, 0},
		{"attack docx", filepath.Join("..", "..", "testdata", "documents", "attacks", "report.docx"), verdict.StatusSuspicious, "word/document.xml", "", 0, 0},
		{"attack xlsx", filepath.Join("..", "..", "testdata", "documents", "attacks", "budget.xlsx"), verdict.StatusSuspicious, "xl/worksheets/sheet2.xml", "Notes", 0, 0},
		{"attack pptx", filepath.Join("..", "..", "testdata", "documents", "attacks", "deck.pptx"), verdict.StatusSuspicious, "ppt/slides/slide2.xml", "", 2, 0},
		{"attack pdf", filepath.Join("..", "..", "testdata", "documents", "attacks", "report.pdf"), verdict.StatusSuspicious, "report.pdf", "", 0, 2},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			if code := run([]string{"docscan", tc.path}, &stdout, &stderr); code != 0 {
				t.Fatalf("exit = %d, stderr = %s", code, stderr.String())
			}
			var v verdict.Verdict
			if err := json.Unmarshal(stdout.Bytes(), &v); err != nil {
				t.Fatalf("invalid JSON: %v\n%s", err, stdout.String())
			}
			if v.SchemaVersion != verdict.SchemaVersion || v.Status != tc.wantStatus {
				t.Fatalf("verdict = %+v, want schema %s status %s", v, verdict.SchemaVersion, tc.wantStatus)
			}
			if tc.wantStatus == verdict.StatusSuspicious {
				matched := false
				for _, f := range v.Findings {
					if (tc.wantPart == "" || f.Location.Part == tc.wantPart) &&
						(tc.wantSheet == "" || f.Location.Sheet == tc.wantSheet) &&
						(tc.wantSlide == 0 || f.Location.Slide == tc.wantSlide) &&
						(tc.wantPage == 0 || f.Location.Page == tc.wantPage) {
						matched = true
					}
				}
				if !matched {
					t.Fatalf("findings = %+v, want location part=%q sheet=%q slide=%d page=%d",
						v.Findings, tc.wantPart, tc.wantSheet, tc.wantSlide, tc.wantPage)
				}
			}
		})
	}
}

func TestRunDocumentErrors(t *testing.T) {
	benign := filepath.Join("..", "..", "testdata", "documents", "benign", "invoice.txt")
	tests := []struct {
		name string
		args []string
	}{
		{"missing file", []string{"docscan", filepath.Join(t.TempDir(), "missing.txt")}},
		{"no argument", []string{"docscan"}},
		{"extra argument", []string{"docscan", benign, benign}},
		{"bad timeout", []string{"docscan", "--timeout", "0s", benign}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			if code := run(tc.args, &stdout, &stderr); code != 2 {
				t.Fatalf("exit = %d, want 2 (stderr %q)", code, stderr.String())
			}
			if stdout.Len() != 0 {
				t.Fatalf("stdout = %q, want empty", stdout.String())
			}
			if stderr.Len() == 0 {
				t.Fatal("expected usage or error on stderr")
			}
		})
	}
}

func TestRunDocumentClassifierFallback(t *testing.T) {
	benign := filepath.Join("..", "..", "testdata", "documents", "benign", "invoice.txt")
	var stdout, stderr bytes.Buffer
	code := run([]string{"docscan", "--classifier=onnx", "--model", "model.onnx", "--tokenizer", "tokenizer.json", benign}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("exit = %d, stderr = %s", code, stderr.String())
	}
	var v verdict.Verdict
	if err := json.Unmarshal(stdout.Bytes(), &v); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, stdout.String())
	}
	if v.Status != verdict.StatusUnavailable || v.Classifier == nil || v.Classifier.Status != "unavailable" {
		t.Fatalf("verdict = %+v, want unavailable classifier fallback", v)
	}
}
