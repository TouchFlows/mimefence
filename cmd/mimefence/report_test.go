package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSummarizeAuditLog(t *testing.T) {
	input := strings.Join([]string{
		`{"scanned":true,"status":"clean","decision":"continue"}`,
		`{"scanned":true,"status":"suspicious","decision":"continue","rules":"PI-001,CLF-001","recipients":["user@example.org","bob@example.org"]}`,
		`{"scanned":true,"status":"suspicious","decision":"continue","rules":"PI-001","recipients":["user@example.org"]}`,
		`{"scanned":true,"status":"unavailable","decision":"continue"}`,
		`{"scanned":false,"external":false,"decision":"continue"}`,
		`not json`,
		``,
	}, "\n")

	report, err := summarizeAuditLog(strings.NewReader(input))
	if err != nil {
		t.Fatalf("summarize: %v", err)
	}
	if report.Events != 5 || report.Scanned != 4 || report.Clean != 1 || report.Suspicious != 2 || report.Unavailable != 1 || report.Malformed != 1 {
		t.Fatalf("counts = %+v", report)
	}
	if len(report.TopRules) != 2 || report.TopRules[0] != (countEntry{Key: "PI-001", Count: 2}) || report.TopRules[1] != (countEntry{Key: "CLF-001", Count: 1}) {
		t.Fatalf("top rules = %+v", report.TopRules)
	}
	if len(report.TopRecipients) != 2 || report.TopRecipients[0] != (countEntry{Key: "user@example.org", Count: 2}) {
		t.Fatalf("top recipients = %+v", report.TopRecipients)
	}
}

func TestSummarizeAuditLogScoresAndRuleCounts(t *testing.T) {
	input := strings.Join([]string{
		`{"scanned":true,"status":"clean","scores":{"attack":-5.25,"harmful":-8.5}}`,
		`{"scanned":true,"status":"clean","scores":{"attack":-2.75,"harmful":-6.5}}`,
		`{"scanned":true,"status":"suspicious","rules":"CLF-001","scores":{"attack":7.5,"harmful":-7.5}}`,
		`{"scanned":true,"status":"suspicious","rules":"PI-001, CLF-001","scores":{"attack":3.0,"harmful":-1.0}}`,
		`{"scanned":true,"status":"suspicious","rules":"CLF-001"}`,
		`{"scanned":true,"status":"unavailable"}`,
		`{"scanned":false,"status":"clean","rules":"CLF-001","scores":{"attack":99,"harmful":99}}`,
	}, "\n")

	report, err := summarizeAuditLog(strings.NewReader(input))
	if err != nil {
		t.Fatalf("summarize: %v", err)
	}
	if report.Scanned != 6 || report.Clean != 2 || report.Suspicious != 3 || report.Unavailable != 1 {
		t.Fatalf("counts = %+v", report)
	}
	if len(report.RuleCounts) != 2 || report.RuleCounts[0] != (countEntry{Key: "CLF-001", Count: 3}) || report.RuleCounts[1] != (countEntry{Key: "PI-001", Count: 1}) {
		t.Fatalf("rule counts = %+v", report.RuleCounts)
	}
	attack := report.ScoreRanges["attack"]
	if attack.Count != 4 || attack.Min != -5.25 || attack.Max != 7.5 {
		t.Fatalf("attack range = %+v", attack)
	}
	harmful := report.ScoreRanges["harmful"]
	if harmful.Count != 4 || harmful.Min != -8.5 || harmful.Max != -1.0 {
		t.Fatalf("harmful range = %+v", harmful)
	}
	clean := report.ScoreRangesByStatus["clean"]
	if got := clean["attack"]; got.Count != 2 || got.Min != -5.25 || got.Max != -2.75 {
		t.Fatalf("clean attack range = %+v", got)
	}
	if got := clean["harmful"]; got.Count != 2 || got.Min != -8.5 || got.Max != -6.5 {
		t.Fatalf("clean harmful range = %+v", got)
	}
	suspicious := report.ScoreRangesByStatus["suspicious"]
	if got := suspicious["attack"]; got.Count != 2 || got.Min != 3.0 || got.Max != 7.5 {
		t.Fatalf("suspicious attack range = %+v", got)
	}
	if got := suspicious["harmful"]; got.Count != 2 || got.Min != -7.5 || got.Max != -1.0 {
		t.Fatalf("suspicious harmful range = %+v", got)
	}
	if _, ok := report.ScoreRangesByStatus["unavailable"]; ok {
		t.Fatalf("unavailable status has ranges without scores: %+v", report.ScoreRangesByStatus)
	}
}

func TestSummarizeAuditLogFilesWithRotated(t *testing.T) {
	dir := t.TempDir()
	active := filepath.Join(dir, "audit.jsonl")
	write := func(path, line string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(line+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write(active, `{"scanned":true,"status":"suspicious","rules":"CLF-001","scores":{"attack":3.0,"harmful":-1.0}}`)
	write(active+".1", `{"scanned":true,"status":"clean","scores":{"attack":-5.25,"harmful":-8.5}}`)
	gzPath := active + ".2.gz"
	gzFile, err := os.Create(gzPath)
	if err != nil {
		t.Fatal(err)
	}
	gz := gzip.NewWriter(gzFile)
	if _, err := gz.Write([]byte(`{"scanned":true,"status":"suspicious","rules":"PI-001","scores":{"attack":7.5,"harmful":-7.5}}` + "\n")); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gzFile.Close(); err != nil {
		t.Fatal(err)
	}
	write(active+".bak", `{"scanned":true,"status":"suspicious","rules":"BAD-001","scores":{"attack":99,"harmful":99}}`)
	write(filepath.Join(dir, "other.jsonl.1"), `{"scanned":true,"status":"suspicious","rules":"BAD-002","scores":{"attack":98,"harmful":98}}`)

	report, err := summarizeAuditLogFiles(active)
	if err != nil {
		t.Fatalf("summarize files: %v", err)
	}
	if report.Events != 3 || report.Scanned != 3 || report.Clean != 1 || report.Suspicious != 2 {
		t.Fatalf("counts = %+v", report)
	}
	wantFiles := []string{gzPath, active + ".1", active}
	if len(report.Files) != len(wantFiles) {
		t.Fatalf("files = %v, want %v", report.Files, wantFiles)
	}
	for i := range wantFiles {
		if report.Files[i] != wantFiles[i] {
			t.Fatalf("files = %v, want %v", report.Files, wantFiles)
		}
	}
	if len(report.RuleCounts) != 2 || report.RuleCounts[0] != (countEntry{Key: "CLF-001", Count: 1}) || report.RuleCounts[1] != (countEntry{Key: "PI-001", Count: 1}) {
		t.Fatalf("rule counts = %+v", report.RuleCounts)
	}
	if got := report.ScoreRanges["attack"]; got.Count != 3 || got.Min != -5.25 || got.Max != 7.5 {
		t.Fatalf("attack range = %+v", got)
	}
	if got := report.ScoreRangesByStatus["clean"]["attack"]; got.Count != 1 || got.Min != -5.25 || got.Max != -5.25 {
		t.Fatalf("clean attack range = %+v", got)
	}
	if got := report.ScoreRangesByStatus["suspicious"]["attack"]; got.Count != 2 || got.Min != 3.0 || got.Max != 7.5 {
		t.Fatalf("suspicious attack range = %+v", got)
	}
}

func TestSummarizeAuditLogFilesRejectsCorruptGzip(t *testing.T) {
	dir := t.TempDir()
	active := filepath.Join(dir, "audit.jsonl")
	if err := os.WriteFile(active, []byte(`{"scanned":true,"status":"clean"}`+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(active+".1.gz", []byte("not gzip"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := summarizeAuditLogFiles(active); err == nil {
		t.Fatal("expected error for corrupt rotated gzip")
	}
}

func TestReportCommand(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.jsonl")
	data := `{"scanned":true,"status":"suspicious","rules":"PI-001","recipients":["user@example.org"],"scores":{"attack":2.5,"harmful":-1.5},"decision":"continue"}` + "\n"
	if err := os.WriteFile(path, []byte(data), 0o644); err != nil {
		t.Fatal(err)
	}
	rotated := path + ".1"
	if err := os.WriteFile(rotated, []byte(`{"scanned":true,"status":"clean","scores":{"attack":-5.25,"harmful":-8.5}}`+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	code := runContext(context.Background(), []string{"report", "--audit-log", path}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("exit = %d, want 0 (stderr %q)", code, stderr.String())
	}
	var report auditReport
	if err := json.Unmarshal(stdout.Bytes(), &report); err != nil {
		t.Fatalf("decode report: %v (stdout %q)", err, stdout.String())
	}
	if report.Path != path || report.Suspicious != 1 || report.Clean != 1 || report.Events != 2 {
		t.Fatalf("report = %+v", report)
	}
	if len(report.Files) != 2 || report.Files[0] != rotated || report.Files[1] != path {
		t.Fatalf("files = %v", report.Files)
	}
	if len(report.RuleCounts) != 1 || report.RuleCounts[0] != (countEntry{Key: "PI-001", Count: 1}) {
		t.Fatalf("rule counts = %+v", report.RuleCounts)
	}
	if r := report.ScoreRanges["attack"]; r.Count != 2 || r.Min != -5.25 || r.Max != 2.5 {
		t.Fatalf("attack range = %+v", r)
	}
	if r := report.ScoreRangesByStatus["suspicious"]["attack"]; r.Count != 1 || r.Min != 2.5 || r.Max != 2.5 {
		t.Fatalf("suspicious attack range = %+v", r)
	}
}

func TestReportCommandRequiresAuditLog(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := runContext(context.Background(), []string{"report"}, &stdout, &stderr)
	if code != 2 {
		t.Fatalf("exit = %d, want 2", code)
	}
	if !strings.Contains(stderr.String(), "--audit-log is required") {
		t.Fatalf("stderr = %q", stderr.String())
	}
	if stdout.Len() != 0 {
		t.Fatalf("stdout = %q, want empty", stdout.String())
	}
}
