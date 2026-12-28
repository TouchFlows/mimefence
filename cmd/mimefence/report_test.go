package main

import (
	"bytes"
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

func TestReportCommand(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	data := `{"scanned":true,"status":"suspicious","rules":"PI-001","recipients":["user@example.org"],"decision":"continue"}` + "\n"
	if err := os.WriteFile(path, []byte(data), 0o644); err != nil {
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
	if report.Path != path || report.Suspicious != 1 || report.Events != 1 {
		t.Fatalf("report = %+v", report)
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
