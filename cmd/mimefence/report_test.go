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
		`{"scanned":true,"status":"clean","action":"continue"}`,
		`{"scanned":true,"status":"suspicious","action":"continue","rules":"PI-001,CLF-001","recipients":["user@example.org","bob@example.org"]}`,
		`{"scanned":true,"status":"suspicious","action":"continue","rules":"PI-001","recipients":["user@example.org"]}`,
		`{"scanned":true,"status":"unavailable","action":"continue"}`,
		`{"scanned":false,"external":false,"action":"continue"}`,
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
	data := `{"scanned":true,"status":"suspicious","rules":"PI-001","recipients":["user@example.org"],"action":"continue"}` + "\n"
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

func TestSummarizeAuditLogSimulation(t *testing.T) {
	input := strings.Join([]string{
		`{"scanned":true,"status":"suspicious","max_severity":"high","rules":"PI-001,CLF-001","action":"continue"}`,
		`{"scanned":true,"status":"suspicious","max_severity":"medium","rules":"CLF-001","action":"continue"}`,
		`{"scanned":true,"status":"suspicious","rules":"PI-002","action":"continue"}`,
		`{"scanned":true,"status":"clean","action":"continue"}`,
		`{"scanned":true,"status":"unavailable","action":"continue"}`,
		`{"scanned":false,"external":false,"action":"continue"}`,
	}, "\n")

	tests := []struct {
		name        string
		min         string
		rules       []string
		wantBlock   int
		wantUnknown int
	}{
		{"medium default", "medium", nil, 3, 0},
		{"high severity", "high", nil, 1, 1},
		{"medium with rule", "medium", []string{"PI-001"}, 1, 0},
		{"high with rule", "high", []string{"CLF-001"}, 1, 0},
		{"rule only", "medium", []string{"CLF-001", "PI-002"}, 3, 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			report, err := summarizeAuditLogWithOptions(strings.NewReader(input), reportOptions{
				simulate:    true,
				minSeverity: tc.min,
				blockRules:  tc.rules,
			})
			if err != nil {
				t.Fatalf("summarize: %v", err)
			}
			if report.Simulation == nil {
				t.Fatal("simulation is nil")
			}
			if report.Simulation.WouldBlock != tc.wantBlock || report.Simulation.UnknownSeverity != tc.wantUnknown {
				t.Fatalf("simulation = %+v, want blocked %d unknown %d", report.Simulation, tc.wantBlock, tc.wantUnknown)
			}
			if report.Simulation.MinSeverity != tc.min {
				t.Fatalf("min severity = %q, want %q", report.Simulation.MinSeverity, tc.min)
			}
		})
	}

	report, err := summarizeAuditLog(strings.NewReader(input))
	if err != nil {
		t.Fatal(err)
	}
	if report.Simulation != nil {
		t.Fatalf("simulation = %+v, want nil without options", report.Simulation)
	}
}

func TestReportCommandSimulationFlags(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	data := strings.Join([]string{
		`{"scanned":true,"status":"suspicious","max_severity":"high","rules":"PI-001","recipients":["user@example.org"],"action":"continue"}`,
		`{"scanned":true,"status":"suspicious","max_severity":"medium","rules":"CLF-001","recipients":["user@example.org"],"action":"continue"}`,
	}, "\n") + "\n"
	if err := os.WriteFile(path, []byte(data), 0o644); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	code := runContext(context.Background(), []string{
		"report", "--audit-log", path, "--block-min-severity", "high", "--block-rules", "PI-001,PI-002",
	}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("exit = %d, want 0 (stderr %q)", code, stderr.String())
	}
	var report auditReport
	if err := json.Unmarshal(stdout.Bytes(), &report); err != nil {
		t.Fatalf("decode report: %v (stdout %q)", err, stdout.String())
	}
	if report.Simulation == nil {
		t.Fatalf("simulation missing (stdout %q)", stdout.String())
	}
	if report.Simulation.MinSeverity != "high" || report.Simulation.WouldBlock != 1 || len(report.Simulation.BlockRules) != 2 {
		t.Fatalf("simulation = %+v", report.Simulation)
	}
	if !strings.Contains(stdout.String(), `"simulation"`) {
		t.Fatalf("stdout missing simulation field: %s", stdout.String())
	}
}

func TestReportCommandRejectsBadSimulationFlags(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	if err := os.WriteFile(path, []byte(""), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"report", "--audit-log", path, "--block-min-severity", "low"},
		{"report", "--audit-log", path, "extra"},
	} {
		var stdout, stderr bytes.Buffer
		code := runContext(context.Background(), args, &stdout, &stderr)
		if code != 2 {
			t.Fatalf("args %v: exit = %d, want 2", args, code)
		}
		if stdout.Len() != 0 {
			t.Fatalf("args %v: stdout = %q, want empty", args, stdout.String())
		}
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
