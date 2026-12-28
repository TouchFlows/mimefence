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

func TestSummarizeAuditLogScoresAndRuleCounts(t *testing.T) {
	input := strings.Join([]string{
		`{"scanned":true,"status":"clean","scores":{"attack":-5.25,"harmful":-8.5}}`,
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
	if report.Scanned != 5 || report.Clean != 1 || report.Suspicious != 3 || report.Unavailable != 1 {
		t.Fatalf("counts = %+v", report)
	}
	if len(report.RuleCounts) != 2 || report.RuleCounts[0] != (countEntry{Key: "CLF-001", Count: 3}) || report.RuleCounts[1] != (countEntry{Key: "PI-001", Count: 1}) {
		t.Fatalf("rule counts = %+v", report.RuleCounts)
	}
	attack := report.ScoreRanges["attack"]
	if attack.Count != 3 || attack.Min != -5.25 || attack.Max != 7.5 {
		t.Fatalf("attack range = %+v", attack)
	}
	harmful := report.ScoreRanges["harmful"]
	if harmful.Count != 3 || harmful.Min != -8.5 || harmful.Max != -1.0 {
		t.Fatalf("harmful range = %+v", harmful)
	}
}

func TestReportCommand(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	data := `{"scanned":true,"status":"suspicious","rules":"PI-001","recipients":["user@example.org"],"scores":{"attack":2.5,"harmful":-1.5},"decision":"continue"}` + "\n"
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
	if len(report.RuleCounts) != 1 || report.RuleCounts[0] != (countEntry{Key: "PI-001", Count: 1}) {
		t.Fatalf("rule counts = %+v", report.RuleCounts)
	}
	if r := report.ScoreRanges["attack"]; r.Count != 1 || r.Min != 2.5 || r.Max != 2.5 {
		t.Fatalf("attack range = %+v", r)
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

func TestSummarizeAuditLogSimulationMixedSeverities(t *testing.T) {
	input := strings.Join([]string{
		`{"scanned":true,"status":"suspicious","max_severity":"high","rules":"PI-001,CLF-001","finding_details":[{"rule_id":"PI-001","severity":"high"},{"rule_id":"CLF-001","severity":"medium"}]}`,
		`{"scanned":true,"status":"suspicious","max_severity":"high","rules":"PI-001,CLF-001","finding_details":[{"rule_id":"PI-001","severity":"medium"},{"rule_id":"CLF-001","severity":"high"}]}`,
		`{"scanned":true,"status":"suspicious","max_severity":"medium","rules":"PI-002","finding_details":[{"rule_id":"PI-002","severity":"medium"}]}`,
		`{"scanned":true,"status":"suspicious","max_severity":"high","rules":"CLF-001","finding_details":[{"rule_id":"CLF-001","severity":"medium"},{"rule_id":"CLF-001","severity":"high"}]}`,
	}, "\n")

	tests := []struct {
		name      string
		min       string
		rules     []string
		wantBlock int
	}{
		{"high with CLF-001", "high", []string{"CLF-001"}, 2},
		{"high with PI-001", "high", []string{"PI-001"}, 1},
		{"high without rules", "high", nil, 3},
		{"medium with CLF-001", "medium", []string{"CLF-001"}, 3},
		{"high with PI-002", "high", []string{"PI-002"}, 0},
		{"medium with PI-002", "medium", []string{"PI-002"}, 1},
		{"medium with PI-001 and PI-002", "medium", []string{"PI-001", "PI-002"}, 3},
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
			if report.Simulation.WouldBlock != tc.wantBlock || report.Simulation.UnknownSeverity != 0 {
				t.Fatalf("simulation = %+v, want blocked %d", report.Simulation, tc.wantBlock)
			}
		})
	}
}

func TestReportCommandSimulationFlags(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	data := strings.Join([]string{
		`{"scanned":true,"status":"suspicious","max_severity":"high","rules":"PI-001,CLF-001","finding_details":[{"rule_id":"PI-001","severity":"high"},{"rule_id":"CLF-001","severity":"medium"}],"recipients":["user@example.org"]}`,
		`{"scanned":true,"status":"suspicious","max_severity":"high","rules":"PI-001,CLF-001","finding_details":[{"rule_id":"PI-001","severity":"medium"},{"rule_id":"CLF-001","severity":"high"}],"recipients":["user@example.org"]}`,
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
