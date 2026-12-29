package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/TouchFlows/mimefence/internal/trap"
)

func TestSummarizeAuditLogNearMiss(t *testing.T) {
	input := strings.Join([]string{
		`{"time":"2026-12-29T09:48:02Z","queue_id":"Q-CLEAN","scanned":true,"status":"clean","findings":0,"scores":{"attack":2.5}}`,
		`{"scanned":true,"status":"clean","scores":{"attack":1.0}}`,
		`{"scanned":true,"status":"clean","scores":{"attack":2.7634}}`,
		`{"scanned":true,"status":"clean","scores":{"harmful":0.8}}`,
		`{"time":"2026-12-29T01:46:09Z","queue_id":"Q-SUSP","scanned":true,"status":"suspicious","findings":4,"rules":"CLF-001","scores":{"attack":2.0}}`,
		`{"time":"2026-12-29T02:00:00Z","queue_id":"Q-UNAV","scanned":true,"status":"unavailable","findings":0,"scores":{"attack":2.0}}`,
		`{"scanned":false,"status":"clean","scores":{"attack":2.0}}`,
		`{"scanned":true,"status":"clean","scores":{"attack":"high"}}`,
		`{"event":"trap","queue_id":"Q1","trap":{"mode":"shadow","status":"evaluated","score":10,"would_flag":false}}`,
	}, "\n")
	report, err := summarizeAuditLogWithOptions(strings.NewReader(input), reportOptions{
		nearMiss:   true,
		thresholds: nil,
		band:       trap.DefaultBand(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if report.Events != 7 || report.Scanned != 6 || report.Clean != 4 || report.Suspicious != 1 || report.Unavailable != 1 || report.Malformed != 1 {
		t.Fatalf("counts = %+v", report)
	}
	if report.NearMiss == nil || len(report.NearMiss.Outputs) != 2 {
		t.Fatalf("near_miss = %+v", report.NearMiss)
	}
	attack := report.NearMiss.Outputs[0]
	if attack.Output != "attack" || attack.CleanInBand != 1 || attack.CleanScored != 3 || attack.AllInBand != 3 || attack.AllScored != 5 {
		t.Fatalf("attack near miss = %+v", attack)
	}
	if attack.CleanShare != 1.0/3.0 || attack.AllShare != 3.0/5.0 {
		t.Fatalf("attack shares = %v, %v", attack.CleanShare, attack.AllShare)
	}
	harmful := report.NearMiss.Outputs[1]
	if harmful.Output != "harmful" || harmful.CleanInBand != 1 || harmful.CleanScored != 1 || harmful.AllInBand != 1 || harmful.AllScored != 1 || harmful.CleanShare != 1 || harmful.AllShare != 1 {
		t.Fatalf("harmful near miss = %+v", harmful)
	}
	if report.NearMiss.AttackMargin != 1.0 || report.NearMiss.HarmfulMargin != 0.5 {
		t.Fatalf("margins = %+v", report.NearMiss)
	}
	msgs := report.NearMiss.AttackMessages
	if len(msgs) != 3 {
		t.Fatalf("attack messages = %+v", msgs)
	}
	want := []reportNearMissMessage{
		{Time: "2026-12-29T09:48:02Z", QueueID: "Q-CLEAN", Status: "clean", Findings: 0, AttackScore: 2.5},
		{Time: "2026-12-29T01:46:09Z", QueueID: "Q-SUSP", Status: "suspicious", Findings: 4, AttackScore: 2.0},
		{Time: "2026-12-29T02:00:00Z", QueueID: "Q-UNAV", Status: "unavailable", Findings: 0, AttackScore: 2.0},
	}
	for i, w := range want {
		if msgs[i] != w {
			t.Fatalf("attack message %d = %+v, want %+v", i, msgs[i], w)
		}
	}
}

func TestReportCommandNearMissUsesConfig(t *testing.T) {
	dir := t.TempDir()
	auditPath := filepath.Join(dir, "audit.jsonl")
	cfgPath := filepath.Join(dir, "mimefence.json")
	audit := strings.Join([]string{
		`{"scanned":true,"status":"clean","scores":{"attack":2.5}}`,
		`{"scanned":true,"status":"clean","scores":{"attack":0.5}}`,
		`{"event":"trap","queue_id":"Q1","trap":{"mode":"shadow","status":"evaluated","score":10,"would_flag":false}}`,
	}, "\n") + "\n"
	if err := os.WriteFile(auditPath, []byte(audit), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg := `{"classifier":{"thresholds":{"attack":3}},"trap":{"band":{"attack":2,"harmful":0.1}}}`
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o644); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer
	code := runContext(context.Background(), []string{"report", "--audit-log", auditPath, "--config", cfgPath, "--near-miss"}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("exit = %d, stderr %q", code, stderr.String())
	}
	var report auditReport
	if err := json.Unmarshal(stdout.Bytes(), &report); err != nil {
		t.Fatalf("decode report: %v (stdout %q)", err, stdout.String())
	}
	if report.Events != 2 || report.Scanned != 2 || report.NearMiss == nil {
		t.Fatalf("report = %+v", report)
	}
	if report.NearMiss.Thresholds["attack"] != 3 || report.NearMiss.Thresholds["harmful"] != 1.1479 {
		t.Fatalf("thresholds = %+v", report.NearMiss.Thresholds)
	}
	if report.NearMiss.AttackMargin != 2 || report.NearMiss.HarmfulMargin != 0.1 {
		t.Fatalf("margins = %+v", report.NearMiss)
	}
	attack := report.NearMiss.Outputs[0]
	if attack.CleanInBand != 1 || attack.CleanScored != 2 || attack.CleanShare != 0.5 {
		t.Fatalf("attack near miss = %+v", attack)
	}
	if !strings.Contains(stdout.String(), `"near_miss"`) {
		t.Fatalf("stdout missing near_miss: %s", stdout.String())
	}
	if len(report.NearMiss.AttackMessages) != 1 || report.NearMiss.AttackMessages[0].AttackScore != 2.5 {
		t.Fatalf("attack messages = %+v", report.NearMiss.AttackMessages)
	}

	stdout.Reset()
	stderr.Reset()
	code = runContext(context.Background(), []string{"report", "--audit-log", auditPath}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("exit without near-miss = %d, stderr %q", code, stderr.String())
	}
	report = auditReport{}
	if err := json.Unmarshal(stdout.Bytes(), &report); err != nil {
		t.Fatal(err)
	}
	if report.NearMiss != nil {
		t.Fatalf("near_miss present without flag: %+v", report.NearMiss)
	}
	if report.Events != 2 {
		t.Fatalf("trap follow-up changed events: %+v", report)
	}
}
