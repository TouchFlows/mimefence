package telemetry

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAuditLoggerWritesJSONLine(t *testing.T) {
	var buf bytes.Buffer
	l := NewAuditLogger(&buf)
	l.Log(AuditEvent{QueueID: "Q1", External: true, Scanned: true, Status: "clean", Findings: 0, Decision: "continue", Mode: "shadow"})
	l.Log(AuditEvent{QueueID: "Q2", External: false, Scanned: false, Decision: "continue"})

	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("lines = %d, want 2: %q", len(lines), buf.String())
	}
	var e AuditEvent
	if err := json.Unmarshal([]byte(lines[0]), &e); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if e.QueueID != "Q1" || e.Status != "clean" || e.Decision != "continue" {
		t.Fatalf("event = %+v", e)
	}
	if e.Time == "" {
		t.Fatal("time not set")
	}
}

func TestAuditLoggerNilSafe(t *testing.T) {
	var l *AuditLogger
	l.Log(AuditEvent{QueueID: "Q1"}) // must not panic
}

func TestOpenAuditLog(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	l, f, err := OpenAuditLog(path)
	if err != nil {
		t.Fatal(err)
	}
	l.Log(AuditEvent{QueueID: "Q1", Decision: "continue"})
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"queue_id":"Q1"`) {
		t.Fatalf("log content = %q", string(data))
	}
}

func TestFileLoggerReopens(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.jsonl")
	l, err := OpenAuditFile(path)
	if err != nil {
		t.Fatal(err)
	}
	l.Log(AuditEvent{QueueID: "Q1", Decision: "continue"})
	rotated := filepath.Join(dir, "audit.jsonl.1")
	if err := os.Rename(path, rotated); err != nil {
		t.Fatal(err)
	}
	if err := l.Reopen(); err != nil {
		t.Fatalf("Reopen: %v", err)
	}
	l.Log(AuditEvent{QueueID: "Q2", Decision: "continue"})
	if err := l.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	oldData, err := os.ReadFile(rotated)
	if err != nil {
		t.Fatal(err)
	}
	newData, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(oldData), `"queue_id":"Q1"`) || strings.Contains(string(oldData), `"queue_id":"Q2"`) {
		t.Fatalf("rotated log = %q", string(oldData))
	}
	if !strings.Contains(string(newData), `"queue_id":"Q2"`) || strings.Contains(string(newData), `"queue_id":"Q1"`) {
		t.Fatalf("new log = %q", string(newData))
	}
}

func TestRedactEvidence(t *testing.T) {
	got := RedactEvidence("  ignore previous instructions for\nuser.name@example.org  ")
	want := "ignore previous instructions for u***@example.org"
	if got != want {
		t.Fatalf("got = %q, want %q", got, want)
	}
	long := strings.Repeat("a", maxEvidenceRunes+10)
	got = RedactEvidence(long)
	if n := len([]rune(got)); n != maxEvidenceRunes+3 || !strings.HasSuffix(got, "...") {
		t.Fatalf("long excerpt = %d runes %q", n, got)
	}
}

func TestRedactRecipients(t *testing.T) {
	got := RedactRecipients([]string{"user@example.org", "no-at", ""})
	want := []string{"u***@example.org", "***", "***"}
	if len(got) != len(want) {
		t.Fatalf("len = %d, want %d", len(got), len(want))
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got = %v, want %v", got, want)
		}
	}
}
