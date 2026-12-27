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
	l.Log(AuditEvent{QueueID: "Q1", External: true, Scanned: true, Status: "clean", Findings: 0, Action: "continue", Mode: "shadow"})
	l.Log(AuditEvent{QueueID: "Q2", External: false, Scanned: false, Action: "continue"})

	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("lines = %d, want 2: %q", len(lines), buf.String())
	}
	var e AuditEvent
	if err := json.Unmarshal([]byte(lines[0]), &e); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if e.QueueID != "Q1" || e.Status != "clean" || e.Action != "continue" {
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
	l.Log(AuditEvent{QueueID: "Q1", Action: "continue"})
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
