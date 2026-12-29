package telemetry

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestAuditTrapRecordFieldsAndNoContent(t *testing.T) {
	var buf bytes.Buffer
	l := NewAuditLogger(&buf)
	l.Log(AuditEvent{
		Event:   "trap",
		QueueID: "Q1",
		Trap: &AuditTrap{
			Mode:          "shadow",
			Status:        "evaluated",
			Backend:       "onnx",
			Model:         "model.int8.onnx",
			Score:         50,
			Signals:       []string{"CANARY_LABEL_CHANGE"},
			WouldSeverity: "medium",
			WouldFlag:     true,
			LatencyMs:     12,
		},
	})
	l.Log(AuditEvent{
		Event:   "trap",
		QueueID: "Q2",
		Trap:    &AuditTrap{Mode: "shadow", Status: "queue_full", WouldFlag: false},
	})
	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("lines = %d", len(lines))
	}
	var first AuditEvent
	if err := json.Unmarshal([]byte(lines[0]), &first); err != nil {
		t.Fatal(err)
	}
	if first.Event != "trap" || first.QueueID != "Q1" || first.Trap == nil {
		t.Fatalf("event = %+v", first)
	}
	if len(first.Trap.Signals) != 1 || first.Trap.Signals[0] != "CANARY_LABEL_CHANGE" {
		t.Fatalf("signals = %v", first.Trap.Signals)
	}
	if !first.Trap.WouldFlag || first.Trap.WouldSeverity != "medium" || first.Trap.Score != 50 || first.Trap.Backend != "onnx" {
		t.Fatalf("trap = %+v", first.Trap)
	}
	if !strings.Contains(lines[1], `"would_flag":false`) {
		t.Fatalf("false would_flag omitted: %s", lines[1])
	}
	for _, forbidden := range []string{"MF-CANARY", "MF-BAIT", "sealed reference", "reply", "prompt", "message", `"text"`, `"body"`} {
		if strings.Contains(strings.ToLower(buf.String()), forbidden) {
			t.Fatalf("audit JSON contains forbidden content %q: %s", forbidden, buf.String())
		}
	}
}
