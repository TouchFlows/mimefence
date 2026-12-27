package verdict

import (
	"encoding/json"
	"testing"
)

func TestNewClean(t *testing.T) {
	v := New(nil)
	if v.SchemaVersion != SchemaVersion {
		t.Fatalf("schema version = %q, want %q", v.SchemaVersion, SchemaVersion)
	}
	if v.Status != StatusClean {
		t.Fatalf("status = %q, want %q", v.Status, StatusClean)
	}
	if v.Findings == nil || len(v.Findings) != 0 {
		t.Fatalf("findings = %#v, want empty non-nil slice", v.Findings)
	}
}

func TestNewSuspicious(t *testing.T) {
	v := New([]Finding{{
		RuleID:   "PI-001",
		Category: CategoryInstructionPattern,
		Severity: SeverityMedium,
		Title:    "Instruction pattern",
		Location: Location{Part: "1"},
	}})
	if v.Status != StatusSuspicious {
		t.Fatalf("status = %q, want %q", v.Status, StatusSuspicious)
	}
}

func TestUnavailableIsNotClean(t *testing.T) {
	v := Unavailable()
	if v.Status == StatusClean || v.Status != StatusUnavailable {
		t.Fatalf("status = %q, want %q", v.Status, StatusUnavailable)
	}
	if v.Findings == nil {
		t.Fatal("findings must not be nil")
	}
}

func TestJSONContract(t *testing.T) {
	v := New([]Finding{{
		RuleID:   "UNI-BIDI",
		Category: CategoryUnicodeObfuscation,
		Severity: SeverityMedium,
		Title:    "Bidirectional control characters found",
		Evidence: "U+202E x1",
		Location: Location{Part: "1", MediaType: "text/html", Line: 4},
	}})
	data, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatal(err)
	}
	if got["schema_version"] != "1" || got["status"] != "suspicious" {
		t.Fatalf("unexpected JSON: %s", data)
	}
	findings, ok := got["findings"].([]any)
	if !ok || len(findings) != 1 {
		t.Fatalf("unexpected findings JSON: %s", data)
	}
}
