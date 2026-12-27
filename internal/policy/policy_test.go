package policy

import (
	"strings"
	"testing"

	"github.com/TouchFlows/mimefence/internal/verdict"
)

func TestExternalInbound(t *testing.T) {
	tests := []struct {
		name string
		b    Boundary
		want bool
	}{
		{"port 25 no auth", Boundary{DaemonPort: "25"}, true},
		{"port 25 whitespace", Boundary{DaemonPort: " 25 "}, true},
		{"submission port", Boundary{DaemonPort: "587"}, false},
		{"missing port", Boundary{}, false},
		{"port 25 authenticated", Boundary{DaemonPort: "25", AuthAuthen: "alice@example.com"}, false},
		{"port 25 auth type only", Boundary{DaemonPort: "25", AuthType: "plain"}, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := ExternalInbound(tc.b); got != tc.want {
				t.Fatalf("ExternalInbound(%+v) = %v, want %v", tc.b, got, tc.want)
			}
		})
	}
}

func TestIsMIMEFenceHeader(t *testing.T) {
	for _, name := range []string{"X-MIMEFence-Status", "x-mimefence-rules", " X-MIMEFENCE-MODE ", "X-MIMEFence-"} {
		if !IsMIMEFenceHeader(name) {
			t.Fatalf("IsMIMEFenceHeader(%q) = false, want true", name)
		}
	}
	for _, name := range []string{"X-Spam-Flag", "ARC-Seal", "DKIM-Signature", "X-MIMEFenc", ""} {
		if IsMIMEFenceHeader(name) {
			t.Fatalf("IsMIMEFenceHeader(%q) = true, want false", name)
		}
	}
}

func TestValidMode(t *testing.T) {
	if !ValidMode(ModeShadow) {
		t.Fatal("shadow mode must be valid")
	}
	for _, mode := range []string{"", "enforce", "reject", "SHADOW"} {
		if ValidMode(mode) {
			t.Fatalf("ValidMode(%q) = true, want false", mode)
		}
	}
}

func TestShadowHeaders(t *testing.T) {
	findings := []verdict.Finding{
		{RuleID: "PI-001"},
		{RuleID: "PI-001"},
		{RuleID: "CLF-001"},
	}
	v := verdict.New(findings)
	headers := ShadowHeaders(v)
	want := map[string]string{
		HeaderVersionName:  SchemaVersion,
		HeaderModeName:     ModeShadow,
		HeaderStatusName:   string(verdict.StatusSuspicious),
		HeaderFindingsName: "3",
		HeaderRulesName:    "PI-001,CLF-001",
	}
	if len(headers) != len(want) {
		t.Fatalf("headers = %+v, want %d headers", headers, len(want))
	}
	for _, h := range headers {
		if got := want[h.Name]; got != h.Value {
			t.Fatalf("%s = %q, want %q", h.Name, h.Value, got)
		}
	}
}

func TestShadowHeadersCleanAndUnavailable(t *testing.T) {
	clean := ShadowHeaders(verdict.New(nil))
	for _, h := range clean {
		if h.Name == HeaderStatusName && h.Value != string(verdict.StatusClean) {
			t.Fatalf("clean status = %q", h.Value)
		}
		if h.Name == HeaderRulesName {
			t.Fatalf("clean verdict must not have rules header: %+v", clean)
		}
	}
	unavailable := ShadowHeaders(verdict.Unavailable())
	for _, h := range unavailable {
		if h.Name == HeaderStatusName && h.Value != string(verdict.StatusUnavailable) {
			t.Fatalf("unavailable status = %q, must never be clean", h.Value)
		}
	}
	// An unknown or empty status is reported as unavailable, never clean.
	for _, status := range []verdict.Status{"", "ok", "success"} {
		v := verdict.Verdict{Status: status}
		for _, h := range ShadowHeaders(v) {
			if h.Name == HeaderStatusName && h.Value != string(verdict.StatusUnavailable) {
				t.Fatalf("status %q reported as %q, want unavailable", status, h.Value)
			}
		}
	}
}

func TestShadowHeadersSanitizeValues(t *testing.T) {
	longID := strings.Repeat("A", 500)
	headers := ShadowHeaders(verdict.New([]verdict.Finding{
		{RuleID: "PI-001\r\nX-Injected: yes"},
		{RuleID: longID},
	}))
	for _, h := range headers {
		if strings.ContainsAny(h.Value, "\r\n\x00") {
			t.Fatalf("header %s has control characters: %q", h.Name, h.Value)
		}
		if len(h.Value) > maxHeaderValueLen {
			t.Fatalf("header %s value too long: %d", h.Name, len(h.Value))
		}
		for _, r := range h.Value {
			if r < 0x20 || r > 0x7e {
				t.Fatalf("header %s value has non-printable rune %q", h.Name, r)
			}
		}
	}
}
