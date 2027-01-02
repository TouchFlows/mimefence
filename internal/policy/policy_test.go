package policy

import (
	"strconv"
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

func TestModeRankOrdering(t *testing.T) {
	shadow, quarantine, enforce := ModeRank(ModeShadow), ModeRank(ModeQuarantine), ModeRank(ModeEnforce)
	if !(shadow < quarantine && quarantine < enforce) {
		t.Fatalf("mode ranks = shadow:%d quarantine:%d enforce:%d, want increasing restrictiveness", shadow, quarantine, enforce)
	}
	if ModeRank("") != 0 || ModeRank("bogus") != 0 {
		t.Fatal("unknown mode rank must be 0")
	}
}

func TestValidMode(t *testing.T) {
	if !ValidMode(ModeShadow) {
		t.Fatal("shadow mode must be valid")
	}
	for _, mode := range []string{"", "reject", "SHADOW"} {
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
		HeaderDecisionName: DecisionContinue,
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

func TestHeaderContract(t *testing.T) {
	clean := verdict.New(nil)
	suspicious := verdict.New([]verdict.Finding{
		{RuleID: "PI-001", Severity: verdict.SeverityHigh},
		{RuleID: "CLF-001", Severity: verdict.SeverityMedium},
	})
	belowThreshold := verdict.New([]verdict.Finding{
		{RuleID: "UNI-ZW", Severity: verdict.SeverityMedium},
	})
	unavailable := verdict.Unavailable()
	tests := []struct {
		name     string
		mode     string
		v        verdict.Verdict
		decision string
		want     []Header
	}{
		{
			name:     "shadow clean",
			mode:     ModeShadow,
			v:        clean,
			decision: DecisionFor(ModeShadow, clean, false),
			want: []Header{
				{HeaderVersionName, "1"},
				{HeaderModeName, ModeShadow},
				{HeaderStatusName, "clean"},
				{HeaderDecisionName, DecisionContinue},
				{HeaderFindingsName, "0"},
			},
		},
		{
			name:     "shadow suspicious with findings",
			mode:     ModeShadow,
			v:        suspicious,
			decision: DecisionFor(ModeShadow, suspicious, true),
			want: []Header{
				{HeaderVersionName, "1"},
				{HeaderModeName, ModeShadow},
				{HeaderStatusName, "suspicious"},
				{HeaderDecisionName, DecisionContinue},
				{HeaderFindingsName, "2"},
				{HeaderRulesName, "PI-001,CLF-001"},
			},
		},
		{
			name:     "quarantine continue",
			mode:     ModeQuarantine,
			v:        belowThreshold,
			decision: DecisionFor(ModeQuarantine, belowThreshold, false),
			want: []Header{
				{HeaderVersionName, "1"},
				{HeaderModeName, ModeQuarantine},
				{HeaderStatusName, "suspicious"},
				{HeaderDecisionName, DecisionContinue},
				{HeaderFindingsName, "1"},
				{HeaderRulesName, "UNI-ZW"},
			},
		},
		{
			name:     "quarantine suspicious with decision quarantine",
			mode:     ModeQuarantine,
			v:        suspicious,
			decision: DecisionFor(ModeQuarantine, suspicious, true),
			want: []Header{
				{HeaderVersionName, "1"},
				{HeaderModeName, ModeQuarantine},
				{HeaderStatusName, "suspicious"},
				{HeaderDecisionName, DecisionQuarantine},
				{HeaderFindingsName, "2"},
				{HeaderRulesName, "PI-001,CLF-001"},
			},
		},
		{
			name:     "enforce suspicious below threshold",
			mode:     ModeEnforce,
			v:        belowThreshold,
			decision: DecisionFor(ModeEnforce, belowThreshold, false),
			want: []Header{
				{HeaderVersionName, "1"},
				{HeaderModeName, ModeEnforce},
				{HeaderStatusName, "suspicious"},
				{HeaderDecisionName, DecisionContinue},
				{HeaderFindingsName, "1"},
				{HeaderRulesName, "UNI-ZW"},
			},
		},
		{
			name:     "unavailable",
			mode:     ModeShadow,
			v:        unavailable,
			decision: DecisionFor(ModeShadow, unavailable, false),
			want: []Header{
				{HeaderVersionName, "1"},
				{HeaderModeName, ModeShadow},
				{HeaderStatusName, "unavailable"},
				{HeaderDecisionName, DecisionContinue},
				{HeaderFindingsName, "0"},
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := HeadersForMode(tc.mode, tc.v, tc.decision)
			if len(got) != len(tc.want) {
				t.Fatalf("headers = %+v, want %+v", got, tc.want)
			}
			for i := range tc.want {
				if got[i] != tc.want[i] {
					t.Fatalf("header %d = %+v, want %+v (all: %+v)", i, got[i], tc.want[i], got)
				}
			}
		})
	}
}

func TestDecisionFor(t *testing.T) {
	suspicious := verdict.New([]verdict.Finding{{RuleID: "PI-001", Severity: verdict.SeverityMedium}})
	clean := verdict.New(nil)
	unavailable := verdict.Unavailable()
	tests := []struct {
		name           string
		mode           string
		v              verdict.Verdict
		thresholdBlock bool
		want           string
	}{
		{"shadow suspicious", ModeShadow, suspicious, true, DecisionContinue},
		{"shadow suspicious below threshold", ModeShadow, suspicious, false, DecisionContinue},
		{"enforce suspicious blocked", ModeEnforce, suspicious, true, DecisionReject},
		{"enforce suspicious below threshold", ModeEnforce, suspicious, false, DecisionContinue},
		{"enforce clean", ModeEnforce, clean, false, DecisionContinue},
		{"enforce unavailable", ModeEnforce, unavailable, false, DecisionContinue},
		{"quarantine suspicious at threshold", ModeQuarantine, suspicious, true, DecisionQuarantine},
		{"quarantine suspicious below threshold", ModeQuarantine, suspicious, false, DecisionContinue},
		{"quarantine clean", ModeQuarantine, clean, false, DecisionContinue},
		{"unknown mode suspicious", "bogus", suspicious, true, DecisionContinue},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := DecisionFor(tc.mode, tc.v, tc.thresholdBlock); got != tc.want {
				t.Fatalf("DecisionFor(%q, %s, %v) = %q, want %q", tc.mode, tc.v.Status, tc.thresholdBlock, got, tc.want)
			}
		})
	}
}

func TestHeadersIncludeDecision(t *testing.T) {
	suspicious := verdict.New([]verdict.Finding{{RuleID: "PI-001", Severity: verdict.SeverityHigh}})
	headers := HeadersForMode(ModeEnforce, suspicious, DecisionReject)
	want := map[string]string{
		HeaderModeName:     ModeEnforce,
		HeaderStatusName:   string(verdict.StatusSuspicious),
		HeaderDecisionName: DecisionReject,
	}
	got := make(map[string]string, len(headers))
	for _, h := range headers {
		got[h.Name] = h.Value
	}
	for name, value := range want {
		if got[name] != value {
			t.Fatalf("%s = %q, want %q (headers: %+v)", name, got[name], value, headers)
		}
	}
	// An unknown decision is reported as continue, never as an unchecked value.
	for _, h := range HeadersForMode(ModeEnforce, suspicious, "bogus") {
		if h.Name == HeaderDecisionName && h.Value != DecisionContinue {
			t.Fatalf("unknown decision reported as %q, want continue", h.Value)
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

func TestValidRecipientMode(t *testing.T) {
	for _, m := range []string{"", ModeSkip, ModeShadow, ModeEnforce, ModeQuarantine} {
		if !ValidRecipientMode(m) {
			t.Fatalf("ValidRecipientMode(%q) = false, want true", m)
		}
	}
	for _, m := range []string{"reject", "SHADOW", "bogus"} {
		if ValidRecipientMode(m) {
			t.Fatalf("ValidRecipientMode(%q) = true, want false", m)
		}
	}
}

func TestResolveRecipientMode(t *testing.T) {
	rules := []RecipientRule{
		{Pattern: "admin@example.com", Mode: ModeSkip},
		{Pattern: "@example.com", Mode: ModeEnforce},
		{Pattern: "*", Mode: ModeShadow},
	}
	tests := []struct {
		name        string
		recipients  []string
		defaultMode string
		want        string
	}{
		{"no recipients", nil, ModeShadow, ModeShadow},
		{"no rules", []string{"a@b.com"}, ModeShadow, ModeShadow}, // defaultMode used when no rules
		{"exact skip", []string{"admin@example.com"}, ModeShadow, ""},
		{"domain enforce", []string{"user@example.com"}, ModeShadow, ModeEnforce},
		{"wildcard shadow", []string{"user@other.com"}, ModeShadow, ModeShadow},
		{"mixed most restrictive", []string{"admin@example.com", "user@example.com"}, ModeShadow, ModeEnforce},
		{"all skip", []string{"admin@example.com"}, ModeShadow, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := rules
			if tc.name == "no rules" {
				r = nil
			}
			got := ResolveRecipientMode(tc.recipients, r, tc.defaultMode)
			if got != tc.want {
				t.Fatalf("ResolveRecipientMode(%v) = %q, want %q", tc.recipients, got, tc.want)
			}
		})
	}
}

func TestResolveRecipientPolicy(t *testing.T) {
	rules := []RecipientRule{
		{Pattern: "admin@example.com", Mode: ModeSkip},
		{Pattern: "@example.com", Mode: ModeEnforce, BlockMinSeverity: "high", BlockRules: []string{"PI-001"}},
		{Pattern: "*", Mode: ModeShadow},
	}
	tests := []struct {
		name         string
		recipients   []string
		rules        []RecipientRule
		defaultMode  string
		defaultMin   string
		defaultRules []string
		wantMode     string
		wantMin      string
		wantRules    []string
	}{
		{"no rules", []string{"user@example.com"}, nil, ModeShadow, "medium", nil, ModeShadow, "medium", nil},
		{"override", []string{"user@example.com"}, rules, ModeShadow, "medium", []string{"PI-002"}, ModeEnforce, "high", []string{"PI-001"}},
		{"shadow rule overrides quarantine default", []string{"smoke@example.com"}, []RecipientRule{
			{Pattern: "smoke@example.com", Mode: ModeShadow},
		}, ModeQuarantine, "high", nil, ModeShadow, "high", nil},
		{"quarantine default applies to unmatched recipients", []string{"smoke@example.com", "other@example.com"}, []RecipientRule{
			{Pattern: "smoke@example.com", Mode: ModeShadow},
		}, ModeQuarantine, "high", nil, ModeQuarantine, "high", nil},
		{"skip all", []string{"admin@example.com"}, rules, ModeShadow, "medium", nil, "", "medium", nil},
		{"most restrictive wins", []string{"admin@example.com", "user@example.com"}, rules, ModeShadow, "medium", nil, ModeEnforce, "high", []string{"PI-001"}},
		{"same mode block rules override", []string{"user@example.com"}, []RecipientRule{
			{Pattern: "@example.com", Mode: ModeEnforce, BlockRules: []string{"PI-002"}},
		}, ModeEnforce, "medium", []string{"PI-001"}, ModeEnforce, "medium", []string{"PI-002"}},
		{"same mode less restrictive severity override", []string{"user@example.com"}, []RecipientRule{
			{Pattern: "@example.com", Mode: ModeEnforce, BlockMinSeverity: "medium"},
		}, ModeEnforce, "high", nil, ModeEnforce, "medium", nil},
		{"same mode equal severity with block rules", []string{"user@example.com"}, []RecipientRule{
			{Pattern: "@example.com", Mode: ModeEnforce, BlockMinSeverity: "medium", BlockRules: []string{"CLF-001"}},
		}, ModeEnforce, "medium", []string{"PI-001"}, ModeEnforce, "medium", []string{"CLF-001"}},
		{"same mode shadow severity override", []string{"user@example.com"}, []RecipientRule{
			{Pattern: "@example.com", Mode: ModeShadow, BlockMinSeverity: "high"},
		}, ModeShadow, "medium", nil, ModeShadow, "high", nil},
		{"rule override keeps default severity when unset", []string{"user@example.com"}, []RecipientRule{
			{Pattern: "@example.com", Mode: ModeEnforce, BlockRules: []string{"PI-002"}},
		}, ModeEnforce, "high", []string{"PI-001"}, ModeEnforce, "high", []string{"PI-002"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := ResolveRecipientPolicy(tc.recipients, tc.rules, tc.defaultMode, tc.defaultMin, tc.defaultRules)
			if got.Mode != tc.wantMode || got.BlockMinSeverity != tc.wantMin {
				t.Fatalf("ResolveRecipientPolicy(%v) = %+v, want mode=%q min=%q", tc.recipients, got, tc.wantMode, tc.wantMin)
			}
			if len(got.BlockRules) != len(tc.wantRules) {
				t.Fatalf("block rules = %v, want %v", got.BlockRules, tc.wantRules)
			}
			for i := range got.BlockRules {
				if got.BlockRules[i] != tc.wantRules[i] {
					t.Fatalf("block rules = %v, want %v", got.BlockRules, tc.wantRules)
				}
			}
		})
	}
}

func TestMaxSeverity(t *testing.T) {
	tests := []struct {
		name     string
		findings []verdict.Finding
		want     string
	}{
		{"none", nil, ""},
		{"medium", []verdict.Finding{{RuleID: "a", Severity: verdict.SeverityMedium}}, "medium"},
		{"high", []verdict.Finding{{RuleID: "a", Severity: verdict.SeverityMedium}, {RuleID: "b", Severity: verdict.SeverityHigh}}, "high"},
		{"empty severity counts as medium", []verdict.Finding{{RuleID: "a"}}, "medium"},
		{"unknown severity", []verdict.Finding{{RuleID: "a", Severity: "low"}}, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := MaxSeverity(tc.findings); got != tc.want {
				t.Fatalf("MaxSeverity = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestValidUnavailableAction(t *testing.T) {
	for _, action := range []string{"", UnavailableContinue, UnavailableTempfail} {
		if !ValidUnavailableAction(action) {
			t.Fatalf("ValidUnavailableAction(%q) = false, want true", action)
		}
	}
	for _, action := range []string{"defer", "reject", "CONTINUE"} {
		if ValidUnavailableAction(action) {
			t.Fatalf("ValidUnavailableAction(%q) = true, want false", action)
		}
	}
}

func TestHeaderContractComplete(t *testing.T) {
	// Lock the full header list for every mode and verdict. A change to
	// the contract must bump SchemaVersion and update this test.
	modeList := []string{ModeShadow, ModeEnforce, ModeQuarantine}
	verdictList := []verdict.Verdict{
		verdict.New(nil),
		verdict.New([]verdict.Finding{
			{RuleID: "PI-001", Severity: verdict.SeverityHigh},
			{RuleID: "CLF-001", Severity: verdict.SeverityMedium},
		}),
		verdict.Unavailable(),
	}

	for _, mode := range modeList {
		for _, v := range verdictList {
			for _, thresholdBlock := range []bool{false, true} {
				decision := DecisionFor(mode, v, thresholdBlock)
				got := HeadersForMode(mode, v, decision)

				expected := []Header{
					{Name: HeaderVersionName, Value: SchemaVersion},
					{Name: HeaderModeName, Value: mode},
					{Name: HeaderStatusName, Value: string(v.Status)},
					{Name: HeaderDecisionName, Value: decision},
					{Name: HeaderFindingsName, Value: strconv.Itoa(len(v.Findings))},
				}
				if rules := RuleList(v.Findings); rules != "" {
					expected = append(expected, Header{Name: HeaderRulesName, Value: rules})
				}

				if len(got) != len(expected) {
					t.Fatalf("%s/%v (blocked=%v): %d headers, want %d", mode, v.Status, thresholdBlock, len(got), len(expected))
				}
				for i := range got {
					if got[i] != expected[i] {
						t.Fatalf("%s/%v (blocked=%v) header %d = %+v, want %+v", mode, v.Status, thresholdBlock, i, got[i], expected[i])
					}
				}
			}
		}
	}
}

func TestRuleIDWarnings(t *testing.T) {
	tests := []struct {
		name string
		ids  []string
		want string
	}{
		{"none", nil, ""},
		{"known IDs", []string{"PI-001", " CLF-001 ", "UNI-TAG", "PI-009", "TRP-001"}, ""},
		{"trap block rule", []string{"TRP-001"}, ""},
		{"unknown", []string{"BAD-001"}, `unknown rule ID "BAD-001"`},
		{"duplicate", []string{"PI-001", " PI-001 "}, `duplicate rule ID "PI-001"`},
		{"unknown and duplicate in order", []string{"BAD-001", "BAD-001", "PI-002", "PI-002"}, `unknown rule ID "BAD-001"|duplicate rule ID "BAD-001"|duplicate rule ID "PI-002"`},
		{"empty skipped", []string{"", "  "}, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := strings.Join(RuleIDWarnings(tc.ids), "|"); got != tc.want {
				t.Fatalf("RuleIDWarnings(%v) = %q, want %q", tc.ids, got, tc.want)
			}
		})
	}
}

func TestBlockingRuleIDs(t *testing.T) {
	findings := []verdict.Finding{
		{RuleID: "", Severity: verdict.SeverityMedium},
		{RuleID: "PI-001", Severity: verdict.SeverityMedium},
		{RuleID: "CLF-001", Severity: verdict.SeverityHigh},
		{RuleID: "PI-001", Severity: verdict.SeverityHigh},
		{RuleID: "LOW-001", Severity: "low"},
	}
	tests := []struct {
		name  string
		min   string
		rules []string
		want  string
	}{
		{"medium default", "", nil, "PI-001,CLF-001"},
		{"high threshold", "high", nil, "CLF-001,PI-001"},
		{"listed rules", "medium", []string{"PI-001"}, "PI-001"},
		{"no matching rule", "medium", []string{"OTHER"}, ""},
		{"high with listed rule", "high", []string{"PI-001"}, "PI-001"},
		{"empty rule ID skipped", "medium", nil, "PI-001,CLF-001"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := strings.Join(BlockingRuleIDs(findings, tc.min, tc.rules), ",")
			if got != tc.want {
				t.Fatalf("BlockingRuleIDs = %q, want %q", got, tc.want)
			}
			if blocked := ShouldBlock(findings, tc.min, tc.rules); blocked != (tc.want != "") {
				t.Fatalf("ShouldBlock = %v, want %v", blocked, tc.want != "")
			}
			if tc.name == "empty rule ID skipped" && !ShouldBlock([]verdict.Finding{{Severity: verdict.SeverityMedium}}, tc.min, tc.rules) {
				t.Fatal("empty rule ID must still block when no rule filter is set")
			}
		})
	}
}

func TestShouldBlock(t *testing.T) {
	medium := []verdict.Finding{{RuleID: "PI-001", Severity: verdict.SeverityMedium}}
	high := []verdict.Finding{{RuleID: "PI-002", Severity: verdict.SeverityHigh}}
	tests := []struct {
		name     string
		findings []verdict.Finding
		min      string
		rules    []string
		want     bool
	}{
		{"no findings", nil, "medium", nil, false},
		{"default any medium blocks", medium, "", nil, true},
		{"high threshold skips medium", medium, "high", nil, false},
		{"high threshold blocks high", high, "high", nil, true},
		{"listed rule blocks", medium, "medium", []string{"PI-001"}, true},
		{"unlisted rule does not block", medium, "medium", []string{"CLF-001"}, false},
		{"unknown severity does not block", []verdict.Finding{{RuleID: "X", Severity: "low"}}, "medium", nil, false},
		{"empty rule ID blocks without filter", []verdict.Finding{{Severity: verdict.SeverityMedium}}, "medium", nil, true},
		{"empty rule ID does not block with filter", []verdict.Finding{{Severity: verdict.SeverityMedium}}, "medium", []string{"PI-001"}, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := ShouldBlock(tc.findings, tc.min, tc.rules); got != tc.want {
				t.Fatalf("ShouldBlock = %v, want %v", got, tc.want)
			}
		})
	}
}
