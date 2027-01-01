// Package policy defines the external-inbound boundary and shadow-mode
// verdict policy for the Milter adapter.
package policy

import (
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/TouchFlows/mimefence/internal/verdict"
)

const (
	// ModeShadow scans external inbound mail and adds informational headers
	// only. It never changes delivery. It is the only Phase 3 mode.
	ModeShadow = "shadow"

	// ModeEnforce rejects suspicious messages while letting clean/unavailable continue.
	ModeEnforce = "enforce"

	// ModeQuarantine keeps delivery of suspicious mail. Mail that meets the
	// block threshold is marked with the mode, status and decision headers so a
	// Sieve rule can move it to a quarantine folder. Mail below the threshold
	// gets decision continue and stays in the inbox.
	ModeQuarantine = "quarantine"

	// ModeSkip means do not scan the message for this recipient.
	ModeSkip = "skip"

	// UnavailableContinue lets mail through when a scan is unavailable
	// (fail-open). UnavailableTempfail asks the MTA to defer the message.
	UnavailableContinue = "continue"
	UnavailableTempfail = "tempfail"

	// DefaultMilterMaxMessageBytes is the default buffered-message limit.
	DefaultMilterMaxMessageBytes = 64 << 20
	// DefaultMilterMaxConnections is the default active-connection limit.
	DefaultMilterMaxConnections = 64

	// HeaderPrefix is the reserved header namespace for MIMEFence results.
	// Incoming headers with this prefix are never trusted and are stripped
	// before MIMEFence adds its own.
	HeaderPrefix = "X-MIMEFence-"

	HeaderVersionName  = "X-MIMEFence-Version"
	HeaderModeName     = "X-MIMEFence-Mode"
	HeaderStatusName   = "X-MIMEFence-Status"
	HeaderDecisionName = "X-MIMEFence-Decision"
	HeaderFindingsName = "X-MIMEFence-Findings"
	HeaderRulesName    = "X-MIMEFence-Rules"

	// Decision values state what the Milter does with the message. They are
	// separate from the scan status: suspicious mail can still be delivered
	// when a block threshold is not met.
	DecisionContinue   = "continue"
	DecisionReject     = "reject"
	DecisionQuarantine = "quarantine"
	DecisionTempfail   = "tempfail"

	// SchemaVersion is the version of the X-MIMEFence-* header contract.
	SchemaVersion = "1"

	maxHeaderValueLen = 200
	maxRuleIDs        = 20
)

// Boundary is the trusted MTA service information used to decide whether a
// message came through the external inbound service. It comes from Postfix
// macros, never from message headers or the From: domain.
type Boundary struct {
	DaemonPort string
	AuthAuthen string
	AuthType   string
}

// ExternalInbound reports whether the message was received on the external
// port-25 service without SASL authentication. Messages on any other port or
// with SASL authentication are not scanned.
func ExternalInbound(b Boundary) bool {
	return strings.TrimSpace(b.DaemonPort) == "25" &&
		strings.TrimSpace(b.AuthAuthen) == "" &&
		strings.TrimSpace(b.AuthType) == ""
}

// ValidMode reports whether mode is supported as a global server mode.
func ValidMode(mode string) bool {
	return mode == ModeShadow || mode == ModeEnforce || mode == ModeQuarantine
}

// ValidUnavailableAction reports whether action is supported for an
// unavailable scan. An empty action means the default, continue.
func ValidUnavailableAction(action string) bool {
	return action == "" || action == UnavailableContinue || action == UnavailableTempfail
}

// ValidRecipientMode reports whether mode is supported as a per-recipient mode.
// An empty mode means "use the global default".
func ValidRecipientMode(mode string) bool {
	return mode == "" || mode == ModeSkip || mode == ModeShadow || mode == ModeEnforce || mode == ModeQuarantine
}

// ModeRank returns the restrictiveness rank of a mode. Higher is stricter.
// Unknown modes rank as 0 (no scan).
func ModeRank(mode string) int {
	switch mode {
	case ModeShadow:
		return 1
	case ModeQuarantine:
		return 2
	case ModeEnforce:
		return 3
	default:
		return 0
	}
}

// RecipientRule maps a recipient pattern to a mode and optional block overrides.
// Pattern may be an exact address (user@example.com), a domain (@example.com
// or *@example.com), or "*" for any recipient. Matching is case-insensitive.
// BlockMinSeverity and BlockRules override the global settings for matching
// recipients; an empty value means use the global setting.
type RecipientRule struct {
	Pattern          string
	Mode             string
	BlockMinSeverity string
	BlockRules       []string
}

// RecipientResolution is the effective mode and block settings for a message.
type RecipientResolution struct {
	Mode             string
	BlockMinSeverity string
	BlockRules       []string
}

// ResolveRecipientPolicy determines the effective scan mode and block settings
// for a message given its recipients and ordered per-recipient rules. The first
// matching rule wins for a single recipient; unmatched recipients use the
// default mode. Across recipients the most restrictive mode wins, and its block
// overrides are used. An empty rule list returns the defaults. If all
// recipients resolve to skip, Mode is "".
func ResolveRecipientPolicy(recipients []string, rules []RecipientRule, defaultMode, defaultMinSeverity string, defaultBlockRules []string) RecipientResolution {
	result := RecipientResolution{
		Mode:             defaultMode,
		BlockMinSeverity: defaultMinSeverity,
		BlockRules:       append([]string(nil), defaultBlockRules...),
	}
	if len(rules) == 0 || len(recipients) == 0 {
		return result
	}
	bestRank := 0
	bestSeverityRank := 0
	bestFromRule := false
	hasScan := false
	bestSet := false
	best := result
	for _, rcpt := range recipients {
		r := normalizeRecipient(rcpt)
		var matched *RecipientRule
		for i := range rules {
			if matchPattern(rules[i].Pattern, r) {
				matched = &rules[i]
				break
			}
		}
		candidateMode := defaultMode
		candidateMin := defaultMinSeverity
		candidateRules := append([]string(nil), defaultBlockRules...)
		candidateFromRule := false
		if matched != nil {
			if strings.TrimSpace(matched.Mode) != "" {
				candidateMode = matched.Mode
				candidateFromRule = true
			}
			if strings.TrimSpace(matched.BlockMinSeverity) != "" {
				candidateMin = matched.BlockMinSeverity
				candidateFromRule = true
			}
			if matched.BlockRules != nil {
				candidateRules = append([]string(nil), matched.BlockRules...)
				candidateFromRule = true
			}
		}
		if candidateMode == ModeSkip {
			continue
		}
		hasScan = true
		modeRank := ModeRank(candidateMode)
		severityRankValue := severityRank(candidateMin)
		// A matched rule's mode overrides a stricter default mode for that
		// recipient. A matched rule's block overrides apply even when its mode
		// rank equals another candidate's mode rank. Across candidates, the
		// most restrictive severity wins.
		replace := false
		switch {
		case !bestSet:
			replace = true
		case modeRank > bestRank:
			replace = true
		case modeRank == bestRank && candidateFromRule && !bestFromRule:
			replace = true
		case modeRank == bestRank && candidateFromRule == bestFromRule && severityRankValue > bestSeverityRank:
			replace = true
		}
		if replace {
			best = RecipientResolution{
				Mode:             candidateMode,
				BlockMinSeverity: candidateMin,
				BlockRules:       candidateRules,
			}
			bestRank = modeRank
			bestSeverityRank = severityRankValue
			bestFromRule = candidateFromRule
			bestSet = true
		}
	}
	if !hasScan {
		return RecipientResolution{Mode: "", BlockMinSeverity: defaultMinSeverity, BlockRules: append([]string(nil), defaultBlockRules...)}
	}
	return best
}

// ResolveRecipientMode determines the effective scan mode for a message given
// its recipients and ordered per-recipient rules. The first matching rule wins
// for a single recipient; across recipients the most restrictive mode wins.
// An empty rule list returns defaultMode. If all recipients resolve to skip,
// it returns "" (do not scan).
func ResolveRecipientMode(recipients []string, rules []RecipientRule, defaultMode string) string {
	if len(rules) == 0 {
		return defaultMode
	}
	if len(recipients) == 0 {
		return defaultMode
	}
	best := ""
	bestRank := 0
	hasScan := false
	for _, rcpt := range recipients {
		mode := matchRecipient(rcpt, rules, defaultMode)
		if mode == ModeSkip {
			continue
		}
		hasScan = true
		if r := ModeRank(mode); r > bestRank {
			bestRank = r
			best = mode
		}
	}
	if !hasScan {
		return ""
	}
	if best == "" {
		return defaultMode
	}
	return best
}

// matchRecipient returns the mode for a single recipient from ordered rules.
func matchRecipient(rcpt string, rules []RecipientRule, defaultMode string) string {
	r := normalizeRecipient(rcpt)
	for _, rule := range rules {
		if matchPattern(rule.Pattern, r) {
			return rule.Mode
		}
	}
	return defaultMode
}

func normalizeRecipient(rcpt string) string {
	r := strings.ToLower(strings.TrimSpace(rcpt))
	r = strings.TrimPrefix(r, "<")
	r = strings.TrimSuffix(r, ">")
	return r
}

func matchPattern(pattern, rcpt string) bool {
	p := strings.ToLower(strings.TrimSpace(pattern))
	if p == "" {
		return false
	}
	if p == "*" {
		return true
	}
	if p == rcpt {
		return true
	}
	// @domain or *@domain
	if strings.HasPrefix(p, "@") {
		return strings.HasSuffix(rcpt, p)
	}
	if strings.HasPrefix(p, "*@") {
		return strings.HasSuffix(rcpt, p[1:])
	}
	return false
}

// severityRank orders finding severities. Unknown severities rank as 0.
func severityRank(s string) int {
	switch s {
	case "", string(verdict.SeverityMedium):
		return 1
	case string(verdict.SeverityHigh):
		return 2
	default:
		return 0
	}
}

// ShouldBlock reports whether findings meet the block threshold. minSeverity
// is "medium" (the default, so any finding blocks) or "high". When blockRules
// is not empty, only findings whose rule ID is listed can block. A finding
// with an empty rule ID still blocks when blockRules is empty.
func ShouldBlock(findings []verdict.Finding, minSeverity string, blockRules []string) bool {
	min, allowed := blockSettings(minSeverity, blockRules)
	for _, f := range findings {
		if blocksFinding(f, min, allowed) {
			return true
		}
	}
	return false
}

// knownRuleIDs lists the scanner rule IDs that can appear in findings. Keep it
// in sync with the deterministic and classifier rules.
var knownRuleIDs = map[string]bool{
	"PI-001": true, "PI-002": true, "PI-003": true,
	"PI-004": true, "PI-005": true, "PI-006": true,
	"PI-007": true, "PI-008": true, "PI-009": true,
	"UNI-BIDI": true, "UNI-TAG": true, "UNI-ZW": true,
	"CLF-001": true, "CLF-002": true, "TRP-001": true,
}

// KnownRuleIDs returns the known scanner rule IDs in sorted order.
func KnownRuleIDs() []string {
	ids := make([]string, 0, len(knownRuleIDs))
	for id := range knownRuleIDs {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}

// RuleIDWarnings returns a warning for each duplicate or unknown rule ID in
// input order. Empty IDs are skipped.
func RuleIDWarnings(ruleIDs []string) []string {
	seen := make(map[string]bool, len(ruleIDs))
	var warnings []string
	for _, raw := range ruleIDs {
		id := strings.TrimSpace(raw)
		if id == "" {
			continue
		}
		if seen[id] {
			warnings = append(warnings, fmt.Sprintf("duplicate rule ID %q", id))
			continue
		}
		seen[id] = true
		if !knownRuleIDs[id] {
			warnings = append(warnings, fmt.Sprintf("unknown rule ID %q", id))
		}
	}
	return warnings
}

// BlockingRuleIDs returns the deduplicated rule IDs of the findings that meet
// the block threshold and block rule list, in finding order. It uses the same
// checks as ShouldBlock, but skips findings with an empty rule ID because they
// have no rule ID to report.
func BlockingRuleIDs(findings []verdict.Finding, minSeverity string, blockRules []string) []string {
	min, allowed := blockSettings(minSeverity, blockRules)
	var ids []string
	seen := make(map[string]bool)
	for _, f := range findings {
		if !blocksFinding(f, min, allowed) {
			continue
		}
		if f.RuleID == "" || seen[f.RuleID] {
			continue
		}
		seen[f.RuleID] = true
		ids = append(ids, f.RuleID)
	}
	return ids
}

func blockSettings(minSeverity string, blockRules []string) (int, map[string]bool) {
	min := severityRank(minSeverity)
	if min == 0 {
		min = severityRank(string(verdict.SeverityMedium))
	}
	var allowed map[string]bool
	if len(blockRules) > 0 {
		allowed = make(map[string]bool, len(blockRules))
		for _, id := range blockRules {
			if id = strings.TrimSpace(id); id != "" {
				allowed[id] = true
			}
		}
	}
	return min, allowed
}

func blocksFinding(f verdict.Finding, min int, allowed map[string]bool) bool {
	if severityRank(string(f.Severity)) < min {
		return false
	}
	if allowed != nil && !allowed[f.RuleID] {
		return false
	}
	return true
}

// MaxSeverity returns the highest finding severity: "high" when any finding
// is high, "medium" when any finding is medium (or has no severity), and ""
// when there are no findings or no known severity.
func MaxSeverity(findings []verdict.Finding) string {
	max := 0
	for _, f := range findings {
		if rank := severityRank(string(f.Severity)); rank > max {
			max = rank
		}
	}
	switch max {
	case 2:
		return string(verdict.SeverityHigh)
	case 1:
		return string(verdict.SeverityMedium)
	default:
		return ""
	}
}

// IsMIMEFenceHeader reports whether name is in the reserved X-MIMEFence-*
// namespace. The match is case-insensitive.
func IsMIMEFenceHeader(name string) bool {
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(name)), strings.ToLower(HeaderPrefix))
}

// Header is one header added by the Milter adapter.
type Header struct {
	Name  string
	Value string
}

// DecisionFor returns the delivery decision for a scan result. thresholdBlock
// is the ShouldBlock result for the findings. Shadow mode and non-suspicious
// results always continue. Enforce mode rejects only when thresholdBlock is
// true; suspicious mail below the threshold still continues. Quarantine mode
// keeps delivery: mail that meets the threshold gets decision quarantine for a
// Sieve rule, and suspicious mail below the threshold continues untouched.
func DecisionFor(mode string, v verdict.Verdict, thresholdBlock bool) string {
	if v.Status != verdict.StatusSuspicious {
		return DecisionContinue
	}
	switch mode {
	case ModeEnforce:
		if thresholdBlock {
			return DecisionReject
		}
		return DecisionContinue
	case ModeQuarantine:
		if thresholdBlock {
			return DecisionQuarantine
		}
		return DecisionContinue
	default:
		return DecisionContinue
	}
}

// HeadersForMode returns the informational headers for a scan performed in
// the given mode. decision must come from DecisionFor. Values are sanitized
// and bounded so they cannot inject headers or leak content.
func HeadersForMode(mode string, v verdict.Verdict, decision string) []Header {
	if mode == "" {
		mode = ModeShadow
	}
	headers := []Header{
		{Name: HeaderVersionName, Value: SchemaVersion},
		{Name: HeaderModeName, Value: mode},
		{Name: HeaderStatusName, Value: statusValue(v.Status)},
		{Name: HeaderDecisionName, Value: decisionValue(decision)},
		{Name: HeaderFindingsName, Value: strconv.Itoa(len(v.Findings))},
	}
	if rules := ruleList(v.Findings); rules != "" {
		headers = append(headers, Header{Name: HeaderRulesName, Value: rules})
	}
	return headers
}

// ShadowHeaders returns the informational headers for a shadow scan. Values
// are sanitized and bounded so they cannot inject headers or leak content.
func ShadowHeaders(v verdict.Verdict) []Header {
	return HeadersForMode(ModeShadow, v, DecisionContinue)
}

func decisionValue(decision string) string {
	switch decision {
	case DecisionContinue, DecisionReject, DecisionQuarantine:
		return decision
	default:
		return DecisionContinue
	}
}

func statusValue(status verdict.Status) string {
	switch status {
	case verdict.StatusClean, verdict.StatusSuspicious, verdict.StatusUnavailable:
		return string(status)
	default:
		return string(verdict.StatusUnavailable)
	}
}

// RuleList returns the sanitized, deduplicated, comma-separated rule IDs for
// the given findings. It is safe to include in audit records and headers.
func RuleList(findings []verdict.Finding) string {
	return ruleList(findings)
}

func ruleList(findings []verdict.Finding) string {
	seen := make(map[string]bool, len(findings))
	ids := make([]string, 0, len(findings))
	for _, f := range findings {
		id := sanitizeValue(f.RuleID)
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		if len(ids) == maxRuleIDs {
			break
		}
		ids = append(ids, id)
	}
	return sanitizeValue(strings.Join(ids, ","))
}

// sanitizeValue keeps printable ASCII and enforces a length bound. CR, LF,
// NUL and other control characters never reach a header value.
func sanitizeValue(s string) string {
	var b strings.Builder
	for _, r := range s {
		if b.Len() >= maxHeaderValueLen {
			break
		}
		if r < 0x20 || r == 0x7f {
			b.WriteByte(' ')
			continue
		}
		if r > 0x7e {
			b.WriteByte('?')
			continue
		}
		b.WriteRune(r)
	}
	return strings.TrimSpace(b.String())
}
