// Package policy defines the external-inbound boundary and shadow-mode
// verdict policy for the Milter adapter.
package policy

import (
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

    // ModeQuarantine temporarily rejects suspicious mail (tempfail) so the MTA can retry delivery.
	ModeQuarantine = "quarantine"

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
	HeaderFindingsName = "X-MIMEFence-Findings"
	HeaderRulesName    = "X-MIMEFence-Rules"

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

// ValidMode reports whether mode is supported.
func ValidMode(mode string) bool {
	return mode == ModeShadow || mode == ModeEnforce || mode == ModeQuarantine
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

// ShadowHeaders returns the informational headers for a shadow scan. Values
// are sanitized and bounded so they cannot inject headers or leak content.
func ShadowHeaders(v verdict.Verdict) []Header {
	headers := []Header{
		{Name: HeaderVersionName, Value: SchemaVersion},
		{Name: HeaderModeName, Value: ModeShadow},
		{Name: HeaderStatusName, Value: statusValue(v.Status)},
		{Name: HeaderFindingsName, Value: strconv.Itoa(len(v.Findings))},
	}
	if rules := ruleList(v.Findings); rules != "" {
		headers = append(headers, Header{Name: HeaderRulesName, Value: rules})
	}
	return headers
}

func statusValue(status verdict.Status) string {
	switch status {
	case verdict.StatusClean, verdict.StatusSuspicious, verdict.StatusUnavailable:
		return string(status)
	default:
		return string(verdict.StatusUnavailable)
	}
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
