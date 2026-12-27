// Package inspect runs the deterministic detection pipeline over a message.
package inspect

import (
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/TouchFlows/mimefence/internal/message"
	"github.com/TouchFlows/mimefence/internal/verdict"
)

// Scan parses no input itself: it inspects a parsed message and returns the
// structured verdict. It never calls a classifier.
func Scan(m *message.Message) verdict.Verdict {
	return verdict.New(Findings(m))
}

// Findings returns the deterministic findings for a message.
func Findings(m *message.Message) []verdict.Finding {
	ex := message.Extract(m)
	var findings []verdict.Finding

	if strings.TrimSpace(m.Subject) != "" {
		subject := message.Segment{
			Part:      "header:Subject",
			MediaType: "text/plain",
			Text:      m.Subject,
		}
		findings = append(findings, scanSegment(subject)...)
	}
	for _, seg := range ex.Segments {
		findings = append(findings, scanSegment(seg)...)
	}
	return dedupe(findings)
}

func scanSegment(seg message.Segment) []verdict.Finding {
	norm := message.Normalize(seg.Text)
	if norm == "" {
		return nil
	}
	loc := verdict.Location{
		Part:      seg.Part,
		FileName:  seg.FileName,
		MediaType: seg.MediaType,
		Line:      seg.Line,
		Offset:    seg.Offset,
	}

	var findings []verdict.Finding
	for _, rule := range patternRules {
		for _, match := range rule.Re.FindAllStringIndex(norm, -1) {
			f := verdict.Finding{
				RuleID:   rule.ID,
				Title:    rule.Title,
				Evidence: excerptAround(norm, match[0], match[1]),
				Location: loc,
			}
			if seg.Hidden {
				f.Category = verdict.CategoryHiddenHTML
				f.Severity = verdict.SeverityHigh
				f.Title = "Instruction pattern hidden in HTML: " + rule.Title
			} else {
				f.Category = verdict.CategoryInstructionPattern
				f.Severity = verdict.SeverityMedium
			}
			findings = append(findings, f)
			break // one finding per rule per segment
		}
	}

	for _, uf := range scanUnicode(seg.Text) {
		findings = append(findings, verdict.Finding{
			RuleID:   uf.RuleID,
			Category: verdict.CategoryUnicodeObfuscation,
			Severity: uf.Severity,
			Title:    uf.Title,
			Evidence: uf.Evidence,
			Location: loc,
		})
	}
	return findings
}

func excerptAround(text string, start, end int) string {
	const window = 60
	if start > window {
		start -= window
	} else {
		start = 0
	}
	if end+window < len(text) {
		end += window
	} else {
		end = len(text)
	}
	for start > 0 && !utf8.RuneStart(text[start]) {
		start--
	}
	for end < len(text) && !utf8.RuneStart(text[end]) {
		end++
	}
	return safeExcerpt(text[start:end], 160)
}

func safeExcerpt(s string, maxRunes int) string {
	var b strings.Builder
	count := 0
	for _, r := range sanitizeSpace(s) {
		if count >= maxRunes {
			b.WriteString("...")
			break
		}
		if unicode.IsPrint(r) && !isHiddenFormat(r) {
			b.WriteRune(r)
		} else if r <= 0xFFFF {
			fmt.Fprintf(&b, "\\u%04X", r)
		} else {
			fmt.Fprintf(&b, "\\u{%X}", r)
		}
		count++
	}
	return b.String()
}

func isHiddenFormat(r rune) bool {
	if r == 0x00AD || unicode.Is(unicode.Cf, r) {
		return true
	}
	return (r >= 0xFE00 && r <= 0xFE0F) || (r >= 0xE0100 && r <= 0xE01EF)
}

func dedupe(findings []verdict.Finding) []verdict.Finding {
	type key struct {
		ruleID         string
		category       verdict.Category
		part, fileName string
		line, offset   int
		evidence       string
	}
	seen := make(map[key]bool, len(findings))
	out := make([]verdict.Finding, 0, len(findings))
	for _, f := range findings {
		k := key{f.RuleID, f.Category, f.Location.Part, f.Location.FileName, f.Location.Line, f.Location.Offset, f.Evidence}
		if seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, f)
	}
	return out
}
