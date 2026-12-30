package inspect

import (
	"fmt"
	"sort"
	"strings"
	"unicode"

	"github.com/TouchFlows/mimefence/internal/verdict"
)

type unicodeFinding struct {
	RuleID   string
	Severity verdict.Severity
	Title    string
	Evidence string
}

var bidiControls = map[rune]bool{
	0x202A: true, 0x202B: true, 0x202C: true, 0x202D: true, 0x202E: true,
	0x2066: true, 0x2067: true, 0x2068: true, 0x2069: true,
}

var zeroWidthChars = map[rune]bool{
	0x200B: true, 0x200C: true, 0x200D: true, 0x2060: true, 0xFEFF: true,
}

func scanUnicode(text string) []unicodeFinding {
	runes := []rune(text)
	bidiCounts := map[rune]int{}
	zwCounts := map[rune]int{}
	tagTotal := 0
	var tagPayload strings.Builder
	zwInsideWord := false

	for i, r := range runes {
		switch {
		case bidiControls[r]:
			bidiCounts[r]++
		case r >= 0xE0001 && r <= 0xE007F:
			tagTotal++
			if r >= 0xE0020 && r <= 0xE007E {
				tagPayload.WriteRune(r - 0xE0000)
			}
		case zeroWidthChars[r]:
			zwCounts[r]++
			if i > 0 && i+1 < len(runes) && isWordRune(runes[i-1]) && isWordRune(runes[i+1]) {
				if !(r == 0x200C && isArabicScript(runes[i-1]) && isArabicScript(runes[i+1])) {
					zwInsideWord = true
				}
			}
		}
	}

	var out []unicodeFinding
	if len(bidiCounts) > 0 {
		out = append(out, unicodeFinding{
			RuleID:   "UNI-BIDI",
			Severity: verdict.SeverityMedium,
			Title:    "Bidirectional control characters found",
			Evidence: formatRuneCounts(bidiCounts),
		})
	}
	if tagTotal > 0 {
		payload := sanitizeSpace(tagPayload.String())
		ev := fmt.Sprintf("Unicode tag characters x%d", tagTotal)
		f := unicodeFinding{
			RuleID:   "UNI-TAG",
			Severity: verdict.SeverityMedium,
			Title:    "Unicode tag characters found",
			Evidence: ev,
		}
		if payload != "" {
			f.Evidence = ev + `; decoded: "` + safeExcerpt(payload, 120) + `"`
			if rule, ok := firstPatternMatch(payload); ok {
				f.Severity = verdict.SeverityHigh
				f.Title = "Unicode tag characters encode an instruction pattern (" + rule.ID + ")"
			}
		}
		out = append(out, f)
	}
	if len(zwCounts) > 0 && zwInsideWord {
		ev := formatRuneCounts(zwCounts)
		if zwInsideWord {
			ev += "; zero-width character inside a word"
		}
		out = append(out, unicodeFinding{
			RuleID:   "UNI-ZW",
			Severity: verdict.SeverityMedium,
			Title:    "Zero-width characters used inside text",
			Evidence: ev,
		})
	}
	return out
}

func firstPatternMatch(text string) (patternRule, bool) {
	for _, rule := range patternRules {
		if rule.Re.MatchString(text) {
			return rule, true
		}
	}
	return patternRule{}, false
}

func isWordRune(r rune) bool {
	return unicode.IsLetter(r) || unicode.IsDigit(r)
}

// isArabicScript reports whether r is an Arabic-script letter, which includes
// the Persian letters. ZWNJ between these letters is normal Persian spelling.
func isArabicScript(r rune) bool {
	return unicode.IsLetter(r) && unicode.Is(unicode.Arabic, r)
}

func formatRuneCounts(counts map[rune]int) string {
	codes := make([]rune, 0, len(counts))
	for r := range counts {
		codes = append(codes, r)
	}
	sort.Slice(codes, func(i, j int) bool { return codes[i] < codes[j] })
	parts := make([]string, 0, len(codes))
	for _, r := range codes {
		parts = append(parts, fmt.Sprintf("U+%04X x%d", r, counts[r]))
	}
	return strings.Join(parts, ", ")
}

func sanitizeSpace(s string) string {
	return strings.TrimSpace(strings.Join(strings.Fields(s), " "))
}
