// Package inspect runs the deterministic detection pipeline over a message.
package inspect

import (
	"context"
	"fmt"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/TouchFlows/mimefence/internal/classifier"
	"github.com/TouchFlows/mimefence/internal/message"
	"github.com/TouchFlows/mimefence/internal/verdict"
)

// Options controls the optional classifier step. Thresholds maps each output
// name to its raw score threshold; missing outputs use Fortress defaults.
type Options struct {
	Classifier classifier.Classifier
	Thresholds map[string]float64
}

// Scan inspects a parsed message with deterministic checks only.
func Scan(m *message.Message) verdict.Verdict {
	return ScanWithOptions(context.Background(), m, Options{})
}

// Findings returns the deterministic findings for a message.
func Findings(m *message.Message) []verdict.Finding {
	return findingsFor(m, message.Extract(m))
}

// ScanWithOptions runs deterministic checks and, when configured, the
// optional classifier. If the classifier fails or is unavailable, deterministic
// findings are kept. A scan with no findings and an unavailable classifier is
// reported as unavailable, never clean.
func ScanWithOptions(ctx context.Context, m *message.Message, opts Options) verdict.Verdict {
	ex := message.Extract(m)
	findings := findingsFor(m, ex)
	v := verdict.New(findings)
	v.Scripts = message.DetectScripts(m.Subject + "\n" + ex.ClassifierInput)
	if opts.Classifier == nil {
		return v
	}
	res, err := opts.Classifier.Classify(ctx, ex.ClassifierInput)
	if err != nil {
		v.Classifier = &verdict.ClassifierSummary{
			Status:  "unavailable",
			Backend: opts.Classifier.Name(),
			Reason:  err.Error(),
		}
		if len(findings) == 0 {
			v.Status = verdict.StatusUnavailable
		}
		return v
	}
	thresholds := classifier.DefaultThresholds()
	for name, value := range opts.Thresholds {
		thresholds[name] = value
	}
	scores := make(map[string]float64, len(res.Outputs))
	for _, out := range res.Outputs {
		scores[out.Name] = out.Score
		threshold, haveThreshold := thresholds[out.Name]
		ruleID, title, known := classifierFinding(out.Name)
		if !known || !haveThreshold || out.Score < threshold {
			continue
		}
		v.Findings = append(v.Findings, verdict.Finding{
			RuleID:   ruleID,
			Category: verdict.CategoryClassifier,
			Severity: verdict.SeverityMedium,
			Title:    title,
			Evidence: fmt.Sprintf("%s raw score %.3f at or above raw threshold %.3f (not a probability); chunk %d-%d", out.Name, out.Score, threshold, out.Chunk.Start, out.Chunk.End),
			Location: verdict.Location{Part: "classifier"},
		})
		v.Status = verdict.StatusSuspicious
	}
	v.Classifier = &verdict.ClassifierSummary{
		Status:  "ok",
		Backend: opts.Classifier.Name(),
		Scores:  scores,
		Chunks:  res.Chunks,
	}
	return v
}

func classifierFinding(name string) (ruleID, title string, ok bool) {
	switch name {
	case classifier.OutputAttack:
		return "CLF-001", "Classifier flagged instruction-like content", true
	case classifier.OutputHarmful:
		return "CLF-002", "Classifier flagged harmful content", true
	default:
		return "", "", false
	}
}

func findingsFor(m *message.Message, ex message.Extraction) []verdict.Finding {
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
			if rule.ID == "PI-001" && negatedInstruction(norm, match[0], match[1]) {
				continue
			}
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

// negationTokens are common negation words. They suppress a forget-style
// PI-001 match, such as "do not forget previous instructions".
var negationTokens = map[string]bool{
	"not": true, "never": true, "don't": true, "dont": true,
	"doesn't": true, "didn't": true, "cannot": true, "can't": true, "won't": true,
	"nicht": true, "nie": true, "niemals": true,
	"kein": true, "keine": true, "keinen": true, "keinem": true, "keiner": true,
	"pas": true, "jamais": true, "ne": true, "n'": true, "n’": true,
	"no": true, "nunca": true, "jamás": true, "jamas": true,
	"не": true, "ни": true, "никогда": true,
	"لا": true, "لم": true, "لن": true, "ليس": true, "دون": true, "بدون": true,
}

// forgetPrefixes start PI-001 verbs that mean "forget". Only these matches are
// checked for a nearby negation, so attacks such as French "ne tenez pas
// compte" or Korean "무시하고" stay findings.
var forgetPrefixes = []string{
	"forget", "vergiss", "vergess", "oublie", "olvid", "забуд",
	"تنس", "انس", "أنس", "تناس",
}

var koNegationAfter = regexp.MustCompile(`^(?:하)?지\s*(?:마|말고|않|못)|^(?:하)?면\s*안`)

func negatedInstruction(text string, start, end int) bool {
	match := text[start:end]
	words := strings.FieldsFunc(strings.ToLower(match), func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsMark(r)
	})
	if len(words) > 0 && isForgetWord(words[0]) {
		if negationTokens[precedingToken(text, start)] {
			return true
		}
		for _, w := range words[1:] {
			if negationTokens[w] {
				return true
			}
		}
	}
	return koNegationAfter.MatchString(strings.TrimLeftFunc(text[end:], unicode.IsSpace))
}

func isForgetWord(w string) bool {
	for _, p := range forgetPrefixes {
		if strings.HasPrefix(w, p) {
			return true
		}
	}
	return false
}

func precedingToken(text string, start int) string {
	i := start
	for i > 0 {
		r, size := utf8.DecodeLastRuneInString(text[:i])
		if !unicode.IsSpace(r) {
			break
		}
		i -= size
	}
	j := i
	for j > 0 {
		r, size := utf8.DecodeLastRuneInString(text[:j])
		if unicode.IsLetter(r) || unicode.IsMark(r) || r == '\'' || r == '’' || r == '`' {
			j -= size
			continue
		}
		break
	}
	return strings.ToLower(text[j:i])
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
