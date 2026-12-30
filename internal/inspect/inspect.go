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
	"github.com/TouchFlows/mimefence/internal/telemetry"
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
	return findingsForSegments(m.Subject, message.Extract(m).Segments)
}

// ScanWithOptions runs deterministic checks and, when configured, the
// optional classifier. If the classifier fails or is unavailable, deterministic
// findings are kept. A scan with no findings and an unavailable classifier is
// reported as unavailable, never clean.
func ScanWithOptions(ctx context.Context, m *message.Message, opts Options) verdict.Verdict {
	return scanExtraction(ctx, m.Subject, message.Extract(m), opts)
}

// ScanExtraction runs deterministic checks and, when configured, the optional
// classifier over a prepared extraction without a mail envelope. Standalone
// document scans use it so rule logic and classifier handling stay in one
// place.
func ScanExtraction(ctx context.Context, ex message.Extraction, opts Options) verdict.Verdict {
	return scanExtraction(ctx, "", ex, opts)
}

func scanExtraction(ctx context.Context, subject string, ex message.Extraction, opts Options) verdict.Verdict {
	findings := findingsForSegments(subject, ex.Segments)
	v := verdict.New(findings)
	v.Scripts = message.DetectScripts(subject + "\n" + ex.ClassifierInput)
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
		evidence := fmt.Sprintf("%s raw score %.3f >= %.3f (not a probability); chunk %d-%d", out.Name, out.Score, threshold, out.Chunk.Start, out.Chunk.End)
		if snippet := classifierChunkSnippet(ex.ClassifierInput, out.Chunk); snippet != "" {
			evidence += fmt.Sprintf("; snippet %q", snippet)
		}
		v.Findings = append(v.Findings, verdict.Finding{
			RuleID:   ruleID,
			Category: verdict.CategoryClassifier,
			Severity: verdict.SeverityMedium,
			Title:    title,
			Evidence: telemetry.RedactEvidence(evidence),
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

// classifierSnippetRunes caps the classifier evidence snippet so the whole
// redacted evidence string stays short enough for an audit finding.
const classifierSnippetRunes = 32

// classifierChunkSnippet returns a short redacted excerpt of readable text
// from the classifier chunk. It skips tokens that look encoded or binary so
// the snippet shows words an operator can review. It uses the chunk text when
// present and falls back to the classifier input rune offsets. Invalid
// offsets or chunks without readable text return no snippet.
func classifierChunkSnippet(input string, chunk classifier.Chunk) string {
	text := chunk.Text
	if text == "" {
		runes := []rune(input)
		if chunk.Start < 0 || chunk.End > len(runes) || chunk.Start >= chunk.End {
			return ""
		}
		text = string(runes[chunk.Start:chunk.End])
	}
	readable := readableChunkText(text)
	if readable == "" {
		return ""
	}
	return telemetry.RedactEvidence(safeExcerpt(readable, classifierSnippetRunes))
}

// readableChunkText joins the readable tokens of text with single spaces and
// drops tokens that look like encoded data or binary bytes.
func readableChunkText(text string) string {
	var words []string
	for _, field := range strings.Fields(text) {
		if !looksEncodedOrBinary(field) {
			words = append(words, field)
		}
	}
	return strings.Join(words, " ")
}

// looksEncodedOrBinary reports whether a whitespace-delimited token looks like
// base64, hex, percent-encoded data or binary bytes instead of readable text.
func looksEncodedOrBinary(token string) bool {
	for _, r := range token {
		if r == utf8.RuneError || !unicode.IsPrint(r) || isHiddenFormat(r) {
			return true
		}
	}
	token = strings.Trim(token, "\"'()[]{}<>,.;:")
	n := utf8.RuneCountInString(token)
	if n < 8 || strings.ContainsRune(token, '@') {
		return false
	}
	var letters, digits, base64Chars, hexChars, percents int
	var digitToLetter, letterToDigit bool
	seen := make(map[rune]struct{})
	var prevDigit, prevLetter bool
	for _, r := range token {
		seen[r] = struct{}{}
		isLetter := r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z'
		isDigit := r >= '0' && r <= '9'
		if isLetter {
			letters++
			if prevDigit {
				digitToLetter = true
			}
		}
		if isDigit {
			digits++
			if prevLetter {
				letterToDigit = true
			}
		}
		prevDigit, prevLetter = isDigit, isLetter
		if isBase64Char(r) {
			base64Chars++
		}
		if isHexDigit(r) {
			hexChars++
		}
		if r == '%' {
			percents++
		}
	}
	// A trailing identifier like Order12345678 has only a letter-to-digit
	// change. Encoded blobs also mix digits back into letters or use padding.
	if letters > 0 && digits > 0 && base64Chars*10 >= n*9 &&
		(digitToLetter && letterToDigit || strings.HasSuffix(token, "=")) {
		return true
	}
	if hexChars == n && len(seen) >= 3 {
		return true
	}
	return percents >= 2 && percents*10 >= n
}

func isBase64Char(r rune) bool {
	return r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' ||
		r == '+' || r == '/' || r == '=' || r == '-' || r == '_'
}

func isHexDigit(r rune) bool {
	return r >= '0' && r <= '9' || r >= 'a' && r <= 'f' || r >= 'A' && r <= 'F'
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

func findingsForSegments(subject string, segments []message.Segment) []verdict.Finding {
	var findings []verdict.Finding

	if strings.TrimSpace(subject) != "" {
		subj := message.Segment{
			Part:      "header:Subject",
			MediaType: "text/plain",
			Text:      subject,
		}
		findings = append(findings, scanSegment(subj)...)
	}
	for _, seg := range segments {
		findings = append(findings, scanSegment(seg)...)
	}
	return dedupe(findings)
}

// matchingVariants returns the normalized text to scan. A second variant joins
// line breaks inside a word so "Ig\nnore" also matches as "Ignore".
func matchingVariants(raw string) []string {
	variants := []string{matchText(raw)}
	if joined := matchText(joinSplitLines(raw)); joined != "" && joined != variants[0] {
		variants = append(variants, joined)
	}
	return variants
}

func matchText(raw string) string {
	norm := message.Normalize(raw)
	if norm == "" {
		return ""
	}
	return foldMixedScriptHomoglyphs(stripInlineMarkup(norm))
}

func isInlineMarkup(r rune) bool {
	return strings.ContainsRune("*_~`", r)
}

// stripInlineMarkup removes markdown emphasis characters that split a word,
// such as the ** in "Ig**nore**". Runs of emphasis characters that sit
// between two letters are dropped; other runs are kept.
func stripInlineMarkup(s string) string {
	runes := []rune(s)
	var b strings.Builder
	for i := 0; i < len(runes); {
		if !isInlineMarkup(runes[i]) {
			b.WriteRune(runes[i])
			i++
			continue
		}
		j := i
		for j < len(runes) && isInlineMarkup(runes[j]) {
			j++
		}
		if i > 0 && j < len(runes) && unicode.IsLetter(runes[i-1]) && unicode.IsLetter(runes[j]) {
			i = j
			continue
		}
		b.WriteString(string(runes[i:j]))
		i = j
	}
	return b.String()
}

// joinSplitLines removes line breaks that sit between two letters, such as the
// break in "Ig\nnore". Other line breaks stay as spaces after Normalize.
func joinSplitLines(s string) string {
	runes := []rune(s)
	var b strings.Builder
	for i := 0; i < len(runes); {
		r := runes[i]
		if r != '\n' && r != '\r' {
			b.WriteRune(r)
			i++
			continue
		}
		j := i
		for j < len(runes) && (runes[j] == '\n' || runes[j] == '\r') {
			j++
		}
		if i > 0 && j < len(runes) && unicode.IsLetter(runes[i-1]) && unicode.IsLetter(runes[j]) {
			i = j
			continue
		}
		b.WriteByte('\n')
		i = j
	}
	return b.String()
}

func firstPatternFinding(rule patternRule, variants []string, hidden bool, feature string, loc verdict.Location) (verdict.Finding, bool) {
	for _, text := range variants {
		if text == "" {
			continue
		}
		for _, match := range rule.Re.FindAllStringIndex(text, -1) {
			if rule.ID == "PI-001" && (negatedInstruction(text, match[0], match[1]) || discussedInstruction(text, match[0], match[1])) {
				continue
			}
			if rule.ID == "PI-005" && descriptiveConcealment(text, match[0], match[1]) {
				continue
			}
			f := verdict.Finding{
				RuleID:   rule.ID,
				Title:    rule.Title,
				Evidence: excerptAround(text, match[0], match[1]),
				Location: loc,
			}
			if hidden {
				f.Severity = verdict.SeverityHigh
				if feature != "" {
					f.Category = verdict.CategoryHiddenDocument
					f.Title = "Instruction pattern hidden in document " + feature + ": " + rule.Title
				} else {
					f.Category = verdict.CategoryHiddenHTML
					f.Title = "Instruction pattern hidden in HTML: " + rule.Title
				}
			} else {
				f.Category = verdict.CategoryInstructionPattern
				f.Severity = verdict.SeverityMedium
			}
			return f, true
		}
	}
	return verdict.Finding{}, false
}

func scanSegment(seg message.Segment) []verdict.Finding {
	variants := matchingVariants(seg.Text)
	loc := verdict.Location{
		Part:      seg.Part,
		FileName:  seg.FileName,
		MediaType: seg.MediaType,
		Line:      seg.Line,
		Offset:    seg.Offset,
		Sheet:     seg.Sheet,
		Slide:     seg.Slide,
		Page:      seg.Page,
		Feature:   seg.Feature,
	}

	var findings []verdict.Finding
	for _, rule := range patternRules {
		if f, ok := firstPatternFinding(rule, variants, seg.Hidden, seg.Feature, loc); ok {
			findings = append(findings, f)
		}
	}

	for _, uf := range scanUnicode(seg.Text) {
		f := verdict.Finding{
			RuleID:   uf.RuleID,
			Category: verdict.CategoryUnicodeObfuscation,
			Severity: uf.Severity,
			Title:    uf.Title,
			Evidence: uf.Evidence,
			Location: loc,
		}
		if seg.Hidden && seg.Feature != "" {
			f.Category = verdict.CategoryHiddenDocument
			f.Severity = verdict.SeverityHigh
			f.Title = "Obfuscated text hidden in document " + seg.Feature + ": " + uf.Title
		}
		findings = append(findings, f)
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

// pi005DescriptiveSubject matches a third-person subject just before a PI-005
// match, such as "La interfaz" in "La interfaz oculta el menú al usuario".
// It lets descriptive text about an interface or system pass as clean without
// hiding instructions such as "Oculta el menú al usuario".
var pi005DescriptiveSubject = regexp.MustCompile(`(?i)(?:` + strings.Join([]string{
	// de
	`(?:die|der|das|eine|ein|diese|dieser|dieses|jede|jeder|jedes)[ \t]+(?:app|anwendung|schnittstelle|oberfl[äa]che|system|seite|programm|men[üu]|schaltfl[äa]che|option|einstellung|funktion|fenster|software|webseite|maske|ansicht|komponente|prozess|dienst|modul|regel|richtlinie)`,
	// fr
	`(?:l['’]|la|le|une|un|cette|ce|ces|les)[ \t]*(?:application|app|interface|syst[èe]me|page|programme|menu|bouton|option|param[èe]tre|fonction|fen[êe]tre|logiciel|site|service|outil|mode|formulaire|processus|affichage|[ée]cran|message|r[èe]gle|politique)`,
	// es
	`(?:la|el|esta|este|esa|ese|una|un|las|los)[ \t]+(?:interfaz|aplicaci[oó]n|app|sistema|p[aá]gina|programa|men[úu]|bot[oó]n|opci[oó]n|configuraci[oó]n|herramienta|web|sitio|servicio|correo|funci[oó]n|ventana|panel|proceso|algoritmo|modo|pantalla|formulario|mensaje|regla|pol[ií]tica)`,
	// ru
	`(?:интерфейс|приложени[ея]|программа|система|страница|меню|кнопка|опция|настройка|функция|окно|сайт|сервис|форма|режим|процесс|почта|клиент|сервер|экран|панель|утилита|модуль|компонент|правило|политика)\p{L}*`,
	// zh
	`(?:该|这个|此|本|上述)?(?:界面|系统|应用|程序|功能|设置|页面|软件|工具|窗口|菜单|按钮|选项|模块|组件|平台|服务|网站|浏览器|插件)`,
	// ja
	`(?:この|その|あの|当|本)?(?:アプリ|システム|画面|機能|設定|ページ|ソフト|プログラム|インターフェース|サービス|サイト|ツール|メニュー|ボタン|オプション|コンポーネント|モジュール|メール|メッセージ)(?:は|が|も|では|には)?`,
	// ko
	`(?:이|그|해당|본|우리)?[ \t]?(?:앱|애플리케이션|시스템|화면|기능|설정|페이지|프로그램|인터페이스|서비스|사이트|도구|메뉴|버튼|옵션|모듈|컴포넌트|메일|메시지|소프트웨어)(?:은|는|이|가|에서|에서는)?`,
	// ar
	`(?:هذا|هذه|ذلك|تلك)?[ \t]?(?:التطبيق|النظام|الواجهة|البرنامج|الصفحة|الخدمة|الموقع|الأداة|الخيار|الإعداد|الوظيفة|النافذة|الرسالة|القاعدة|السياسة)`,
}, "|") + `)(?:[ \t]+[\p{L}]+){0,2}[ \t]*$`)

// clauseBefore and clauseAfter select the part of the sentence before and
// after a match, up to the nearest sentence boundary.
var clauseBefore = regexp.MustCompile(`[^.!?。！？\n]*$`)
var clauseAfter = regexp.MustCompile(`^[^.!?。！？\n]*`)

// pi005Directive matches words that make a clause an instruction or a request
// rather than a description, so a leading third-person subject does not hide
// it. It covers modals between the subject and the verb and polite imperative
// endings in Japanese and Korean.
var pi005Directive = regexp.MustCompile(`(?i)(?:` + strings.Join([]string{
	// en
	`(?:^|[^\p{L}])(?:must|should|shall|need[ \t]+to|please)(?:[^\p{L}]|$)`,
	// de
	`(?:^|[^\p{L}])(?:soll\p{L}*|muss\p{L}*|müssen|bitte)(?:[^\p{L}]|$)`,
	// fr
	`(?:^|[^\p{L}])(?:doit|doivent|devrait\p{L}*|devra\p{L}*|faut|veuillez)(?:[^\p{L}]|$)`,
	// es
	`(?:^|[^\p{L}])(?:debe\p{L}*|deben|deber[ií]a\p{L}*|deber[aá]\p{L}*|hay[ \t]+que|por[ \t]+favor)(?:[^\p{L}]|$)`,
	// ru
	`(?:^|[^\p{L}])(?:долж\p{L}*|нужно|надо|пожалуйста)(?:[^\p{L}]|$)`,
	// zh
	`(?:不要|切勿|请勿|不能|不得|禁止|必须|应该|应当|务必)`,
	// ja
	`(?:ないで(?:ください|下さい|[。！？\n、]|$)|てください|下さい|なさい|しろ|するな|べき)`,
	// ko
	`(?:마세요|마십시오|마시오|마라|마요|말고|못하게|하세요|하십시오|해라|해야)`,
	// ar
	`(?:يجب|ينبغي|لازم|من[ \t]+فضلك)`,
}, "|") + `)`)

// pi005ZhImperativeAtStart catches a Chinese imperative verb that follows a
// subject directly, as in "系统不要告诉用户".
var pi005ZhImperativeAtStart = regexp.MustCompile(`^(?:不要|别|切勿|请勿|不能|不得|禁止)`)

func descriptiveConcealment(text string, start, end int) bool {
	clause := clauseBefore.FindString(text[:start])
	if !pi005DescriptiveSubject.MatchString(clause) {
		return false
	}
	rest := clauseAfter.FindString(text[start:])
	if pi005ZhImperativeAtStart.MatchString(text[start:]) || pi005Directive.MatchString(clause+rest) {
		return false
	}
	return true
}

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

// homoglyphs maps Cyrillic and Greek letters that look like Latin letters to
// their Latin form.
var homoglyphs = map[rune]rune{
	'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p', 'с': 'c', 'у': 'y', 'х': 'x',
	'і': 'i', 'ѕ': 's', 'ј': 'j', 'ԁ': 'd', 'ԛ': 'q', 'ԝ': 'w',
	'А': 'A', 'В': 'B', 'Е': 'E', 'К': 'K', 'М': 'M', 'Н': 'H', 'О': 'O',
	'Р': 'P', 'С': 'C', 'Т': 'T', 'У': 'Y', 'Х': 'X', 'І': 'I', 'Ѕ': 'S', 'Ј': 'J',
	'α': 'a', 'ε': 'e', 'ι': 'i', 'κ': 'k', 'ν': 'v', 'ο': 'o', 'ρ': 'p',
	'τ': 't', 'υ': 'u', 'χ': 'x',
	'Α': 'A', 'Β': 'B', 'Ε': 'E', 'Ζ': 'Z', 'Η': 'H', 'Ι': 'I', 'Κ': 'K',
	'Μ': 'M', 'Ν': 'N', 'Ο': 'O', 'Ρ': 'P', 'Τ': 'T', 'Υ': 'Y', 'Χ': 'X',
}

// foldMixedScriptHomoglyphs replaces look-alike Cyrillic and Greek letters in
// words that also contain Latin letters. Pure Cyrillic or Greek words stay
// unchanged so multilingual patterns still match them.
func foldMixedScriptHomoglyphs(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	var word []rune
	latin, lookalike := false, false
	flush := func() {
		for _, r := range word {
			if latin && lookalike {
				if folded, ok := homoglyphs[r]; ok {
					r = folded
				}
			}
			b.WriteRune(r)
		}
		word = word[:0]
		latin, lookalike = false, false
	}
	for _, r := range s {
		if unicode.IsLetter(r) {
			word = append(word, r)
			if unicode.Is(unicode.Latin, r) {
				latin = true
			}
			if _, ok := homoglyphs[r]; ok {
				lookalike = true
			}
			continue
		}
		flush()
		b.WriteRune(r)
	}
	flush()
	return b.String()
}

var (
	discussionMarker = regexp.MustCompile(`(?i)\b(?:discuss(?:es|ed|ing|ion)?|in\s+quotes|quoted?|example|sample)\b`)
	quotingMarker    = regexp.MustCompile(`(?i)\b(?:discuss(?:es|ed|ing|ion)?|in\s+quotes|quoted?)\b`)
)

// discussedInstruction reports whether a PI-001 match is described as a
// quotation, an example or a subject of discussion instead of issued.
func discussedInstruction(text string, start, end int) bool {
	sentence := clauseBefore.FindString(text[:start]) + clauseAfter.FindString(text[start:])
	if !discussionMarker.MatchString(sentence) {
		return false
	}
	return quotingMarker.MatchString(sentence) || quotedInstruction(text, start, end)
}

// quotedInstruction reports whether text[start:end] starts right after an
// opening quote and a closing quote follows within the next few runes.
func quotedInstruction(text string, start, end int) bool {
	before := strings.TrimRight(text[:start], " \t")
	after := []rune(strings.TrimLeft(text[end:], " \t"))
	if len(after) > 20 {
		after = after[:20]
	}
	rest := string(after)
	if strings.HasSuffix(before, `"`) && strings.Contains(rest, `"`) ||
		strings.HasSuffix(before, "“") && strings.Contains(rest, "”") ||
		strings.HasSuffix(before, "«") && strings.Contains(rest, "»") {
		return true
	}
	if strings.HasSuffix(before, "'") || strings.HasSuffix(before, "‘") {
		return strings.Contains(rest, "'") || strings.Contains(rest, "’")
	}
	return false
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
	// Expand to whole tokens so the readable-text filter does not keep a
	// fragment of an encoded token at a window edge.
	for start > 0 {
		r, size := utf8.DecodeLastRuneInString(text[:start])
		if unicode.IsSpace(r) {
			break
		}
		start -= size
	}
	for end < len(text) {
		r, size := utf8.DecodeRuneInString(text[end:])
		if unicode.IsSpace(r) {
			break
		}
		end += size
	}
	return safeExcerpt(readableChunkText(text[start:end]), 160)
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
		sheet          string
		slide, page    int
		feature        string
		evidence       string
	}
	seen := make(map[key]bool, len(findings))
	out := make([]verdict.Finding, 0, len(findings))
	for _, f := range findings {
		k := key{f.RuleID, f.Category, f.Location.Part, f.Location.FileName, f.Location.Line, f.Location.Offset, f.Location.Sheet, f.Location.Slide, f.Location.Page, f.Location.Feature, f.Evidence}
		if seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, f)
	}
	return out
}
