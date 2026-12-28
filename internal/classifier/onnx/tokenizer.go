package onnx

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"strings"
	"unicode"
	"unicode/utf8"
)

const fortressWhitespacePattern = `\s{2,}|[\n\r\t]`

type vocabItem struct {
	id    int
	score float64
}

type addedToken struct {
	id      int
	content string
}

type normalizerStep struct {
	kind       string // "replace", "nfc", "strip"
	stripLeft  bool
	stripRight bool
}

// Tokenizer is the Fortress/DeBERTa-v3 tokenizer loaded from tokenizer.json.
type Tokenizer struct {
	vocab       map[string]vocabItem
	maxRunes    int
	unkID       int
	unkScore    float64
	normalizers []normalizerStep
	replacement string
	added       []addedToken
	prefixIDs   []int64
	suffixIDs   []int64
	maxTokens   int
}

// LoadTokenizer loads a HuggingFace tokenizer.json using the Fortress
// normalizer/pre-tokenizer (Replace, NFC, Strip, Metaspace) and a Unigram
// model. maxTokens includes special tokens when truncating.
func LoadTokenizer(path string, maxTokens int) (*Tokenizer, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	tok, err := parseTokenizer(data)
	if err != nil {
		return nil, err
	}
	if maxTokens <= 0 {
		maxTokens = 512
	}
	specials := len(tok.prefixIDs) + len(tok.suffixIDs)
	if maxTokens < specials {
		return nil, fmt.Errorf("max tokens %d is smaller than %d special tokens", maxTokens, specials)
	}
	tok.maxTokens = maxTokens
	return tok, nil
}

func parseTokenizer(data []byte) (*Tokenizer, error) {
	var raw struct {
		AddedTokens   []json.RawMessage `json:"added_tokens"`
		Normalizer    json.RawMessage   `json:"normalizer"`
		PreTokenizer  json.RawMessage   `json:"pre_tokenizer"`
		PostProcessor json.RawMessage   `json:"post_processor"`
		Model         json.RawMessage   `json:"model"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("parse tokenizer.json: %w", err)
	}

	t := &Tokenizer{vocab: make(map[string]vocabItem)}

	// Added/special tokens are matched on the original text before
	// normalization. Keep their declared order for ties.
	for _, item := range raw.AddedTokens {
		var a struct {
			ID      int    `json:"id"`
			Content string `json:"content"`
		}
		if err := json.Unmarshal(item, &a); err != nil {
			return nil, fmt.Errorf("parse added_tokens: %w", err)
		}
		if a.Content == "" {
			continue
		}
		t.added = append(t.added, addedToken{id: a.ID, content: a.Content})
	}
	addedByContent := make(map[string]int, len(t.added))
	for _, a := range t.added {
		addedByContent[a.content] = a.id
	}

	if err := parseNormalizer(raw.Normalizer, t); err != nil {
		return nil, err
	}
	if err := parsePreTokenizer(raw.PreTokenizer, t); err != nil {
		return nil, err
	}
	if err := parseUnigramModel(raw.Model, t); err != nil {
		return nil, err
	}
	if err := parsePostProcessor(raw.PostProcessor, t, addedByContent); err != nil {
		return nil, err
	}
	return t, nil
}

func parseNormalizer(raw json.RawMessage, t *Tokenizer) error {
	if len(raw) == 0 || string(raw) == "null" {
		return errors.New("tokenizer normalizer is missing")
	}
	var head struct {
		Type        string            `json:"type"`
		Normalizers []json.RawMessage `json:"normalizers"`
	}
	if err := json.Unmarshal(raw, &head); err != nil {
		return fmt.Errorf("parse normalizer: %w", err)
	}
	if head.Type == "Sequence" {
		for _, item := range head.Normalizers {
			if err := parseNormalizerStep(item, t); err != nil {
				return err
			}
		}
		return nil
	}
	return parseNormalizerStep(raw, t)
}

func parseNormalizerStep(raw json.RawMessage, t *Tokenizer) error {
	var n struct {
		Type       string          `json:"type"`
		Pattern    json.RawMessage `json:"pattern"`
		Content    string          `json:"content"`
		StripLeft  bool            `json:"strip_left"`
		StripRight bool            `json:"strip_right"`
	}
	if err := json.Unmarshal(raw, &n); err != nil {
		return fmt.Errorf("parse normalizer step: %w", err)
	}
	switch n.Type {
	case "Replace":
		var pattern struct {
			Regex string `json:"Regex"`
		}
		if err := json.Unmarshal(n.Pattern, &pattern); err != nil {
			return fmt.Errorf("parse Replace pattern: %w", err)
		}
		if pattern.Regex != fortressWhitespacePattern || n.Content != " " {
			return fmt.Errorf("unsupported Replace pattern %q -> %q", pattern.Regex, n.Content)
		}
		t.normalizers = append(t.normalizers, normalizerStep{kind: "replace"})
	case "NFC":
		t.normalizers = append(t.normalizers, normalizerStep{kind: "nfc"})
	case "Strip":
		t.normalizers = append(t.normalizers, normalizerStep{
			kind:       "strip",
			stripLeft:  n.StripLeft,
			stripRight: n.StripRight,
		})
	default:
		return fmt.Errorf("unsupported normalizer type %q", n.Type)
	}
	return nil
}

func parsePreTokenizer(raw json.RawMessage, t *Tokenizer) error {
	if len(raw) == 0 || string(raw) == "null" {
		return errors.New("tokenizer pre_tokenizer is missing")
	}
	var head struct {
		Type          string            `json:"type"`
		Pretokenizers []json.RawMessage `json:"pretokenizers"`
	}
	if err := json.Unmarshal(raw, &head); err != nil {
		return fmt.Errorf("parse pre_tokenizer: %w", err)
	}
	if head.Type == "Sequence" {
		if len(head.Pretokenizers) != 1 {
			return fmt.Errorf("unsupported pre_tokenizer Sequence with %d steps", len(head.Pretokenizers))
		}
		return parsePreTokenizerStep(head.Pretokenizers[0], t)
	}
	return parsePreTokenizerStep(raw, t)
}

func parsePreTokenizerStep(raw json.RawMessage, t *Tokenizer) error {
	var p struct {
		Type          string `json:"type"`
		Replacement   string `json:"replacement"`
		PrependScheme string `json:"prepend_scheme"`
		Split         *bool  `json:"split"`
	}
	if err := json.Unmarshal(raw, &p); err != nil {
		return fmt.Errorf("parse pre_tokenizer: %w", err)
	}
	if p.Type != "Metaspace" {
		return fmt.Errorf("unsupported pre_tokenizer type %q", p.Type)
	}
	if p.Replacement == "" || utf8.RuneCountInString(p.Replacement) != 1 {
		return fmt.Errorf("unsupported Metaspace replacement %q", p.Replacement)
	}
	if p.PrependScheme != "always" {
		return fmt.Errorf("unsupported Metaspace prepend_scheme %q", p.PrependScheme)
	}
	if p.Split == nil || !*p.Split {
		return errors.New("Metaspace split must be true")
	}
	t.replacement = p.Replacement
	return nil
}

func parseUnigramModel(raw json.RawMessage, t *Tokenizer) error {
	if len(raw) == 0 || string(raw) == "null" {
		return errors.New("tokenizer model is missing")
	}
	var m struct {
		Type         string            `json:"type"`
		UnkID        *int              `json:"unk_id"`
		ByteFallback bool              `json:"byte_fallback"`
		Vocab        []json.RawMessage `json:"vocab"`
	}
	if err := json.Unmarshal(raw, &m); err != nil {
		return fmt.Errorf("parse model: %w", err)
	}
	if m.Type != "Unigram" {
		return fmt.Errorf("unsupported tokenizer model type %q", m.Type)
	}
	if m.ByteFallback {
		return errors.New("Unigram byte_fallback is not supported")
	}
	if m.UnkID == nil {
		return errors.New("Unigram unk_id is missing")
	}
	t.unkID = *m.UnkID
	minScore := math.Inf(1)
	for id, item := range m.Vocab {
		var pair [2]json.RawMessage
		if err := json.Unmarshal(item, &pair); err != nil {
			return fmt.Errorf("parse vocab entry %d: %w", id, err)
		}
		var token string
		var score float64
		if err := json.Unmarshal(pair[0], &token); err != nil {
			return fmt.Errorf("parse vocab token %d: %w", id, err)
		}
		if err := json.Unmarshal(pair[1], &score); err != nil {
			return fmt.Errorf("parse vocab score %d: %w", id, err)
		}
		if score < minScore {
			minScore = score
		}
		if n := utf8.RuneCountInString(token); n > t.maxRunes {
			t.maxRunes = n
		}
		if _, exists := t.vocab[token]; !exists {
			t.vocab[token] = vocabItem{id: id, score: score}
		}
	}
	if len(t.vocab) == 0 {
		return errors.New("Unigram vocabulary is empty")
	}
	t.unkScore = minScore - 10.0
	return nil
}

func parsePostProcessor(raw json.RawMessage, t *Tokenizer, addedByContent map[string]int) error {
	if len(raw) == 0 || string(raw) == "null" {
		return errors.New("tokenizer post_processor is missing")
	}
	var p struct {
		Type   string `json:"type"`
		Single []struct {
			SpecialToken *struct {
				ID string `json:"id"`
			} `json:"SpecialToken"`
			Sequence *struct {
				ID string `json:"id"`
			} `json:"Sequence"`
		} `json:"single"`
	}
	if err := json.Unmarshal(raw, &p); err != nil {
		return fmt.Errorf("parse post_processor: %w", err)
	}
	if p.Type != "TemplateProcessing" {
		return fmt.Errorf("unsupported post_processor type %q", p.Type)
	}
	seenSequence := false
	for _, part := range p.Single {
		switch {
		case part.SpecialToken != nil:
			id, ok := addedByContent[part.SpecialToken.ID]
			if !ok {
				return fmt.Errorf("unknown special token %q", part.SpecialToken.ID)
			}
			if seenSequence {
				t.suffixIDs = append(t.suffixIDs, int64(id))
			} else {
				t.prefixIDs = append(t.prefixIDs, int64(id))
			}
		case part.Sequence != nil:
			if seenSequence {
				return errors.New("post_processor single template must contain one Sequence")
			}
			seenSequence = true
		default:
			return errors.New("unsupported post_processor template part")
		}
	}
	if !seenSequence {
		return errors.New("post_processor single template must contain one Sequence")
	}
	return nil
}

func (t *Tokenizer) normalize(s string) string {
	for _, step := range t.normalizers {
		switch step.kind {
		case "replace":
			s = replaceWhitespace(s)
		case "nfc":
			s = nfc(s)
		case "strip":
			if step.stripLeft {
				s = strings.TrimLeftFunc(s, unicode.IsSpace)
			}
			if step.stripRight {
				s = strings.TrimRightFunc(s, unicode.IsSpace)
			}
		}
	}
	return s
}

// replaceWhitespace implements the tokenizer.json Replace regex
// \s{2,}|[\n\r\t] -> " ".
func replaceWhitespace(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	runes := []rune(s)
	for i := 0; i < len(runes); {
		r := runes[i]
		if !unicode.IsSpace(r) {
			b.WriteRune(r)
			i++
			continue
		}
		j := i + 1
		for j < len(runes) && unicode.IsSpace(runes[j]) {
			j++
		}
		if j-i >= 2 || r == '\n' || r == '\r' || r == '\t' {
			b.WriteByte(' ')
		} else {
			b.WriteRune(r)
		}
		i = j
	}
	return b.String()
}

func (t *Tokenizer) metaspace(s string) []string {
	if s == "" {
		return nil
	}
	s = strings.ReplaceAll(s, " ", t.replacement)
	if !strings.HasPrefix(s, t.replacement) {
		s = t.replacement + s
	}
	runes := []rune(s)
	rep := []rune(t.replacement)[0]
	var out []string
	start := 0
	for i := 1; i < len(runes); i++ {
		if runes[i] == rep {
			out = append(out, string(runes[start:i]))
			start = i
		}
	}
	out = append(out, string(runes[start:]))
	return out
}

func (t *Tokenizer) unigram(piece string) []int64 {
	if piece == "" {
		return nil
	}
	runes := []rune(piece)
	n := len(runes)
	best := make([]float64, n+1)
	starts := make([]int, n+1)
	ids := make([]int, n+1)
	for i := range best {
		best[i] = math.Inf(-1)
		starts[i] = -1
	}
	best[0] = 0
	starts[0] = 0

	for i := 0; i < n; i++ {
		hasSingle := false
		maxEnd := i + t.maxRunes
		if maxEnd > n {
			maxEnd = n
		}
		for end := i + 1; end <= maxEnd; end++ {
			item, ok := t.vocab[string(runes[i:end])]
			if !ok {
				continue
			}
			if end == i+1 {
				hasSingle = true
			}
			cand := best[i] + item.score
			if starts[end] == -1 || cand > best[end] {
				best[end] = cand
				starts[end] = i
				ids[end] = item.id
			}
		}
		if !hasSingle {
			end := i + 1
			cand := best[i] + t.unkScore
			if starts[end] == -1 || cand > best[end] {
				best[end] = cand
				starts[end] = i
				ids[end] = t.unkID
			}
		}
	}

	rev := make([]int, 0, n)
	for pos := n; pos > 0; {
		if starts[pos] < 0 {
			return nil
		}
		rev = append(rev, ids[pos])
		pos = starts[pos]
	}
	out := make([]int64, 0, len(rev))
	for i := len(rev) - 1; i >= 0; i-- {
		id := rev[i]
		if id == t.unkID && len(out) > 0 && out[len(out)-1] == int64(t.unkID) {
			continue
		}
		out = append(out, int64(id))
	}
	return out
}

func (t *Tokenizer) encodeSegment(s string) []int64 {
	s = t.normalize(s)
	if s == "" {
		return nil
	}
	var ids []int64
	for _, piece := range t.metaspace(s) {
		ids = append(ids, t.unigram(piece)...)
	}
	return ids
}

// nextAdded finds the earliest added token in text[start:]. On a tie the
// longest token wins.
func (t *Tokenizer) nextAdded(text string, start int) (pos, id, length int, found bool) {
	pos = -1
	length = -1
	for _, a := range t.added {
		j := strings.Index(text[start:], a.content)
		if j < 0 {
			continue
		}
		p := start + j
		l := len(a.content)
		if !found || p < pos || (p == pos && l > length) {
			pos = p
			id = a.id
			length = l
			found = true
		}
	}
	return
}

// Encode converts text to model token IDs with special tokens and truncation.
func (t *Tokenizer) Encode(text string) ([]int64, error) {
	var content []int64
	pos := 0
	for pos < len(text) {
		at, id, length, ok := t.nextAdded(text, pos)
		if !ok {
			content = append(content, t.encodeSegment(text[pos:])...)
			break
		}
		if at > pos {
			content = append(content, t.encodeSegment(text[pos:at])...)
		}
		content = append(content, int64(id))
		pos = at + length
	}

	room := t.maxTokens - len(t.prefixIDs) - len(t.suffixIDs)
	if room < 0 {
		room = 0
	}
	if len(content) > room {
		content = content[:room]
	}
	full := make([]int64, 0, len(t.prefixIDs)+len(content)+len(t.suffixIDs))
	full = append(full, t.prefixIDs...)
	full = append(full, content...)
	full = append(full, t.suffixIDs...)
	return full, nil
}
