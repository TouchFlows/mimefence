package message

import (
	"sort"
	"unicode"
)

// scriptTables maps script names to Unicode script tables. Only scripts with
// dedicated letter ranges are listed; characters shared by many scripts, such
// as digits and punctuation, are ignored.
var scriptTables = []struct {
	name  string
	table *unicode.RangeTable
}{
	{"latin", unicode.Latin},
	{"cyrillic", unicode.Cyrillic},
	{"greek", unicode.Greek},
	{"arabic", unicode.Arabic},
	{"hebrew", unicode.Hebrew},
	{"han", unicode.Han},
	{"hiragana", unicode.Hiragana},
	{"katakana", unicode.Katakana},
	{"hangul", unicode.Hangul},
	{"devanagari", unicode.Devanagari},
	{"thai", unicode.Thai},
	{"bengali", unicode.Bengali},
	{"tamil", unicode.Tamil},
	{"telugu", unicode.Telugu},
	{"georgian", unicode.Georgian},
	{"armenian", unicode.Armenian},
}

// DetectScripts returns the writing systems present in text, ordered by letter
// count (most frequent first, ties sorted by name). A script is included when
// it has at least two letters and at least 5% of the counted letters, so a
// short non-Latin word does not hide a non-Latin message and a single stray
// character is ignored. It returns nil when no listed script has letters.
func DetectScripts(text string) []string {
	counts := make(map[string]int)
	total := 0
	for _, r := range text {
		if !unicode.IsLetter(r) {
			continue
		}
		for _, s := range scriptTables {
			if unicode.In(r, s.table) {
				counts[s.name]++
				total++
				break
			}
		}
	}
	if total == 0 {
		return nil
	}
	minCount := (total + 19) / 20 // 5%, rounded up
	if minCount < 2 {
		minCount = 2
	}
	type entry struct {
		name  string
		count int
	}
	var entries []entry
	for name, count := range counts {
		if count >= minCount {
			entries = append(entries, entry{name, count})
		}
	}
	if len(entries) == 0 {
		return nil
	}
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].count != entries[j].count {
			return entries[i].count > entries[j].count
		}
		return entries[i].name < entries[j].name
	})
	out := make([]string, len(entries))
	for i, e := range entries {
		out[i] = e.name
	}
	return out
}
