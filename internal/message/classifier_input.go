package message

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

// LooksEncodedOrBinary reports whether a whitespace-delimited token looks like
// base64, hex, percent-encoded data or binary bytes instead of readable text.
func LooksEncodedOrBinary(token string) bool {
	for _, r := range token {
		if r == utf8.RuneError || !unicode.IsPrint(r) || isFormatRemoved(r) {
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

// classifierInput drops encoded or binary tokens so opaque payloads such as
// tracking IDs and base64 blobs do not trigger the classifier on ordinary
// marketing or newsletter mail. Readable text, including hidden text, stays.
func classifierInput(visible, hidden string) string {
	fields := strings.Fields(visible + "\n" + hidden)
	kept := fields[:0]
	for _, field := range fields {
		if !LooksEncodedOrBinary(field) {
			kept = append(kept, field)
		}
	}
	return strings.Join(kept, " ")
}
