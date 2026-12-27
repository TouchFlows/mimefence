package message

import (
	"bytes"
	"io"
	"strings"
	"unicode"
	"unicode/utf8"
)

// windows1252 maps the 0x80-0x9F range of Windows-1252 to Unicode.
var windows1252 = [32]rune{
	0x20AC, 0x0081, 0x201A, 0x0192, 0x201E, 0x2026, 0x2020, 0x2021,
	0x02C6, 0x2030, 0x0160, 0x2039, 0x0152, 0x008D, 0x017D, 0x008F,
	0x0090, 0x2018, 0x2019, 0x201C, 0x201D, 0x2022, 0x2013, 0x2014,
	0x02DC, 0x2122, 0x0161, 0x203A, 0x0153, 0x009D, 0x017E, 0x0178,
}

// decodeCharset converts bytes in a common mail charset to UTF-8. It does not
// use external tables: UTF-8, US-ASCII, ISO-8859-1 and Windows-1252 are
// supported directly, and unknown labels fall back to UTF-8 when valid or
// Windows-1252 otherwise.
func decodeCharset(data []byte, charset string) string {
	cs := strings.ToLower(strings.TrimSpace(charset))
	switch cs {
	case "", "utf-8", "utf8", "us-ascii", "ascii":
		if utf8.Valid(data) {
			return string(data)
		}
		// Mail often says us-ascii or nothing while carrying 8-bit text.
		return decodeWindows1252(data)
	case "iso-8859-1", "iso8859-1", "latin1", "latin-1", "iso_8859-1":
		var b strings.Builder
		b.Grow(len(data))
		for _, c := range data {
			b.WriteRune(rune(c))
		}
		return b.String()
	case "windows-1252", "cp1252", "win-1252":
		return decodeWindows1252(data)
	default:
		if utf8.Valid(data) {
			return string(data)
		}
		return decodeWindows1252(data)
	}
}

func decodeWindows1252(data []byte) string {
	var b strings.Builder
	b.Grow(len(data))
	for _, c := range data {
		if c >= 0x80 && c <= 0x9F {
			b.WriteRune(windows1252[c-0x80])
			continue
		}
		b.WriteRune(rune(c))
	}
	return b.String()
}

// charsetReader adapts decodeCharset for mime.WordDecoder.
func charsetReader(charset string, input io.Reader) (io.Reader, error) {
	data, err := io.ReadAll(input)
	if err != nil {
		return nil, err
	}
	return bytes.NewBufferString(decodeCharset(data, charset)), nil
}

// Normalize prepares text for deterministic matching and classifier input.
// It folds fullwidth ASCII, removes zero-width and other format characters,
// removes variation selectors, collapses whitespace to single spaces and
// trims. It keeps letter case.
func Normalize(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	spacePending := false
	wrote := false
	for _, r := range s {
		if r >= 0xFF01 && r <= 0xFF5E {
			r -= 0xFEE0
		}
		if isFormatRemoved(r) {
			continue
		}
		if unicode.IsSpace(r) {
			spacePending = wrote
			continue
		}
		if spacePending {
			b.WriteByte(' ')
			spacePending = false
		}
		b.WriteRune(r)
		wrote = true
	}
	return strings.TrimSpace(b.String())
}

func isFormatRemoved(r rune) bool {
	if r == 0x00AD || unicode.Is(unicode.Cf, r) {
		return true
	}
	return (r >= 0xFE00 && r <= 0xFE0F) || (r >= 0xE0100 && r <= 0xE01EF)
}
