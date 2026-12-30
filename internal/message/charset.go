package message

import (
	"bytes"
	"io"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/encoding"
	"golang.org/x/text/encoding/charmap"
	"golang.org/x/text/encoding/htmlindex"
	xunicode "golang.org/x/text/encoding/unicode"
)

// decodeCharset converts bytes in a common mail charset to UTF-8. UTF-8,
// US-ASCII, ISO-8859-1 and Windows-1252 are handled directly; all other known
// labels are resolved by their WHATWG encoding, including UTF-16, Shift_JIS,
// GBK, Big5, EUC-JP, EUC-KR and KOI8-R. Unknown labels fall back to UTF-8 when
// valid or Windows-1252 otherwise.
func decodeCharset(data []byte, charset string) string {
	cs := strings.ToLower(strings.TrimSpace(charset))
	switch cs {
	case "", "utf-8", "utf8", "us-ascii", "ascii":
		if utf8.Valid(data) {
			return string(data)
		}
		// Mail often says us-ascii or nothing while carrying 8-bit text.
		return decodeWith(charmap.Windows1252.NewDecoder(), data)
	case "utf-16", "utf16":
		// UseBOM honours a leading BOM and otherwise decodes as little-endian.
		return decodeWith(xunicode.UTF16(xunicode.LittleEndian, xunicode.UseBOM).NewDecoder(), data)
	case "utf-16le", "utf16le":
		return decodeWith(xunicode.UTF16(xunicode.LittleEndian, xunicode.IgnoreBOM).NewDecoder(), data)
	case "utf-16be", "utf16be":
		return decodeWith(xunicode.UTF16(xunicode.BigEndian, xunicode.IgnoreBOM).NewDecoder(), data)
	case "iso-8859-1", "iso8859-1", "latin1", "latin-1", "iso_8859-1":
		return decodeWith(charmap.ISO8859_1.NewDecoder(), data)
	case "windows-1252", "cp1252", "win-1252":
		return decodeWith(charmap.Windows1252.NewDecoder(), data)
	}
	if enc, err := htmlindex.Get(cs); err == nil {
		return decodeWith(enc.NewDecoder(), data)
	}
	if utf8.Valid(data) {
		return string(data)
	}
	return decodeWith(charmap.Windows1252.NewDecoder(), data)
}

// decodeWith decodes data with enc. Invalid input becomes the replacement
// character, the same behaviour as the previous byte-table decoders.
func decodeWith(dec *encoding.Decoder, data []byte) string {
	out, err := dec.Bytes(data)
	if err != nil {
		return string(data)
	}
	return string(out)
}

// charsetReader adapts decodeCharset for mime.WordDecoder.
func charsetReader(charset string, input io.Reader) (io.Reader, error) {
	data, err := io.ReadAll(input)
	if err != nil {
		return nil, err
	}
	return bytes.NewBufferString(decodeCharset(data, charset)), nil
}

// DecodeText converts bytes in a common charset to UTF-8. It exposes the same
// decoder used for mail parts to standalone document extraction.
func DecodeText(data []byte, charset string) string {
	return decodeCharset(data, charset)
}

// Normalize prepares text for deterministic matching and classifier input.
// It folds fullwidth ASCII, removes zero-width and other format characters,
// removes variation selectors, strips Arabic diacritics and tatweel, collapses
// whitespace to single spaces and trims. It keeps letter case.
func Normalize(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	spacePending := false
	wrote := false
	for _, r := range s {
		if r >= 0xFF01 && r <= 0xFF5E {
			r -= 0xFEE0
		}
		if isFormatRemoved(r) || isArabicDiacritic(r) {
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

// isArabicDiacritic reports vowel marks, Quranic marks and tatweel, which are
// optional in normal text and can sit inside words that patterns must match.
func isArabicDiacritic(r rune) bool {
	return r == 0x0640 ||
		(r >= 0x0610 && r <= 0x061A) ||
		(r >= 0x064B && r <= 0x065F) ||
		r == 0x0670 ||
		(r >= 0x06D6 && r <= 0x06ED)
}
