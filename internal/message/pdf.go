package message

import (
	"bytes"
	"compress/zlib"
	"io"
	"path/filepath"
	"strconv"
	"strings"
	"unicode/utf16"
)

const (
	// PDF extraction is bounded so a crafted attachment cannot exhaust memory
	// or CPU.
	maxPDFPartBytes   = 16 << 20
	maxPDFStreams     = 1000
	maxPDFStreamBytes = 4 << 20
	maxPDFTotalBytes  = 16 << 20
)

// isPDFPart reports whether a part may be a PDF document.
func isPDFPart(p Part) bool {
	if strings.EqualFold(strings.TrimSpace(p.MediaType), "application/pdf") {
		return true
	}
	return strings.EqualFold(filepath.Ext(p.FileName), ".pdf")
}

// extractPDF returns text segments for the content streams inside a PDF
// attachment. It supports uncompressed and FlateDecode streams and bounded
// literal and hex strings shown by text operators.
func extractPDF(p Part) []Segment {
	if len(p.Content) == 0 || len(p.Content) > maxPDFPartBytes {
		return nil
	}
	data := p.Content
	var texts []string
	used := 0
	streams := 0
	pos := 0
	for streams < maxPDFStreams {
		rel := bytes.Index(data[pos:], []byte("stream"))
		if rel < 0 {
			break
		}
		kw := pos + rel
		pos = kw + len("stream")
		if kw > 0 && !isPDFSpace(data[kw-1]) && !isPDFDelimiter(data[kw-1]) {
			// Skip "endstream" and names that contain the keyword.
			continue
		}
		after := kw + len("stream")
		if after >= len(data) || (data[after] != '\r' && data[after] != '\n') {
			continue
		}
		start := after
		if data[start] == '\r' {
			start++
			if start < len(data) && data[start] == '\n' {
				start++
			}
		} else {
			start++
		}
		endRel := bytes.Index(data[start:], []byte("endstream"))
		if endRel < 0 {
			break
		}
		raw := data[start : start+endRel]
		pos = start + endRel + len("endstream")
		streams++

		headerStart := kw - 65536
		if headerStart < 0 {
			headerStart = 0
		}
		flate, filtered := pdfStreamFlate(data[headerStart:kw])
		if filtered && !flate {
			continue
		}
		remaining := maxPDFTotalBytes - used
		if remaining <= 0 {
			break
		}
		limit := maxPDFStreamBytes
		if remaining < limit {
			limit = remaining
		}
		decoded := decodePDFStream(raw, flate, limit)
		if len(decoded) == 0 {
			continue
		}
		if len(decoded) > remaining {
			decoded = decoded[:remaining]
		}
		used += len(decoded)
		if !looksLikePDFContentStream(decoded) {
			continue
		}
		if text := strings.TrimSpace(extractPDFText(decoded)); text != "" {
			texts = append(texts, text)
		}
	}
	if len(texts) == 0 {
		return nil
	}
	return []Segment{{
		Part:      p.Path,
		FileName:  p.FileName,
		MediaType: "text/plain",
		Text:      strings.Join(texts, "\n"),
	}}
}

// pdfStreamFlate reports whether the stream dictionary requests FlateDecode
// and whether any Filter is present.
func pdfStreamFlate(header []byte) (flate bool, filtered bool) {
	idx := bytes.LastIndex(header, []byte("/Filter"))
	if idx < 0 {
		return false, false
	}
	chunk := header[idx:]
	if len(chunk) > 256 {
		chunk = chunk[:256]
	}
	if end := bytes.Index(chunk, []byte(">>")); end >= 0 {
		chunk = chunk[:end]
	}
	return bytes.Contains(chunk, []byte("/FlateDecode")), true
}

func decodePDFStream(raw []byte, flate bool, limit int) []byte {
	if limit <= 0 {
		return nil
	}
	if !flate {
		if len(raw) > limit {
			raw = raw[:limit]
		}
		return raw
	}
	zr, err := zlib.NewReader(bytes.NewReader(raw))
	if err != nil {
		return nil
	}
	defer zr.Close()
	data, err := io.ReadAll(io.LimitReader(zr, int64(limit)+1))
	if err != nil && len(data) == 0 {
		return nil
	}
	if len(data) > limit {
		data = data[:limit]
	}
	return data
}

// looksLikePDFContentStream filters out binary streams such as images and
// fonts that do not contain PDF text operators.
func looksLikePDFContentStream(data []byte) bool {
	if !bytes.Contains(data, []byte("BT")) {
		return false
	}
	return bytes.Contains(data, []byte("Tj")) ||
		bytes.Contains(data, []byte("TJ")) ||
		bytes.Contains(data, []byte("'")) ||
		bytes.Contains(data, []byte("\""))
}

// extractPDFText reads literal and hex strings that are operands of PDF text
// operators.
func extractPDFText(data []byte) string {
	var parts []string
	var pending []string
	var array []string
	inArray := false
	emit := func(sep string) {
		if len(pending) == 0 {
			return
		}
		if s := strings.TrimSpace(strings.Join(pending, sep)); s != "" {
			parts = append(parts, s)
		}
	}
	clearPending := func() { pending = pending[:0] }

	for i := 0; i < len(data); {
		c := data[i]
		if isPDFSpace(c) {
			i++
			continue
		}
		if c == '%' {
			for i < len(data) && data[i] != '\n' && data[i] != '\r' {
				i++
			}
			continue
		}
		switch c {
		case '(':
			s, next := readPDFLiteral(data, i)
			i = next
			if inArray {
				array = append(array, s)
			} else {
				pending = append(pending, s)
			}
		case '<':
			if i+1 < len(data) && data[i+1] == '<' {
				i += 2
				if !inArray {
					clearPending()
				}
				continue
			}
			s, next := readPDFHex(data, i)
			i = next
			if inArray {
				array = append(array, s)
			} else {
				pending = append(pending, s)
			}
		case '>':
			if i+1 < len(data) && data[i+1] == '>' {
				i += 2
			} else {
				i++
			}
			if !inArray {
				clearPending()
			}
		case '[':
			inArray = true
			array = array[:0]
			clearPending()
			i++
		case ']':
			if inArray {
				pending = append(pending, array...)
				array = array[:0]
				inArray = false
			}
			i++
		case '/':
			i++
			for i < len(data) && !isPDFSpace(data[i]) && !isPDFDelimiter(data[i]) {
				i++
			}
			if !inArray {
				clearPending()
			}
		case '{', '}', ')':
			i++
			if !inArray {
				clearPending()
			}
		default:
			start := i
			for i < len(data) && !isPDFSpace(data[i]) && !isPDFDelimiter(data[i]) {
				i++
			}
			if i == start {
				i++
				if !inArray {
					clearPending()
				}
				continue
			}
			tok := string(data[start:i])
			if inArray {
				if v, err := strconv.ParseFloat(tok, 64); err == nil && v <= -120 {
					array = append(array, " ")
				}
				continue
			}
			switch tok {
			case "Tj", "'", "\"":
				emit(" ")
				clearPending()
			case "TJ":
				emit("")
				clearPending()
			default:
				clearPending()
			}
		}
	}
	return strings.Join(parts, "\n")
}

func readPDFLiteral(data []byte, start int) (string, int) {
	var b strings.Builder
	depth := 1
	i := start + 1
	for i < len(data) {
		c := data[i]
		i++
		if c == '\\' {
			if i >= len(data) {
				break
			}
			e := data[i]
			i++
			switch e {
			case 'n':
				b.WriteByte('\n')
			case 'r':
				b.WriteByte('\r')
			case 't':
				b.WriteByte('\t')
			case 'b':
				b.WriteByte('\b')
			case 'f':
				b.WriteByte('\f')
			case '(', ')', '\\':
				b.WriteByte(e)
			case '\r':
				if i < len(data) && data[i] == '\n' {
					i++
				}
			case '\n':
			default:
				if e >= '0' && e <= '7' {
					val := int(e - '0')
					for n := 1; n < 3 && i < len(data) && data[i] >= '0' && data[i] <= '7'; n++ {
						val = val*8 + int(data[i]-'0')
						i++
					}
					b.WriteByte(byte(val))
				} else {
					b.WriteByte(e)
				}
			}
			continue
		}
		if c == '(' {
			depth++
			b.WriteByte(c)
			continue
		}
		if c == ')' {
			depth--
			if depth == 0 {
				return b.String(), i
			}
			b.WriteByte(c)
			continue
		}
		b.WriteByte(c)
	}
	return b.String(), i
}

func readPDFHex(data []byte, start int) (string, int) {
	buf := make([]byte, 0, 32)
	hi := -1
	i := start + 1
	for i < len(data) {
		c := data[i]
		i++
		if c == '>' {
			break
		}
		if isPDFSpace(c) {
			continue
		}
		v := pdfHexValue(c)
		if v < 0 {
			continue
		}
		if hi < 0 {
			hi = v
		} else {
			buf = append(buf, byte(hi<<4|v))
			hi = -1
		}
	}
	if hi >= 0 {
		buf = append(buf, byte(hi<<4))
	}
	if len(buf) >= 2 && buf[0] == 0xfe && buf[1] == 0xff {
		units := make([]uint16, 0, (len(buf)-2)/2)
		for j := 2; j+1 < len(buf); j += 2 {
			units = append(units, uint16(buf[j])<<8|uint16(buf[j+1]))
		}
		return string(utf16.Decode(units)), i
	}
	return string(buf), i
}

func pdfHexValue(c byte) int {
	switch {
	case c >= '0' && c <= '9':
		return int(c - '0')
	case c >= 'a' && c <= 'f':
		return int(c-'a') + 10
	case c >= 'A' && c <= 'F':
		return int(c-'A') + 10
	}
	return -1
}

func isPDFSpace(c byte) bool {
	switch c {
	case 0, '\t', '\n', '\f', '\r', ' ':
		return true
	}
	return false
}

func isPDFDelimiter(c byte) bool {
	switch c {
	case '(', ')', '<', '>', '[', ']', '{', '}', '/', '%':
		return true
	}
	return false
}
