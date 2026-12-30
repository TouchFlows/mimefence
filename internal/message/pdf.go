package message

import (
	"bytes"
	"compress/zlib"
	"io"
	"path/filepath"
	"regexp"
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

// Exported PDF limits are shared with standalone document extraction.
const (
	MaxPDFPartBytes   = maxPDFPartBytes
	MaxPDFStreams     = maxPDFStreams
	MaxPDFStreamBytes = maxPDFStreamBytes
	MaxPDFTotalBytes  = maxPDFTotalBytes
)

// isPDFPart reports whether a part may be a PDF document.
func isPDFPart(p Part) bool {
	if strings.EqualFold(strings.TrimSpace(p.MediaType), "application/pdf") {
		return true
	}
	return strings.EqualFold(filepath.Ext(p.FileName), ".pdf")
}

// ExtractPDFPart returns text segments for the content streams inside a PDF
// part. Standalone document scanning uses the page-aware variant below.
func ExtractPDFPart(p Part) []Segment {
	return extractPDF(p)
}

const (
	maxPDFObjects       = 5000
	maxPDFPages         = 1000
	maxPDFPageTreeDepth = 32
)

var (
	pdfCatalogRe       = regexp.MustCompile(`/Type\s*/Catalog\b`)
	pdfPagesRefRe      = regexp.MustCompile(`/Pages\s+(\d+)\s+\d+\s+R`)
	pdfTypeRe          = regexp.MustCompile(`/Type\s*/(\w+)`)
	pdfKidsRe          = regexp.MustCompile(`/Kids\s*\[([^\]]*)\]`)
	pdfContentsArrayRe = regexp.MustCompile(`/Contents\s*\[([^\]]*)\]`)
	pdfContentsRefRe   = regexp.MustCompile(`/Contents\s+(\d+)\s+\d+\s+R`)
	pdfRefRe           = regexp.MustCompile(`(\d+)\s+\d+\s+R`)
)

// PDFObject is one bounded object from a PDF file: its dictionary bytes and
// optional stream bytes.
type PDFObject struct {
	Dict      []byte
	Stream    []byte
	HasStream bool
}

// PDFPage is one page from the PDF page tree, in page order.
type PDFPage struct {
	Object   int
	Contents []int
}

// ExtractPDFPagesPart returns one text segment per PDF page, using the page
// tree to map content streams to page numbers. A PDF without a readable page
// tree falls back to the existing stream-order extraction with no page number.
func ExtractPDFPagesPart(p Part) []Segment {
	if len(p.Content) == 0 || len(p.Content) > maxPDFPartBytes {
		return nil
	}
	objs := ParsePDFObjects(p.Content)
	pages := pdfPageContentRefs(objs)
	if len(pages) == 0 {
		return extractPDF(p)
	}
	used := 0
	streams := 0
	var segs []Segment
	for i, refs := range pages {
		var texts []string
		for _, ref := range refs {
			if streams >= maxPDFStreams {
				break
			}
			o, ok := objs[ref]
			if !ok || !o.HasStream {
				continue
			}
			streams++
			flate, filtered := PDFStreamFlate(o.Dict)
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
			decoded := DecodePDFStream(o.Stream, flate, limit)
			if len(decoded) == 0 {
				continue
			}
			if len(decoded) > remaining {
				decoded = decoded[:remaining]
			}
			used += len(decoded)
			if !LooksLikePDFContentStream(decoded) {
				continue
			}
			if text := strings.TrimSpace(extractPDFText(decoded)); text != "" {
				texts = append(texts, text)
			}
		}
		if len(texts) == 0 {
			continue
		}
		segs = append(segs, Segment{
			Part:      p.Path,
			FileName:  p.FileName,
			MediaType: "text/plain",
			Text:      strings.Join(texts, "\n"),
			Page:      i + 1,
		})
	}
	if len(segs) == 0 {
		return nil
	}
	return segs
}

// ParsePDFObjects reads bounded object dictionaries and streams from PDF bytes.
func ParsePDFObjects(data []byte) map[int]PDFObject {
	objs := make(map[int]PDFObject)
	pos := 0
	for len(objs) < maxPDFObjects {
		rel := bytes.Index(data[pos:], []byte("obj"))
		if rel < 0 {
			break
		}
		kw := pos + rel
		pos = kw + len("obj")
		if kw == 0 || !IsPDFSpace(data[kw-1]) {
			continue
		}
		if pos < len(data) && !IsPDFSpace(data[pos]) && data[pos] != '<' && data[pos] != '[' {
			continue
		}
		num, ok := pdfObjectNumber(data, kw)
		if !ok {
			continue
		}
		endRel := bytes.Index(data[pos:], []byte("endobj"))
		if endRel < 0 {
			break
		}
		end := pos + endRel
		body := data[pos:end]
		pos = end + len("endobj")
		obj := PDFObject{}
		obj.Dict, obj.Stream, obj.HasStream = splitPDFStream(body)
		if _, exists := objs[num]; !exists {
			objs[num] = obj
		}
	}
	return objs
}

func pdfObjectNumber(data []byte, kw int) (int, bool) {
	i := kw
	skipSpace := func() {
		for i > 0 && IsPDFSpace(data[i-1]) {
			i--
		}
	}
	readNum := func() (int, bool) {
		end := i
		for i > 0 && data[i-1] >= '0' && data[i-1] <= '9' {
			i--
		}
		if i == end {
			return 0, false
		}
		n, err := strconv.Atoi(string(data[i:end]))
		return n, err == nil
	}
	skipSpace()
	if _, ok := readNum(); !ok {
		return 0, false
	}
	skipSpace()
	n, ok := readNum()
	if !ok {
		return 0, false
	}
	return n, true
}

func splitPDFStream(body []byte) (dict, stream []byte, ok bool) {
	i := 0
	for {
		rel := bytes.Index(body[i:], []byte("stream"))
		if rel < 0 {
			return body, nil, false
		}
		kw := i + rel
		i = kw + len("stream")
		if kw > 0 && !IsPDFSpace(body[kw-1]) && !IsPDFDelimiter(body[kw-1]) {
			continue
		}
		next := kw + len("stream")
		if next >= len(body) || (body[next] != '\r' && body[next] != '\n') {
			continue
		}
		start := next
		if body[start] == '\r' {
			start++
			if start < len(body) && body[start] == '\n' {
				start++
			}
		} else {
			start++
		}
		endRel := bytes.Index(body[start:], []byte("endstream"))
		if endRel < 0 {
			return body[:kw], nil, false
		}
		return body[:kw], body[start : start+endRel], true
	}
}

func pdfPageContentRefs(objs map[int]PDFObject) [][]int {
	pages := PDFPages(objs)
	out := make([][]int, 0, len(pages))
	for _, p := range pages {
		out = append(out, p.Contents)
	}
	return out
}

// PDFPages returns the pages reachable from the catalog page tree in order,
// bounded by depth, page count and visited-object checks.
func PDFPages(objs map[int]PDFObject) []PDFPage {
	var catalog *PDFObject
	for _, o := range objs {
		if pdfCatalogRe.Match(o.Dict) {
			copy := o
			catalog = &copy
			break
		}
	}
	if catalog == nil {
		return nil
	}
	m := pdfPagesRefRe.FindSubmatch(catalog.Dict)
	if m == nil {
		return nil
	}
	root, err := strconv.Atoi(string(m[1]))
	if err != nil {
		return nil
	}
	var pages []PDFPage
	visited := make(map[int]bool)
	var walk func(ref, depth int)
	walk = func(ref, depth int) {
		if depth > maxPDFPageTreeDepth || len(pages) >= maxPDFPages || visited[ref] {
			return
		}
		visited[ref] = true
		o, ok := objs[ref]
		if !ok {
			return
		}
		tm := pdfTypeRe.FindSubmatch(o.Dict)
		if tm == nil {
			return
		}
		switch string(tm[1]) {
		case "Pages":
			km := pdfKidsRe.FindSubmatch(o.Dict)
			if km == nil {
				return
			}
			for _, rm := range pdfRefRe.FindAllSubmatch(km[1], -1) {
				n, err := strconv.Atoi(string(rm[1]))
				if err == nil {
					walk(n, depth+1)
				}
			}
		case "Page":
			var refs []int
			if cm := pdfContentsArrayRe.FindSubmatch(o.Dict); cm != nil {
				for _, rm := range pdfRefRe.FindAllSubmatch(cm[1], -1) {
					n, err := strconv.Atoi(string(rm[1]))
					if err == nil {
						refs = append(refs, n)
					}
				}
			} else if cm := pdfContentsRefRe.FindSubmatch(o.Dict); cm != nil {
				n, err := strconv.Atoi(string(cm[1]))
				if err == nil {
					refs = append(refs, n)
				}
			}
			pages = append(pages, PDFPage{Object: ref, Contents: refs})
		}
	}
	walk(root, 0)
	return pages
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
		if kw > 0 && !IsPDFSpace(data[kw-1]) && !IsPDFDelimiter(data[kw-1]) {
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
		flate, filtered := PDFStreamFlate(data[headerStart:kw])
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
		decoded := DecodePDFStream(raw, flate, limit)
		if len(decoded) == 0 {
			continue
		}
		if len(decoded) > remaining {
			decoded = decoded[:remaining]
		}
		used += len(decoded)
		if !LooksLikePDFContentStream(decoded) {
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
// PDFStreamFlate reports whether a stream dictionary requests FlateDecode
// and whether any Filter is present.
func PDFStreamFlate(header []byte) (flate bool, filtered bool) {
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

// DecodePDFStream decodes one PDF stream under a byte limit.
func DecodePDFStream(raw []byte, flate bool, limit int) []byte {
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
// LooksLikePDFContentStream filters out binary streams that do not contain
// PDF text operators.
func LooksLikePDFContentStream(data []byte) bool {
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
		if IsPDFSpace(c) {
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
			s, next := ReadPDFLiteral(data, i)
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
			s, next := ReadPDFHex(data, i)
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
			for i < len(data) && !IsPDFSpace(data[i]) && !IsPDFDelimiter(data[i]) {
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
			for i < len(data) && !IsPDFSpace(data[i]) && !IsPDFDelimiter(data[i]) {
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

// ReadPDFLiteral reads one PDF literal string starting at start.
func ReadPDFLiteral(data []byte, start int) (string, int) {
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

// ReadPDFHex reads one PDF hex string starting at start.
func ReadPDFHex(data []byte, start int) (string, int) {
	buf := make([]byte, 0, 32)
	hi := -1
	i := start + 1
	for i < len(data) {
		c := data[i]
		i++
		if c == '>' {
			break
		}
		if IsPDFSpace(c) {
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

// IsPDFSpace reports whether c is PDF whitespace.
func IsPDFSpace(c byte) bool {
	switch c {
	case 0, '\t', '\n', '\f', '\r', ' ':
		return true
	}
	return false
}

// IsPDFDelimiter reports whether c is a PDF delimiter.
func IsPDFDelimiter(c byte) bool {
	switch c {
	case '(', ')', '<', '>', '[', ']', '{', '}', '/', '%':
		return true
	}
	return false
}
