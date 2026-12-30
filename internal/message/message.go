// Package message parses MIME messages and extracts separate text views for
// inspection.
package message

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net/mail"
	"path/filepath"
	"strings"
)

const maxNestingDepth = 20

// Part is one leaf MIME part after transfer decoding.
type Part struct {
	Path         string
	MediaType    string
	Charset      string
	FileName     string
	IsAttachment bool
	Content      []byte
}

// IsText reports whether the part can be read as text. Text parts and common
// text-like attachment types are included; binary attachments are excluded.
func (p Part) IsText() bool {
	if strings.HasPrefix(p.MediaType, "text/") {
		return true
	}
	switch p.MediaType {
	case "application/json", "application/xml", "application/xhtml+xml", "application/yaml", "application/x-yaml", "application/sql":
		return true
	}
	return isTextExtension(p.FileName)
}

func isTextExtension(name string) bool {
	switch strings.ToLower(filepath.Ext(name)) {
	case ".txt", ".md", ".csv", ".tsv", ".json", ".xml", ".html", ".htm", ".eml", ".log", ".yaml", ".yml", ".sql":
		return true
	}
	return false
}

// Message is a parsed message with a decoded subject and leaf parts.
type Message struct {
	Subject string
	Parts   []Part
}

type header interface {
	Get(string) string
}

type parser struct {
	msg     *Message
	decoder *mime.WordDecoder
}

// Parse reads a raw RFC 822 message. Multipart bodies and message/rfc822
// parts are walked recursively, and transfer encodings are decoded.
func Parse(data []byte) (*Message, error) {
	mm, err := mail.ReadMessage(bytes.NewReader(data))
	if err != nil {
		return nil, fmt.Errorf("parse message: %w", err)
	}
	p := &parser{
		msg:     &Message{},
		decoder: &mime.WordDecoder{CharsetReader: charsetReader},
	}
	p.msg.Subject = p.decodeHeader(mm.Header.Get("Subject"))
	body, err := io.ReadAll(mm.Body)
	if err != nil {
		return nil, fmt.Errorf("read message body: %w", err)
	}
	if err := p.walk(mm.Header, body, "1", 0); err != nil {
		return nil, err
	}
	return p.msg, nil
}

func (p *parser) decodeHeader(v string) string {
	if v == "" {
		return ""
	}
	decoded, err := p.decoder.DecodeHeader(v)
	if err != nil {
		return v
	}
	return decoded
}

func (p *parser) walk(h header, rawBody []byte, path string, depth int) error {
	if depth > maxNestingDepth {
		return fmt.Errorf("MIME nesting deeper than %d at part %s", maxNestingDepth, path)
	}
	ct := strings.TrimSpace(h.Get("Content-Type"))
	if ct == "" {
		ct = "text/plain; charset=us-ascii"
	}
	mediaType, params, err := mime.ParseMediaType(ct)
	if err != nil {
		mediaType, params = "text/plain", map[string]string{}
	}
	mediaType = strings.ToLower(mediaType)

	disp, dparams, _ := mime.ParseMediaType(h.Get("Content-Disposition"))
	disp = strings.ToLower(disp)
	fileName := ""
	if dparams != nil {
		fileName = dparams["filename"]
	}
	if fileName == "" {
		fileName = params["name"]
	}
	fileName = p.decodeHeader(fileName)

	decoded, err := decodeTransport(rawBody, h.Get("Content-Transfer-Encoding"))
	if err != nil {
		return fmt.Errorf("decode part %s: %w", path, err)
	}

	if strings.HasPrefix(mediaType, "multipart/") {
		boundary := params["boundary"]
		if boundary == "" {
			return fmt.Errorf("part %s: multipart without boundary", path)
		}
		mr := multipart.NewReader(bytes.NewReader(decoded), boundary)
		idx := 0
		for {
			part, err := mr.NextRawPart()
			if err == io.EOF {
				break
			}
			if err != nil {
				return fmt.Errorf("part %s: %w", path, err)
			}
			idx++
			body, err := io.ReadAll(part)
			if err != nil {
				return fmt.Errorf("part %s: %w", path, err)
			}
			if err := p.walk(part.Header, body, fmt.Sprintf("%s.%d", path, idx), depth+1); err != nil {
				return err
			}
		}
		return nil
	}

	if mediaType == "message/rfc822" || mediaType == "message/global" {
		nested, err := mail.ReadMessage(bytes.NewReader(decoded))
		if err != nil {
			return fmt.Errorf("part %s: nested message: %w", path, err)
		}
		body, err := io.ReadAll(nested.Body)
		if err != nil {
			return fmt.Errorf("part %s: nested message body: %w", path, err)
		}
		return p.walk(nested.Header, body, path+".1", depth+1)
	}

	isAttachment := disp == "attachment" || fileName != ""
	p.msg.Parts = append(p.msg.Parts, Part{
		Path:         path,
		MediaType:    mediaType,
		Charset:      strings.ToLower(strings.TrimSpace(params["charset"])),
		FileName:     fileName,
		IsAttachment: isAttachment,
		Content:      decoded,
	})
	return nil
}

func decodeTransport(raw []byte, cte string) ([]byte, error) {
	switch strings.ToLower(strings.TrimSpace(cte)) {
	case "", "7bit", "8bit", "binary":
		return raw, nil
	case "quoted-printable":
		return io.ReadAll(quotedprintable.NewReader(bytes.NewReader(raw)))
	case "base64":
		return decodeBase64(raw)
	default:
		return raw, nil
	}
}

func decodeBase64(raw []byte) ([]byte, error) {
	clean := make([]byte, 0, len(raw))
	for _, c := range raw {
		switch c {
		case ' ', '\t', '\r', '\n':
			continue
		}
		clean = append(clean, c)
	}
	if rem := len(clean) % 4; rem != 0 {
		clean = append(clean, bytes.Repeat([]byte("="), 4-rem)...)
	}
	out, err := base64.StdEncoding.DecodeString(string(clean))
	if err != nil {
		return nil, fmt.Errorf("base64: %w", err)
	}
	return out, nil
}

// Segment is one unit of extracted text with its source location.
type Segment struct {
	Hidden    bool
	Part      string
	FileName  string
	MediaType string
	Text      string
	Offset    int
	Line      int
	Sheet     string
	Slide     int
	Page      int
	Feature   string
}

// Extraction holds the separate text representations and their segments.
type Extraction struct {
	VisibleText     string
	HiddenText      string
	RawHTML         string
	ClassifierInput string
	Segments        []Segment
}

// Extract builds visible text, hidden text, raw HTML and normalised classifier
// input from a parsed message. Binary attachments are skipped.
func Extract(m *Message) Extraction {
	var segments []Segment
	var rawHTML []string
	for _, part := range m.Parts {
		if isPDFPart(part) {
			segments = append(segments, extractPDF(part)...)
			continue
		}
		if isZipPart(part) {
			segments = append(segments, extractArchive(part)...)
			continue
		}
		if !part.IsText() {
			continue
		}
		text := decodeCharset(part.Content, part.Charset)
		if part.MediaType == "text/html" || part.MediaType == "application/xhtml+xml" || isHTMLFileName(part.FileName) {
			rawHTML = append(rawHTML, text)
			for _, hs := range analyzeHTML(text) {
				segments = append(segments, Segment{
					Hidden:    hs.Hidden,
					Part:      part.Path,
					FileName:  part.FileName,
					MediaType: part.MediaType,
					Text:      hs.Text,
					Offset:    hs.Offset,
					Line:      hs.Line,
				})
			}
			continue
		}
		segments = append(segments, Segment{
			Part:      part.Path,
			FileName:  part.FileName,
			MediaType: part.MediaType,
			Text:      text,
		})
	}
	ex := ExtractionFromSegments(segments)
	ex.RawHTML = strings.Join(rawHTML, "\n")
	return ex
}

// ExtractionFromSegments builds visible text, hidden text and normalised
// classifier input from prepared segments. It is the shared result shape for
// email extraction and standalone document extraction.
func ExtractionFromSegments(segments []Segment) Extraction {
	ex := Extraction{Segments: segments}
	var visibleParts, hiddenParts []string
	for _, seg := range segments {
		norm := Normalize(seg.Text)
		if norm == "" {
			continue
		}
		if seg.Hidden {
			hiddenParts = append(hiddenParts, norm)
		} else {
			visibleParts = append(visibleParts, norm)
		}
	}
	ex.VisibleText = strings.Join(visibleParts, "\n")
	ex.HiddenText = strings.Join(hiddenParts, "\n")
	ex.ClassifierInput = Normalize(ex.VisibleText + "\n" + ex.HiddenText)
	return ex
}

func isHTMLFileName(name string) bool {
	ext := strings.ToLower(filepath.Ext(name))
	return ext == ".html" || ext == ".htm"
}
