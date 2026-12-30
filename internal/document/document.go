// Package document extracts located text from standalone documents for
// inspection, outside the MIME email path.
package document

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"

	"github.com/TouchFlows/mimefence/internal/inspect"
	"github.com/TouchFlows/mimefence/internal/message"
	"github.com/TouchFlows/mimefence/internal/verdict"
)

// MaxDocumentBytes bounds one standalone document file.
const MaxDocumentBytes = 16 << 20

// Limits bounds one document extraction. Zero fields use the built-in
// defaults, which match the email attachment limits.
type Limits struct {
	MaxFileBytes      int
	MaxDepth          int
	MaxEntries        int
	MaxEntryBytes     int
	MaxTotalBytes     int
	MaxTextBytes      int
	MaxXMLPartBytes   int
	MaxPDFStreams     int
	MaxPDFStreamBytes int
	MaxPDFTotalBytes  int
}

// DefaultLimits returns the document limits. They match the existing email
// attachment limits.
func DefaultLimits() Limits {
	return Limits{
		MaxFileBytes:      MaxDocumentBytes,
		MaxDepth:          message.MaxArchiveDepth,
		MaxEntries:        message.MaxArchiveEntries,
		MaxEntryBytes:     message.MaxArchiveEntryBytes,
		MaxTotalBytes:     message.MaxArchiveTotalBytes,
		MaxTextBytes:      message.MaxArchiveTotalBytes,
		MaxXMLPartBytes:   message.MaxArchiveEntryBytes,
		MaxPDFStreams:     message.MaxPDFStreams,
		MaxPDFStreamBytes: message.MaxPDFStreamBytes,
		MaxPDFTotalBytes:  message.MaxPDFTotalBytes,
	}
}

func (l Limits) normalized() Limits {
	d := DefaultLimits()
	if l.MaxFileBytes <= 0 {
		l.MaxFileBytes = d.MaxFileBytes
	}
	if l.MaxDepth <= 0 {
		l.MaxDepth = d.MaxDepth
	}
	if l.MaxEntries <= 0 {
		l.MaxEntries = d.MaxEntries
	}
	if l.MaxEntryBytes <= 0 {
		l.MaxEntryBytes = d.MaxEntryBytes
	}
	if l.MaxTotalBytes <= 0 {
		l.MaxTotalBytes = d.MaxTotalBytes
	}
	if l.MaxTextBytes <= 0 {
		l.MaxTextBytes = d.MaxTextBytes
	}
	if l.MaxXMLPartBytes <= 0 {
		l.MaxXMLPartBytes = d.MaxXMLPartBytes
	}
	if l.MaxPDFStreams <= 0 {
		l.MaxPDFStreams = d.MaxPDFStreams
	}
	if l.MaxPDFStreamBytes <= 0 {
		l.MaxPDFStreamBytes = d.MaxPDFStreamBytes
	}
	if l.MaxPDFTotalBytes <= 0 {
		l.MaxPDFTotalBytes = d.MaxPDFTotalBytes
	}
	return l
}

// Feature names mark hidden document channels in finding locations.
const (
	FeatureComment        = "comment"
	FeatureTrackedChange  = "tracked-change"
	FeatureHeader         = "header"
	FeatureFooter         = "footer"
	FeatureFootnote       = "footnote"
	FeatureEndnote        = "endnote"
	FeatureAltText        = "alt-text"
	FeatureHiddenSheet    = "hidden-sheet"
	FeatureCellComment    = "cell-comment"
	FeatureFormula        = "formula"
	FeatureDefinedName    = "defined-name"
	FeatureHeaderFooter   = "header-footer"
	FeatureNotes          = "notes"
	FeatureOffSlide       = "off-slide"
	FeatureHiddenSlide    = "hidden-slide"
	FeatureEmbeddedObject = "embedded-object"
	FeaturePDFHiddenText  = "pdf-hidden-text"
	FeaturePDFLayer       = "pdf-layer"
	FeaturePDFAnnotation  = "pdf-annotation"
	FeaturePDFOffPage     = "pdf-off-page"
)

// Kind is a supported standalone document type.
type Kind string

const (
	KindText Kind = "text"
	KindZip  Kind = "zip"
	KindDocx Kind = "docx"
	KindXlsx Kind = "xlsx"
	KindPptx Kind = "pptx"
	KindPDF  Kind = "pdf"
)

// Detect reports whether a file name has a supported document extension.
func Detect(name string) (Kind, bool) {
	switch strings.ToLower(filepath.Ext(name)) {
	case ".txt", ".md":
		return KindText, true
	case ".zip":
		return KindZip, true
	case ".docx":
		return KindDocx, true
	case ".xlsx":
		return KindXlsx, true
	case ".pptx":
		return KindPptx, true
	case ".pdf":
		return KindPDF, true
	}
	return "", false
}

// Extract reads one standalone document and returns located text segments.
// Limits are shared with the email attachment path.
func Extract(name string, data []byte) (message.Extraction, error) {
	return ExtractWithLimits(name, data, DefaultLimits())
}

// ExtractWithLimits reads one standalone document under explicit limits.
func ExtractWithLimits(name string, data []byte, lim Limits) (message.Extraction, error) {
	lim = lim.normalized()
	kind, ok := Detect(name)
	if !ok {
		return message.Extraction{}, fmt.Errorf("document: unsupported file type %q", filepath.Ext(name))
	}
	if len(data) > lim.MaxFileBytes {
		return message.Extraction{}, fmt.Errorf("document: file exceeds %d bytes", lim.MaxFileBytes)
	}
	base := filepath.Base(name)
	var segs []message.Segment
	var err error
	switch kind {
	case KindText:
		segs = []message.Segment{{
			Part:      base,
			FileName:  base,
			MediaType: "text/plain",
			Text:      message.DecodeText(data, ""),
		}}
	case KindZip:
		segs = message.ExtractArchivePartWithLimits(message.Part{
			Path:      base,
			FileName:  base,
			MediaType: "application/zip",
			Content:   data,
		}, archiveLimits(lim))
	case KindDocx:
		segs, err = extractDocx(base, "", data, lim)
	case KindXlsx:
		segs, err = extractXlsx(base, "", data, lim)
	case KindPptx:
		segs, err = extractPptx(base, "", data, lim)
	case KindPDF:
		segs = extractPDFDocument(message.Part{
			Path:     base,
			FileName: base,
			Content:  data,
		}, lim)
	}
	if err != nil {
		return message.Extraction{}, err
	}
	segs = capText(segs, lim.MaxTextBytes)
	return message.ExtractionFromSegments(segs), nil
}

func archiveLimits(lim Limits) message.ArchiveLimits {
	return message.ArchiveLimits{
		Depth:      lim.MaxDepth,
		Entries:    lim.MaxEntries,
		EntryBytes: lim.MaxEntryBytes,
		TotalBytes: lim.MaxTotalBytes,
	}
}

// capText bounds the total text bytes passed to the rule pipeline.
func capText(segs []message.Segment, max int) []message.Segment {
	if max <= 0 {
		return segs
	}
	total := 0
	out := make([]message.Segment, 0, len(segs))
	for _, seg := range segs {
		if total >= max {
			break
		}
		remaining := max - total
		if len(seg.Text) > remaining {
			seg.Text = truncateUTF8(seg.Text, remaining)
		}
		if seg.Text == "" {
			continue
		}
		total += len(seg.Text)
		out = append(out, seg)
	}
	return out
}

func truncateUTF8(s string, max int) string {
	if max >= len(s) {
		return s
	}
	if max < 0 {
		max = 0
	}
	for max > 0 && !utf8.RuneStart(s[max]) {
		max--
	}
	return s[:max]
}

// Scan inspects one standalone document. Unreadable, unsupported, over-limit
// or malformed input returns an unavailable verdict, never clean.
func Scan(ctx context.Context, name string, data []byte, opts inspect.Options) verdict.Verdict {
	return ScanWithLimits(ctx, name, data, opts, DefaultLimits())
}

// ScanWithLimits inspects one standalone document under explicit limits and
// honors ctx cancellation during extraction as a scan time cap.
func ScanWithLimits(ctx context.Context, name string, data []byte, opts inspect.Options, lim Limits) verdict.Verdict {
	type result struct{ v verdict.Verdict }
	ch := make(chan result, 1)
	go func() {
		ex, err := ExtractWithLimits(name, data, lim)
		if err != nil {
			ch <- result{v: verdict.Unavailable()}
			return
		}
		ch <- result{v: inspect.ScanExtraction(ctx, ex, opts)}
	}()
	select {
	case r := <-ch:
		return r.v
	case <-ctx.Done():
		return verdict.Unavailable()
	}
}

// ScanFile reads path and scans it as a standalone document.
func ScanFile(ctx context.Context, path string, opts inspect.Options) (verdict.Verdict, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return verdict.Verdict{}, err
	}
	return Scan(ctx, filepath.Base(path), data, opts), nil
}

var errMissingPart = errors.New("document: missing required part")
