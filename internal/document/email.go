package document

import (
	"context"

	"github.com/TouchFlows/mimefence/internal/inspect"
	"github.com/TouchFlows/mimefence/internal/message"
	"github.com/TouchFlows/mimefence/internal/verdict"
)

// ScanEmail scans one raw message with the deeper document extraction for PDF
// and OOXML attachments. It keeps the base attachment segments and appends the
// deeper document segments. The Milter calls it only when
// milter.deep_documents is on.
func ScanEmail(ctx context.Context, raw []byte, opts inspect.Options, lim Limits) verdict.Verdict {
	lim = lim.normalized()
	msg, err := message.Parse(raw)
	if err != nil {
		return verdict.Unavailable()
	}
	base := message.Extract(msg)
	var extra []message.Segment
	for _, part := range msg.Parts {
		kind, ok := Detect(part.FileName)
		if !ok {
			continue
		}
		var segs []message.Segment
		switch kind {
		case KindPDF:
			segs = extractPDFDocument(part, lim)
		case KindDocx:
			s, e := extractDocx(part.Path, part.Path+"!", part.Content, lim)
			if e != nil {
				continue
			}
			segs = s
		case KindXlsx:
			s, e := extractXlsx(part.Path, part.Path+"!", part.Content, lim)
			if e != nil {
				continue
			}
			segs = s
		case KindPptx:
			s, e := extractPptx(part.Path, part.Path+"!", part.Content, lim)
			if e != nil {
				continue
			}
			segs = s
		default:
			continue
		}
		if part.Path == "" {
			continue
		}
		extra = append(extra, segs...)
	}
	kept := make([]message.Segment, 0, len(base.Segments)+len(extra))
	kept = append(kept, base.Segments...)
	kept = append(kept, extra...)
	kept = capText(kept, lim.MaxTextBytes)
	return inspect.ScanExtraction(ctx, message.ExtractionFromSegments(kept), opts)
}
