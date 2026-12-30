package main

import (
	"context"

	"github.com/TouchFlows/mimefence/internal/adapter/milter"
	"github.com/TouchFlows/mimefence/internal/config"
	"github.com/TouchFlows/mimefence/internal/document"
	"github.com/TouchFlows/mimefence/internal/inspect"
	"github.com/TouchFlows/mimefence/internal/verdict"
)

// documentLimits converts the validated document config into scan limits.
func documentLimits(c config.DocumentConfig) document.Limits {
	return document.Limits{
		MaxFileBytes:      c.MaxFileBytes,
		MaxDepth:          c.MaxDepth,
		MaxEntries:        c.MaxEntries,
		MaxEntryBytes:     c.MaxEntryBytes,
		MaxTotalBytes:     c.MaxTotalBytes,
		MaxTextBytes:      c.MaxTextBytes,
		MaxXMLPartBytes:   c.MaxXMLPartBytes,
		MaxPDFStreams:     c.MaxPDFStreams,
		MaxPDFStreamBytes: c.MaxPDFStreamBytes,
		MaxPDFTotalBytes:  c.MaxPDFTotalBytes,
	}
}

// documentScanFunc returns the Milter scan function. With deep documents off
// it returns the same scanner as before; with it on it uses document.ScanEmail
// for PDF and OOXML attachments and keeps all other parts unchanged.
func documentScanFunc(cfg config.Config, opts inspect.Options) milter.ScanFunc {
	if !cfg.Milter.DeepDocuments {
		return milter.Scanner(opts)
	}
	lim := documentLimits(cfg.Document)
	return func(ctx context.Context, raw []byte) verdict.Verdict {
		return document.ScanEmail(ctx, raw, opts, lim)
	}
}
