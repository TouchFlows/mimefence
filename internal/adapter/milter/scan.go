package milter

import (
	"context"

	"github.com/TouchFlows/mimefence/internal/inspect"
	"github.com/TouchFlows/mimefence/internal/message"
	"github.com/TouchFlows/mimefence/internal/verdict"
)

// Scanner adapts the core MIME parser and inspection pipeline to ScanFunc.
// A message that cannot be parsed is unavailable, never clean.
func Scanner(opts inspect.Options) ScanFunc {
	return func(ctx context.Context, raw []byte) verdict.Verdict {
		msg, err := message.Parse(raw)
		if err != nil {
			return verdict.Unavailable()
		}
		return inspect.ScanWithOptions(ctx, msg, opts)
	}
}
