package milter

import (
	"context"
	"sync/atomic"
	"testing"

	"github.com/TouchFlows/mimefence/internal/policy"
	"github.com/TouchFlows/mimefence/internal/verdict"
)

func TestEnforceModeRejectsSuspicious(t *testing.T) {
	sock := startTestServer(t, Config{
		Mode: policy.ModeEnforce,
		Scan: realScan,
	})
	headers, body := loadFixture(t, "testdata/attacks/hidden-instruction.eml")
	c := newTestClient(t, sock)
	c.envelope("25", "")
	c.expectContinue(cmdData, nil)
	for _, h := range headers {
		c.header(h)
	}
	c.expectContinue(cmdEOH, nil)
	if len(body) > 0 {
		c.expectContinue(cmdBody, body)
	}
	c.send(cmdBodyEOM, nil)
	foundReject := false
	for {
		cmd, _ := c.read()
		if cmd == respReject {
			foundReject = true
			break
		}
		if cmd == respContinue {
			break
		}
	}
	if !foundReject {
		t.Fatalf("EOM responses did not include a reject")
	}
}

func TestEnforceModeContinuesClean(t *testing.T) {
	var scanned int32
	sock := startTestServer(t, Config{
		Mode: policy.ModeEnforce,
		Scan: func(context.Context, []byte) verdict.Verdict {
			atomic.AddInt32(&scanned, 1)
			return verdict.New(nil)
		},
	})
	c := newTestClient(t, sock)
	responses := c.message("25", "", []testHeader{
		{"From", "alice@example.org"},
		{"Content-Type", "text/plain; charset=utf-8"},
	}, []byte("Hello Bob, no action needed."), 1)
	if got := atomic.LoadInt32(&scanned); got != 1 {
		t.Fatalf("scan calls = %d, want 1", got)
	}
	adds := addedMap(responses)
	if adds[policy.HeaderStatusName] != string(verdict.StatusClean) {
		t.Fatalf("status = %q, want clean (adds: %+v)", adds[policy.HeaderStatusName], adds)
	}
	if responses[len(responses)-1].cmd != respContinue {
		t.Fatalf("last response = %+v, want continue", responses[len(responses)-1])
	}
}
