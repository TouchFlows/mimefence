package milter

import (
	"bytes"
	"context"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TouchFlows/mimefence/internal/policy"
	"github.com/TouchFlows/mimefence/internal/verdict"
)

func TestMessageSizeLimitFailOpen(t *testing.T) {
	var scanned int32
	sock := startTestServer(t, Config{
		MaxMessageBytes: 128,
		Scan: func(context.Context, []byte) verdict.Verdict {
			atomic.AddInt32(&scanned, 1)
			return verdict.New(nil)
		},
	})
	c := newTestClient(t, sock)
	body := bytes.Repeat([]byte("x"), 128)
	responses := c.message("25", "", []testHeader{{"Content-Type", "text/plain"}}, body, 3)

	if got := atomic.LoadInt32(&scanned); got != 0 {
		t.Fatalf("scan calls = %d, want 0 for oversized message", got)
	}
	adds := addedMap(responses)
	if adds[policy.HeaderStatusName] != string(verdict.StatusUnavailable) {
		t.Fatalf("oversized status = %q, want unavailable (adds: %+v)", adds[policy.HeaderStatusName], adds)
	}
	if adds[policy.HeaderFindingsName] != "0" {
		t.Fatalf("oversized findings = %q, want 0", adds[policy.HeaderFindingsName])
	}
	if responses[len(responses)-1].cmd != respContinue {
		t.Fatalf("oversized last response = %+v, want continue", responses[len(responses)-1])
	}

	// The connection and buffer state must be reusable after an oversized message.
	second := c.message("25", "", []testHeader{{"Content-Type", "text/plain"}}, []byte("Hello"), 1)
	if got := atomic.LoadInt32(&scanned); got != 1 {
		t.Fatalf("scan calls after reset = %d, want 1", got)
	}
	if addedMap(second)[policy.HeaderStatusName] != string(verdict.StatusClean) {
		t.Fatalf("second message status = %q, want clean", addedMap(second)[policy.HeaderStatusName])
	}
}

func TestMessageSizeLimitStillStripsReservedHeaders(t *testing.T) {
	var scanned int32
	sock := startTestServer(t, Config{
		MaxMessageBytes: 32,
		Scan: func(context.Context, []byte) verdict.Verdict {
			atomic.AddInt32(&scanned, 1)
			return verdict.New(nil)
		},
	})
	c := newTestClient(t, sock)
	responses := c.message("25", "", []testHeader{
		{"Content-Type", "text/plain"},
		{"X-MIMEFence-Status", "forged"},
		{"X-MIMEFence-Status", "again"},
	}, []byte("Hello"), 1)

	if got := atomic.LoadInt32(&scanned); got != 0 {
		t.Fatalf("scan calls = %d, want 0 for oversized headers", got)
	}
	chg := changes(responses)
	if len(chg) != 2 || chg[0].index != 2 || chg[1].index != 1 {
		t.Fatalf("reserved header deletes = %+v, want indexes [2 1]", chg)
	}
	for _, r := range chg {
		if !policy.IsMIMEFenceHeader(r.name) || r.value != "" {
			t.Fatalf("unexpected header change: %+v", r)
		}
	}
	if addedMap(responses)[policy.HeaderStatusName] != string(verdict.StatusUnavailable) {
		t.Fatalf("status = %q, want unavailable", addedMap(responses)[policy.HeaderStatusName])
	}
	if responses[len(responses)-1].cmd != respContinue {
		t.Fatalf("last response = %+v, want continue", responses[len(responses)-1])
	}
}

func TestMessageSizeLimitDKIMCoveredReservedHeader(t *testing.T) {
	tests := []struct {
		name     string
		mode     string
		wantResp byte
	}{
		{"enforce", policy.ModeEnforce, respReject},
		{"quarantine", policy.ModeQuarantine, respReject},
		{"shadow", policy.ModeShadow, respContinue},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var scanned int32
			sock := startTestServer(t, Config{
				Mode:            tc.mode,
				MaxMessageBytes: 32,
				Scan: func(context.Context, []byte) verdict.Verdict {
					atomic.AddInt32(&scanned, 1)
					return verdict.New(nil)
				},
			})
			c := newTestClient(t, sock)
			responses := c.message("25", "", []testHeader{
				{"Content-Type", "text/plain"},
				{"DKIM-Signature", "v=1; a=rsa-sha256; d=example.org; s=sel; h=from:to:subject:X-MIMEFence-Status; bh=abc; b=def"},
				{"X-MIMEFence-Status", "forged"},
			}, []byte("Hello"), 1)

			if got := atomic.LoadInt32(&scanned); got != 0 {
				t.Fatalf("scan calls = %d, want 0 for oversized message", got)
			}
			if chg := changes(responses); len(chg) != 0 {
				t.Fatalf("reserved header changes = %+v, want none for DKIM-covered header", chg)
			}
			if adds := addedMap(responses); len(adds) != 0 {
				t.Fatalf("result headers added next to DKIM-covered header: %+v", adds)
			}
			if responses[len(responses)-1].cmd != tc.wantResp {
				t.Fatalf("last response = %+v, want %q", responses[len(responses)-1], tc.wantResp)
			}
		})
	}
}

func TestMessageSizeLimitAtBoundary(t *testing.T) {
	var scanned int32
	sock := startTestServer(t, Config{
		MaxMessageBytes: 31, // Content-Type header (26 bytes) + "Hello" (5 bytes)
		Scan: func(context.Context, []byte) verdict.Verdict {
			atomic.AddInt32(&scanned, 1)
			return verdict.New(nil)
		},
	})
	c := newTestClient(t, sock)
	responses := c.message("25", "", []testHeader{{"Content-Type", "text/plain"}}, []byte("Hello"), 1)
	if got := atomic.LoadInt32(&scanned); got != 1 {
		t.Fatalf("scan calls at exact limit = %d, want 1", got)
	}
	if addedMap(responses)[policy.HeaderStatusName] != string(verdict.StatusClean) {
		t.Fatalf("status at exact limit = %q, want clean", addedMap(responses)[policy.HeaderStatusName])
	}
}

func TestReservedHeaderTrackingIsBounded(t *testing.T) {
	var scanned int32
	sock := startTestServer(t, Config{
		MaxMessageBytes: 32,
		Scan: func(context.Context, []byte) verdict.Verdict {
			atomic.AddInt32(&scanned, 1)
			return verdict.New(nil)
		},
	})
	c := newTestClient(t, sock)
	var headers []testHeader
	headers = append(headers, testHeader{"Content-Type", "text/plain"})
	for i := 0; i < maxReservedHeaders+16; i++ {
		headers = append(headers, testHeader{"X-MIMEFence-Status", "forged"})
	}
	responses := c.message("25", "", headers, []byte("Hello"), 1)
	if got := atomic.LoadInt32(&scanned); got != 0 {
		t.Fatalf("scan calls = %d, want 0", got)
	}
	chg := changes(responses)
	if len(chg) != maxReservedHeaders {
		t.Fatalf("reserved header deletes = %d, want bounded %d", len(chg), maxReservedHeaders)
	}
	if len(addedMap(responses)) != 0 {
		t.Fatalf("result headers added after tracking overflow: %+v", addedMap(responses))
	}
	if responses[len(responses)-1].cmd != respContinue {
		t.Fatalf("last response = %+v, want continue", responses[len(responses)-1])
	}
}

func TestConnectionLimitFailOpen(t *testing.T) {
	var scanned int32
	sock := startTestServer(t, Config{
		MaxConnections: 1,
		Scan: func(context.Context, []byte) verdict.Verdict {
			atomic.AddInt32(&scanned, 1)
			return verdict.New(nil)
		},
	})
	c1, err := dialTestClient(t, sock)
	if err != nil {
		t.Fatalf("first connection: %v", err)
	}
	defer c1.conn.Close()

	if c2, err := dialTestClient(t, sock); err == nil {
		c2.conn.Close()
		t.Fatal("second connection was accepted over the limit")
	}

	responses := c1.message("25", "", []testHeader{{"Content-Type", "text/plain"}}, []byte("Hello"), 1)
	if got := atomic.LoadInt32(&scanned); got != 1 {
		t.Fatalf("scan calls = %d, want 1", got)
	}
	if addedMap(responses)[policy.HeaderStatusName] != string(verdict.StatusClean) {
		t.Fatalf("first connection status = %q, want clean", addedMap(responses)[policy.HeaderStatusName])
	}

	// Closing the active connection must free the slot for a new connection.
	c1.conn.Close()
	deadline := time.Now().Add(2 * time.Second)
	var c3 *testClient
	for {
		c3, err = dialTestClient(t, sock)
		if err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("connection slot not released: %v", err)
		}
		time.Sleep(10 * time.Millisecond)
	}
	defer c3.conn.Close()
	responses = c3.message("25", "", []testHeader{{"Content-Type", "text/plain"}}, []byte("Hello again"), 1)
	if addedMap(responses)[policy.HeaderStatusName] != string(verdict.StatusClean) {
		t.Fatalf("new connection status = %q, want clean", addedMap(responses)[policy.HeaderStatusName])
	}
	if got := atomic.LoadInt32(&scanned); got != 2 {
		t.Fatalf("scan calls after reconnect = %d, want 2", got)
	}
}

func TestLimitDefaultsAndValidation(t *testing.T) {
	for _, cfg := range []Config{{MaxMessageBytes: -1}, {MaxConnections: -1}, {ConnectionTimeout: -time.Second}, {UnavailableAction: "defer"}} {
		if _, err := New(cfg); err == nil {
			t.Fatalf("New(%+v) accepted invalid option", cfg)
		}
	}
	srv, err := New(Config{})
	if err != nil {
		t.Fatal(err)
	}
	if srv.cfg.MaxMessageBytes != policy.DefaultMilterMaxMessageBytes || srv.cfg.MaxConnections != policy.DefaultMilterMaxConnections ||
		srv.cfg.ConnectionTimeout != defaultConnectionTimeout || srv.cfg.UnavailableAction != policy.UnavailableContinue {
		t.Fatalf("option defaults = %+v", srv.cfg)
	}
}

func TestConnectionTimeoutClosesIdleClient(t *testing.T) {
	sock := startTestServer(t, Config{
		ConnectionTimeout: 100 * time.Millisecond,
		MaxConnections:    1,
		Scan:              func(context.Context, []byte) verdict.Verdict { return verdict.New(nil) },
	})
	conn, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := conn.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Read(make([]byte, 1)); err == nil {
		t.Fatal("idle connection stayed open past connection_timeout")
	}

	// The timed-out connection must release its slot for a new client.
	c := newTestClient(t, sock)
	responses := c.message("25", "", []testHeader{{"Content-Type", "text/plain"}}, []byte("Hello"), 1)
	if responses[len(responses)-1].cmd != respContinue {
		t.Fatalf("last response = %+v, want continue", responses[len(responses)-1])
	}
}

func TestConnectionTimeoutResetsOnTraffic(t *testing.T) {
	sock := startTestServer(t, Config{
		ConnectionTimeout: 300 * time.Millisecond,
		Scan:              func(context.Context, []byte) verdict.Verdict { return verdict.New(nil) },
	})
	c := newTestClient(t, sock)
	time.Sleep(200 * time.Millisecond)
	c.expectContinue(cmdHelo, append([]byte("helo.test"), 0))
	// Total idle time now exceeds connection_timeout, so the second packet
	// only succeeds if the deadline was refreshed by the first one.
	time.Sleep(200 * time.Millisecond)
	c.expectContinue(cmdHelo, append([]byte("helo.test"), 0))
}
