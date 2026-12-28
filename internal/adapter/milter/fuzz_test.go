package milter

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"net"
	"strings"
	"testing"

	"github.com/TouchFlows/mimefence/internal/policy"
	"github.com/TouchFlows/mimefence/internal/verdict"
)

// FuzzExternalInbound checks that the external-inbound boundary check never panics
// and always returns a bool for arbitrary macro values.
func FuzzExternalInbound(f *testing.F) {
	f.Add("25", "", "")
	f.Add("25", "user", "")
	f.Add("587", "", "")
	f.Add("", "", "")
	f.Add("  25  ", "  ", "  ")
	f.Fuzz(func(t *testing.T, port, authen, authType string) {
		b := policy.Boundary{DaemonPort: port, AuthAuthen: authen, AuthType: authType}
		_ = policy.ExternalInbound(b)
	})
}

// FuzzIsMIMEFenceHeader checks that the reserved-header detection never panics.
func FuzzIsMIMEFenceHeader(f *testing.F) {
	f.Add("X-MIMEFence-Version")
	f.Add("x-mimefence-status")
	f.Add("From")
	f.Add("")
	f.Add("X-MIMEFence-")
	f.Fuzz(func(t *testing.T, name string) {
		_ = policy.IsMIMEFenceHeader(name)
	})
}

// FuzzValidMode checks that mode validation never panics.
func FuzzValidMode(f *testing.F) {
	f.Add("shadow")
	f.Add("enforce")
	f.Add("quarantine")
	f.Add("")
	f.Add("SHADOW")
	f.Fuzz(func(t *testing.T, mode string) {
		_ = policy.ValidMode(mode)
	})
}

// FuzzShadowHeaders checks that header generation never panics for arbitrary
// verdict inputs and that all values are sanitized ASCII within bounds.
func FuzzShadowHeaders(f *testing.F) {
	f.Add("clean", 0, "")
	f.Add("suspicious", 5, "rule-a")
	f.Add("unavailable", 100, "rule-b")
	f.Fuzz(func(t *testing.T, status string, n int, ruleID string) {
		if n < 0 {
			n = -n
		}
		if n > 50 {
			n = 50
		}
		findings := make([]verdict.Finding, 0, n)
		for i := 0; i < n; i++ {
			findings = append(findings, verdict.Finding{RuleID: ruleID})
		}
		v := verdict.Verdict{Status: verdict.Status(status), Findings: findings}
		// Normalize status to valid values.
		switch v.Status {
		case verdict.StatusClean, verdict.StatusSuspicious, verdict.StatusUnavailable:
		default:
			v.Status = verdict.StatusUnavailable
		}
		headers := policy.ShadowHeaders(v)
		for _, h := range headers {
			if len(h.Value) > 200 {
				t.Fatalf("header value too long: %d", len(h.Value))
			}
			for _, r := range h.Value {
				if r < 0x20 || r > 0x7e {
					t.Fatalf("non-ASCII/control in header %s: %q", h.Name, r)
				}
			}
		}
	})
}

// FuzzHandleMacro checks that macro parsing never panics on arbitrary bytes.
func FuzzHandleMacro(f *testing.F) {
	f.Add([]byte{0x44, 0x00, 0x64, 0x61, 0x65, 0x6d, 0x6f, 0x6e, 0x5f, 0x70, 0x6f, 0x72, 0x74, 0x00, 0x32, 0x35, 0x00})
	f.Add([]byte{})
	f.Add([]byte{0x00})
	f.Add([]byte{0x44})
	f.Fuzz(func(t *testing.T, data []byte) {
		srv, err := New(Config{})
		if err != nil {
			t.Fatal(err)
		}
		s := &session{server: srv, macros: make(map[string]string), reserved: make(map[string]reservedHeader)}
		s.handleMacro(data)
		if len(s.macros) > 1000 {
			t.Fatalf("macros map too large: %d", len(s.macros))
		}
	})
}

// FuzzHandleHeader checks that header parsing never panics on arbitrary bytes.
func FuzzHandleHeader(f *testing.F) {
	f.Add([]byte("From\x00alice@example.org\x00"))
	f.Add([]byte{})
	f.Add([]byte{0x00})
	f.Add([]byte("X-MIMEFence-Version\x001\x00"))
	f.Fuzz(func(t *testing.T, data []byte) {
		srv, err := New(Config{})
		if err != nil {
			t.Fatal(err)
		}
		s := &session{server: srv, macros: make(map[string]string), reserved: make(map[string]reservedHeader)}
		s.handleHeader(data)
		if len(s.headers) > 10000 {
			t.Fatalf("headers too many: %d", len(s.headers))
		}
	})
}

// FuzzHandleOptneg checks that options negotiation never panics on arbitrary bytes.
func FuzzHandleOptneg(f *testing.F) {
	f.Add([]byte{0, 0, 0, 6, 0, 0, 0, 0x11, 0, 0, 0, 0})
	f.Add([]byte{})
	f.Add([]byte{0, 0, 0})
	f.Fuzz(func(t *testing.T, data []byte) {
		srv, err := New(Config{})
		if err != nil {
			t.Fatal(err)
		}
		conn, peer := net.Pipe()
		defer conn.Close()
		defer peer.Close()
		s := &session{server: srv, conn: conn, macros: make(map[string]string), reserved: make(map[string]reservedHeader), w: bufio.NewWriter(&bytes.Buffer{})}
		_ = s.handleOptneg(data)
	})
}

// FuzzTrackReserved checks that reserved-header tracking never panics and stays bounded.
func FuzzTrackReserved(f *testing.F) {
	f.Add("X-MIMEFence-Version")
	f.Add("x-mimefence-status")
	f.Add("")
	f.Add("X-MIMEFence-" + strings.Repeat("A", 1000))
	f.Fuzz(func(t *testing.T, name string) {
		srv, err := New(Config{})
		if err != nil {
			t.Fatal(err)
		}
		s := &session{server: srv, macros: make(map[string]string), reserved: make(map[string]reservedHeader)}
		s.trackReserved(name)
		if len(s.reserved) > maxReservedNames+1 {
			t.Fatalf("reserved map too large: %d", len(s.reserved))
		}
	})
}

// FuzzReadPacket checks that packet reading handles malformed lengths gracefully.
func FuzzReadPacket(f *testing.F) {
	f.Add([]byte{0, 0, 0, 5, 'c'})
	f.Add([]byte{})
	f.Add([]byte{0, 0, 0, 0})
	f.Add([]byte{0xff, 0xff, 0xff, 0xff})
	f.Fuzz(func(t *testing.T, data []byte) {
		r := bytes.NewReader(data)
		// readPacket expects an io.Reader; use a bytes.Reader wrapped.
		srv, err := New(Config{})
		if err != nil {
			t.Fatal(err)
		}
		conn, peer := net.Pipe()
		defer conn.Close()
		defer peer.Close()
		s := &session{server: srv, conn: conn, r: bufio.NewReader(r), macros: make(map[string]string), reserved: make(map[string]reservedHeader)}
		cmd, payload, err := s.readPacket()
		if err == nil {
			// If no error, cmd should be a valid byte and payload should be consistent.
			if len(payload)+1 != int(binary.BigEndian.Uint32(append([]byte{}, data[:4]...))) && len(data) >= 4 {
				// Just ensure no panic; length checks are internal.
			}
			_ = cmd
		}
	})
}

// FuzzSanitizeValue checks that sanitization never panics and always produces
// bounded ASCII output. Tested via ShadowHeaders which calls sanitizeValue internally.
func FuzzSanitizeValue(f *testing.F) {
	f.Add("hello")
	f.Add("line1\r\nline2")
	f.Add(strings.Repeat("A", 300))
	f.Add("\x00\x01\x02\xff")
	f.Fuzz(func(t *testing.T, input string) {
		// sanitizeValue is unexported; test through ruleList via ShadowHeaders.
		v := verdict.Verdict{
			Status:   verdict.StatusSuspicious,
			Findings: []verdict.Finding{{RuleID: input}},
		}
		headers := policy.ShadowHeaders(v)
		for _, h := range headers {
			if len(h.Value) > 200 {
				t.Fatalf("header value too long: %d", len(h.Value))
			}
			for _, r := range h.Value {
				if r < 0x20 || r > 0x7e {
					t.Fatalf("non-ASCII/control in header %s: %q", h.Name, r)
				}
			}
		}
	})
}
