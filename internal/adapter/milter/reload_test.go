package milter

import (
	"context"
	"net"
	"path/filepath"
	"testing"
	"time"

	"github.com/TouchFlows/mimefence/internal/policy"
	"github.com/TouchFlows/mimefence/internal/verdict"
)

func TestServerUpdateSwapsRuntimeConfig(t *testing.T) {
	srv, err := New(Config{Mode: policy.ModeShadow})
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Update(Config{
		Mode:             policy.ModeEnforce,
		BlockMinSeverity: "high",
		RecipientPolicies: []policy.RecipientRule{
			{Pattern: "@example.com", Mode: policy.ModeEnforce},
		},
		ScanTimeout:       time.Second,
		ReadTimeout:       2 * time.Second,
		WriteTimeout:      3 * time.Second,
		IdleTimeout:       time.Minute,
		MaxMessageBytes:   1024,
		MaxConnections:    2,
		ConnectionTimeout: 5 * time.Second,
		UnavailableAction: policy.UnavailableTempfail,
	}); err != nil {
		t.Fatalf("Update: %v", err)
	}
	rt := srv.runtime()
	if rt.mode != policy.ModeEnforce || rt.blockMinSeverity != "high" || rt.scanTimeout != time.Second ||
		rt.readTimeout != 2*time.Second || rt.writeTimeout != 3*time.Second || rt.idleTimeout != time.Minute ||
		rt.maxMessageBytes != 1024 || rt.maxConnections != 2 || rt.connectionTimeout != 5*time.Second ||
		rt.unavailableAction != policy.UnavailableTempfail || len(rt.recipientPolicies) != 1 {
		t.Fatalf("runtime = %+v", rt)
	}
	if err := srv.Update(Config{Mode: "bogus"}); err == nil {
		t.Fatal("Update accepted invalid mode")
	}
	if srv.runtime().mode != policy.ModeEnforce {
		t.Fatalf("failed Update changed runtime mode to %q", srv.runtime().mode)
	}
	if err := srv.Update(Config{UnavailableAction: "defer"}); err == nil {
		t.Fatal("Update accepted invalid unavailable action")
	}
	if err := srv.Update(Config{ConnectionTimeout: -time.Second}); err == nil {
		t.Fatal("Update accepted negative connection timeout")
	}
}

func TestUpdateTakesEffectForNextMessage(t *testing.T) {
	srv, err := New(Config{
		Mode: policy.ModeShadow,
		Scan: func(context.Context, []byte) verdict.Verdict {
			return verdict.New([]verdict.Finding{{RuleID: "PI-001", Severity: verdict.SeverityHigh}})
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	sock := filepath.Join(t.TempDir(), "mimefence.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ctx, ln) }()
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Error("milter server did not stop")
		}
	})

	c := newTestClient(t, sock)
	r1 := c.message("25", "", []testHeader{{"Content-Type", "text/plain"}}, []byte("Hello"), 1)
	if r1[len(r1)-1].cmd != respContinue {
		t.Fatalf("shadow first message = %q, want continue", r1[len(r1)-1].cmd)
	}
	if err := srv.Update(Config{Mode: policy.ModeEnforce}); err != nil {
		t.Fatal(err)
	}
	r2 := c.message("25", "", []testHeader{{"Content-Type", "text/plain"}}, []byte("Hello"), 1)
	if r2[len(r2)-1].cmd != respReject {
		t.Fatalf("enforce after update = %q, want reject", r2[len(r2)-1].cmd)
	}
}
