//go:build linux && with_kcp_over_tcp

package faketcp

import (
	"context"
	"testing"
	"time"

	"github.com/sagernet/sing-box/protocol/kcpovertcp/internal/packet"
	"github.com/sagernet/sing-box/protocol/kcpovertcp/internal/rawlink"
)

// TestServerEmitsRSTOnSessionTimeout verifies that a session evicted by the
// idle GC tears down the flow with a RST|ACK instead of silently vanishing,
// so middleboxes and the peer stop treating the 4-tuple as open.
func TestServerEmitsRSTOnSessionTimeout(t *testing.T) {
	cliLink, srvLink := rawlink.NewMockPair()
	defer cliLink.Close()
	defer srvLink.Close()
	cliEnv, srvEnv := testEnvs()

	rstCh := make(chan packet.ParsedFrame, 8)
	srvLink.SetOnWrite(func(raw []byte) {
		var parsed packet.ParsedFrame
		if err := packet.ParseFrame(raw, true, &parsed); err != nil {
			return
		}
		if parsed.Flags&packet.FlagRST == 0 {
			return
		}
		select {
		case rstCh <- parsed:
		default:
		}
	})

	srv, err := ListenServer(srvLink, ServerConfig{
		Env: srvEnv, ListenPort: 443, PSK: []byte("psk"), VerifyChecksum: true,
		PendingTimeout: 100 * time.Millisecond,
		SessionTimeout: 80 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("ListenServer: %v", err)
	}
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	// Keepalive is parked far out so only the server-side GC ends the session.
	cli, err := DialClient(ctx, cliLink, ClientConfig{
		Env: cliEnv, ServerIP: srvEnv.LocalIP, ServerPort: 443, PSK: []byte("psk"), VerifyChecksum: true,
		KeepaliveInterval: 10 * time.Second,
	})
	if err != nil {
		t.Fatalf("DialClient: %v", err)
	}
	defer cli.Close()

	key := cli.LocalAddr().(*PeerAddr).Key()

	select {
	case got := <-rstCh:
		if got.Flags != packet.FlagRST|packet.FlagACK {
			t.Fatalf("RST flags = 0x%x, want 0x%x", got.Flags, packet.FlagRST|packet.FlagACK)
		}
		if got.SrcIP != srvEnv.LocalIP || got.SrcPort != 443 {
			t.Fatalf("RST source = %v:%d, want %v:443", got.SrcIP, got.SrcPort, srvEnv.LocalIP)
		}
		if got.DstIP != key.IP || got.DstPort != key.Port {
			t.Fatalf("RST destination = %v:%d, want %v:%d", got.DstIP, got.DstPort, key.IP, key.Port)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("server emitted no RST after session timeout")
	}
	if n := srv.ActiveCount(); n != 0 {
		t.Fatalf("ActiveCount = %d, want 0 after session timeout", n)
	}
}

// TestClientDetectsSilentDeath verifies that a client which stops hearing from
// the server fails its own connection well before smux keepalive expiry, so the
// tunnel pool redials instead of stalling on a half-open flow.
func TestClientDetectsSilentDeath(t *testing.T) {
	cliLink, srvLink := rawlink.NewMockPair()
	defer cliLink.Close()
	defer srvLink.Close()
	cliEnv, srvEnv := testEnvs()

	srv, err := ListenServer(srvLink, ServerConfig{
		Env: srvEnv, ListenPort: 443, PSK: []byte("psk"), VerifyChecksum: true,
	})
	if err != nil {
		t.Fatalf("ListenServer: %v", err)
	}
	defer srv.Close()

	closedCh := make(chan error, 1)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	cli, err := DialClient(ctx, cliLink, ClientConfig{
		Env: cliEnv, ServerIP: srvEnv.LocalIP, ServerPort: 443, PSK: []byte("psk"), VerifyChecksum: true,
		KeepaliveInterval: 50 * time.Millisecond,
		Hooks: Hooks{
			OnClose: func(err error) {
				select {
				case closedCh <- err:
				default:
				}
			},
		},
	})
	if err != nil {
		t.Fatalf("DialClient: %v", err)
	}
	defer cli.Close()

	// Emulate a server that dies without a RST: every server-to-client frame is
	// dropped, so the client observes pure silence after the handshake.
	srvLink.SetDropFunc(func([]byte) bool { return true })

	select {
	case <-cli.Done():
	case <-time.After(time.Second):
		t.Fatal("client did not detect silent server death within 1s")
	}
	select {
	case <-closedCh:
	case <-time.After(time.Second):
		t.Fatal("OnClose hook did not fire on silent death")
	}
}

// TestUnauthenticatedPureACKDoesNotExtendSessionTimeout verifies M4: pure ACK
// frames without AEAD payload must not refresh server session lastSeen.
func TestUnauthenticatedPureACKDoesNotExtendSessionTimeout(t *testing.T) {
	cliLink, srvLink := rawlink.NewMockPair()
	defer cliLink.Close()
	defer srvLink.Close()
	cliEnv, srvEnv := testEnvs()

	srv, err := ListenServer(srvLink, ServerConfig{
		Env: srvEnv, ListenPort: 443, PSK: []byte("psk"), VerifyChecksum: true,
		PendingTimeout: 100 * time.Millisecond,
		SessionTimeout: 100 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("ListenServer: %v", err)
	}
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	cli, err := DialClient(ctx, cliLink, ClientConfig{
		Env: cliEnv, ServerIP: srvEnv.LocalIP, ServerPort: 443, PSK: []byte("psk"), VerifyChecksum: true,
		KeepaliveInterval: 10 * time.Second,
	})
	if err != nil {
		t.Fatalf("DialClient: %v", err)
	}
	defer cli.Close()

	// Continuously inject pure ACK frames every 15ms; session must still expire.
	stopAck := make(chan struct{})
	defer close(stopAck)
	go func() {
		var frame [128]byte
		ticker := time.NewTicker(15 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-stopAck:
				return
			case <-ticker.C:
				n := cli.tpl.BuildACK(frame[:], 1, 1, 1)
				_ = cliLink.WritePacketData(frame[:n])
			}
		}
	}()

	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if srv.ActiveCount() == 0 {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("session stayed alive (ActiveCount=%d) due to unauthenticated pure ACKs", srv.ActiveCount())
}
