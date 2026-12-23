//go:build linux && (with_kcp_over_tcp || with_udpx)

// Adapted from filefox/kcp-over-tcp v1.0.0 (AGPL-3.0), 2026-12-16. Local imports and build constraints.
package faketcp

import (
	"bytes"
	"context"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/protocol/internal/crypto"
	"github.com/sagernet/sing-box/protocol/internal/packet"
	"github.com/sagernet/sing-box/protocol/internal/rawlink"
)

func testEnvs() (cliEnv, srvEnv rawlink.NetEnv) {
	cliEnv = rawlink.NetEnv{
		InterfaceName: "eth0",
		LocalIP:       netip.MustParseAddr("192.168.100.10"),
		LocalMAC:      [6]byte{0x02, 0x11, 0x22, 0x33, 0x44, 0x55},
		GatewayIP:     netip.MustParseAddr("192.168.100.1"),
		GatewayMAC:    [6]byte{0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee},
	}
	srvEnv = rawlink.NetEnv{
		InterfaceName: "eth0",
		LocalIP:       netip.MustParseAddr("203.0.113.10"),
		LocalMAC:      [6]byte{0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee},
	}
	return cliEnv, srvEnv
}

func TestClientServerHandshakeAndBidirectionalData(t *testing.T) {
	cliLink, srvLink := rawlink.NewMockPair()
	defer cliLink.Close()
	defer srvLink.Close()
	cliEnv, srvEnv := testEnvs()

	srv, err := ListenServer(srvLink, ServerConfig{
		Env:            srvEnv,
		ListenPort:     443,
		PSK:            []byte("test-psk"),
		Cipher:         "aes-256-gcm",
		VerifyChecksum: true,
	})
	if err != nil {
		t.Fatalf("ListenServer: %v", err)
	}
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	cli, err := DialClient(ctx, cliLink, ClientConfig{
		Env:            cliEnv,
		ServerIP:       srvEnv.LocalIP,
		ServerPort:     443,
		PSK:            []byte("test-psk"),
		Cipher:         "aes-256-gcm",
		VerifyChecksum: true,
	})
	if err != nil {
		t.Fatalf("DialClient: %v", err)
	}
	defer cli.Close()

	// Verify server learned client's source MAC from SYN frame.
	mac, ok := srv.PeerMAC(cli.LocalAddr().(*PeerAddr).Key())
	if !ok || mac != cliEnv.LocalMAC {
		t.Fatalf("server learned MAC = (%x, %v), want (%x, true)", mac, ok, cliEnv.LocalMAC)
	}

	// Bidirectional 1350B transfer
	payload := bytes.Repeat([]byte{0x5A}, 1350)
	if _, err := cli.WriteTo(payload, cli.RemoteAddr()); err != nil {
		t.Fatalf("cli.WriteTo: %v", err)
	}

	buf := make([]byte, 1600)
	n, from, err := srv.ReadFrom(buf)
	if err != nil {
		t.Fatalf("srv.ReadFrom: %v", err)
	}
	if !bytes.Equal(buf[:n], payload) {
		t.Fatalf("server got mismatched payload len=%d", n)
	}

	reply := bytes.Repeat([]byte{0xA5}, 1350)
	if _, err := srv.WriteTo(reply, from); err != nil {
		t.Fatalf("srv.WriteTo: %v", err)
	}
	n, _, err = cli.ReadFrom(buf)
	if err != nil {
		t.Fatalf("cli.ReadFrom: %v", err)
	}
	if !bytes.Equal(buf[:n], reply) {
		t.Fatalf("client got mismatched reply len=%d", n)
	}
}

func TestOutOfOrderAndLossDeliveredWithoutRetransmit(t *testing.T) {
	cliLink, srvLink := rawlink.NewMockPair()
	defer cliLink.Close()
	defer srvLink.Close()
	cliEnv, srvEnv := testEnvs()

	srv, _ := ListenServer(srvLink, ServerConfig{
		Env: srvEnv, ListenPort: 443, PSK: []byte("psk"), VerifyChecksum: true,
	})
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	cli, err := DialClient(ctx, cliLink, ClientConfig{
		Env: cliEnv, ServerIP: srvEnv.LocalIP, ServerPort: 443, PSK: []byte("psk"), VerifyChecksum: true,
	})
	if err != nil {
		t.Fatalf("DialClient: %v", err)
	}
	defer cli.Close()

	// Drop 1st data packet, reorder next 2 packets.
	var dataSeq atomic.Int32
	cliLink.SetDropFunc(func(raw []byte) bool {
		var pf packet.ParsedFrame
		if packet.ParseFrame(raw, false, &pf) == nil && len(pf.Payload) > 0 && pf.Payload[0] == crypto.FrameData {
			return dataSeq.Add(1) == 1
		}
		return false
	})
	cliLink.SetReorder(2)

	_, _ = cli.WriteTo([]byte("pkt-1-dropped"), cli.RemoteAddr())
	_, _ = cli.WriteTo([]byte("pkt-2"), cli.RemoteAddr())
	_, _ = cli.WriteTo([]byte("pkt-3"), cli.RemoteAddr())

	buf := make([]byte, 1600)
	_ = srv.SetReadDeadline(time.Now().Add(time.Second))
	n1, _, err := srv.ReadFrom(buf)
	if err != nil {
		t.Fatalf("ReadFrom 1: %v", err)
	}
	got1 := string(buf[:n1])
	n2, _, err := srv.ReadFrom(buf)
	if err != nil {
		t.Fatalf("ReadFrom 2: %v", err)
	}
	got2 := string(buf[:n2])
	if got1 != "pkt-3" || got2 != "pkt-2" {
		t.Fatalf("got (%q, %q), want (pkt-3, pkt-2) without HoL blocking", got1, got2)
	}
}

func TestServerDropsReplayedClientAuth(t *testing.T) {
	cliLink, srvLink := rawlink.NewMockPair()
	defer cliLink.Close()
	defer srvLink.Close()
	cliEnv, srvEnv := testEnvs()

	var authDrops atomic.Int32
	srv, _ := ListenServer(srvLink, ServerConfig{
		Env: srvEnv, ListenPort: 443, PSK: []byte("psk"), VerifyChecksum: true,
		Hooks: Hooks{OnAuthDrop: func() { authDrops.Add(1) }},
	})
	defer srv.Close()

	var capturedAuth []byte
	var mu sync.Mutex
	cliLink.SetOnWrite(func(raw []byte) {
		var pf packet.ParsedFrame
		if packet.ParseFrame(raw, false, &pf) == nil && len(pf.Payload) == crypto.AuthFrameLen && pf.Payload[0] == crypto.FrameClientAuth {
			mu.Lock()
			capturedAuth = append([]byte(nil), pf.Payload...)
			mu.Unlock()
		}
	})

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	cli, err := DialClient(ctx, cliLink, ClientConfig{
		Env: cliEnv, ServerIP: srvEnv.LocalIP, ServerPort: 443, PSK: []byte("psk"), VerifyChecksum: true,
	})
	if err != nil {
		t.Fatalf("DialClient: %v", err)
	}
	defer cli.Close()

	mu.Lock()
	replayed := append([]byte(nil), capturedAuth...)
	mu.Unlock()
	if len(replayed) != crypto.AuthFrameLen {
		t.Fatalf("failed to capture ClientAuth")
	}

	// Open a fresh SYN from a different port (server picks a different ISN_s) and inject captured ClientAuth.
	attackerPort := uint16(54321)
	tpl := packet.NewHeaderTemplate(net.HardwareAddr(cliEnv.LocalMAC[:]), net.HardwareAddr(srvEnv.LocalMAC[:]), cliEnv.LocalIP, srvEnv.LocalIP, attackerPort, 443)
	var frame [packet.MaxFrameSize]byte
	synLen := tpl.BuildSYN(frame[:], 9999, 1)
	srvLink.Inject(frame[:synLen])
	time.Sleep(30 * time.Millisecond)

	copy(frame[packet.FixedHeaderLen:], replayed)
	n, _ := tpl.BuildDataFrame(frame[:], len(replayed), 10000, 1, 2)
	srvLink.Inject(frame[:n])
	time.Sleep(50 * time.Millisecond)

	if srv.ActiveCount() != 1 {
		t.Fatalf("ActiveCount = %d, want 1 (replayed ClientAuth must not promote session)", srv.ActiveCount())
	}
	if authDrops.Load() == 0 {
		t.Errorf("expected OnAuthDrop to be incremented")
	}
}

func TestIdleClientNotEvictedAfterPendingTimeout(t *testing.T) {
	cliLink, srvLink := rawlink.NewMockPair()
	defer cliLink.Close()
	defer srvLink.Close()
	cliEnv, srvEnv := testEnvs()

	srv, _ := ListenServer(srvLink, ServerConfig{
		Env: srvEnv, ListenPort: 443, PSK: []byte("psk"), VerifyChecksum: true,
		PendingTimeout: 100 * time.Millisecond,
		SessionTimeout: 2 * time.Second,
	})
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	cli, err := DialClient(ctx, cliLink, ClientConfig{
		Env: cliEnv, ServerIP: srvEnv.LocalIP, ServerPort: 443, PSK: []byte("psk"), VerifyChecksum: true,
	})
	if err != nil {
		t.Fatalf("DialClient: %v", err)
	}
	defer cli.Close()

	// Stay idle past PendingTimeout
	time.Sleep(250 * time.Millisecond)
	if _, err := cli.WriteTo([]byte("after-pending"), cli.RemoteAddr()); err != nil {
		t.Fatalf("WriteTo: %v", err)
	}
	buf := make([]byte, 1600)
	_ = srv.SetReadDeadline(time.Now().Add(time.Second))
	n, _, err := srv.ReadFrom(buf)
	if err != nil || string(buf[:n]) != "after-pending" {
		t.Fatalf("got (%q, %v), want (after-pending, nil)", buf[:n], err)
	}
}

func TestHandshakeLossRetryAndPendingLimit(t *testing.T) {
	cliLink, srvLink := rawlink.NewMockPair()
	defer cliLink.Close()
	defer srvLink.Close()
	cliEnv, srvEnv := testEnvs()

	srv, _ := ListenServer(srvLink, ServerConfig{
		Env: srvEnv, ListenPort: 443, PSK: []byte("psk"), VerifyChecksum: true,
		PendingLimit: 4, PendingTimeout: 5 * time.Second,
	})
	defer srv.Close()

	// 1. Drop first ClientAuth -> client retries -> handshake succeeds
	var authSent atomic.Int32
	cliLink.SetDropFunc(func(raw []byte) bool {
		var pf packet.ParsedFrame
		if packet.ParseFrame(raw, false, &pf) == nil && len(pf.Payload) == crypto.AuthFrameLen && pf.Payload[0] == crypto.FrameClientAuth {
			return authSent.Add(1) == 1
		}
		return false
	})

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	cli, err := DialClient(ctx, cliLink, ClientConfig{
		Env: cliEnv, ServerIP: srvEnv.LocalIP, ServerPort: 443, PSK: []byte("psk"), VerifyChecksum: true,
	})
	if err != nil {
		t.Fatalf("DialClient with 1st ClientAuth drop failed: %v", err)
	}
	defer cli.Close()
	if authSent.Load() < 2 {
		t.Errorf("expected ClientAuth retry, sent=%d", authSent.Load())
	}

	// 2. Flood 10 SYN packets from distinct ports -> pending count must stay <= 4
	var frame [packet.MaxFrameSize]byte
	for p := uint16(40000); p < 40010; p++ {
		tpl := packet.NewHeaderTemplate(net.HardwareAddr(cliEnv.LocalMAC[:]), net.HardwareAddr(srvEnv.LocalMAC[:]), cliEnv.LocalIP, srvEnv.LocalIP, p, 443)
		n := tpl.BuildSYN(frame[:], uint32(p), p)
		srvLink.Inject(frame[:n])
	}
	time.Sleep(50 * time.Millisecond)
	if cnt := srv.PendingCount(); cnt > 4 {
		t.Fatalf("PendingCount = %d, want <= 4", cnt)
	}
}

func TestSeqWrapAroundAndRSTValidation(t *testing.T) {
	cliLink, srvLink := rawlink.NewMockPair()
	defer cliLink.Close()
	defer srvLink.Close()
	cliEnv, srvEnv := testEnvs()

	initC := uint32(0xFFFFFFE0)
	initS := uint32(0xFFFFFFE0)

	srv, _ := ListenServer(srvLink, ServerConfig{
		Env: srvEnv, ListenPort: 443, PSK: []byte("psk"), VerifyChecksum: true,
		InitialSeq: &initS,
	})
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	cli, err := DialClient(ctx, cliLink, ClientConfig{
		Env: cliEnv, ServerIP: srvEnv.LocalIP, ServerPort: 443, PSK: []byte("psk"), VerifyChecksum: true,
		InitialSeq: &initC,
	})
	if err != nil {
		t.Fatalf("DialClient: %v", err)
	}
	defer cli.Close()

	// 1. Exchange 500B packets crossing 0xFFFFFFFF -> 0x00000000
	msg := bytes.Repeat([]byte{0x42}, 500)
	if _, err := cli.WriteTo(msg, cli.RemoteAddr()); err != nil {
		t.Fatalf("cli.WriteTo: %v", err)
	}
	buf := make([]byte, 1600)
	n, from, err := srv.ReadFrom(buf)
	if err != nil || n != 500 {
		t.Fatalf("srv.ReadFrom: n=%d err=%v", n, err)
	}
	if _, err := srv.WriteTo(msg, from); err != nil {
		t.Fatalf("srv.WriteTo: %v", err)
	}
	n, _, err = cli.ReadFrom(buf)
	if err != nil || n != 500 {
		t.Fatalf("cli.ReadFrom: n=%d err=%v", n, err)
	}

	// 2. Inject out-of-window RST -> must be ignored
	cli.stateMu.Lock()
	curRcvNxt := cli.rcvNxt
	cli.stateMu.Unlock()

	srvTpl := packet.NewHeaderTemplate(net.HardwareAddr(srvEnv.LocalMAC[:]), net.HardwareAddr(cliEnv.LocalMAC[:]), srvEnv.LocalIP, cliEnv.LocalIP, 443, cli.localPort)
	var rstFrame [packet.MaxFrameSize]byte
	// seq far outside window (rcvNxt + DefaultWindowSize + 1000)
	badSeq := curRcvNxt + packet.DefaultWindowSize + 1000
	rn := srvTpl.BuildRST(rstFrame[:], badSeq, 0, 99)
	cliLink.Inject(rstFrame[:rn])
	time.Sleep(30 * time.Millisecond)

	select {
	case <-cli.Done():
		t.Fatalf("out-of-window RST must be ignored")
	default:
	}

	// Verify traffic still flows after ignored RST
	if _, err := cli.WriteTo([]byte("still-alive"), cli.RemoteAddr()); err != nil {
		t.Fatalf("WriteTo after spoofed RST: %v", err)
	}
	n, _, err = srv.ReadFrom(buf)
	if err != nil || string(buf[:n]) != "still-alive" {
		t.Fatalf("expected still-alive, got (%q, %v)", buf[:n], err)
	}

	// 3. Inject valid in-window RST (seq == rcvNxt) -> closes Done() and ReadFrom errors
	rn = srvTpl.BuildRST(rstFrame[:], curRcvNxt, 0, 100)
	cliLink.Inject(rstFrame[:rn])

	select {
	case <-cli.Done():
	case <-time.After(time.Second):
		t.Fatalf("valid in-window RST did not close ClientConn.Done()")
	}
	if _, _, err := cli.ReadFrom(buf); err == nil {
		t.Errorf("expected ReadFrom error after valid RST")
	}
}

func TestServerIdleSessionGC(t *testing.T) {
	cliLink, srvLink := rawlink.NewMockPair()
	defer cliLink.Close()
	defer srvLink.Close()
	cliEnv, srvEnv := testEnvs()

	srv, _ := ListenServer(srvLink, ServerConfig{
		Env: srvEnv, ListenPort: 443, PSK: []byte("psk"), VerifyChecksum: true,
		PendingTimeout: 50 * time.Millisecond,
		SessionTimeout: 150 * time.Millisecond,
	})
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

	if srv.ActiveCount() != 1 {
		t.Fatalf("ActiveCount = %d, want 1", srv.ActiveCount())
	}
	time.Sleep(300 * time.Millisecond)
	if srv.ActiveCount() != 0 {
		t.Fatalf("ActiveCount after idle GC = %d, want 0", srv.ActiveCount())
	}
}

func TestClientMuxMultiConn(t *testing.T) {
	cliLink, srvLink := rawlink.NewMockPair()
	defer cliLink.Close()
	defer srvLink.Close()
	cliEnv, srvEnv := testEnvs()

	srv, _ := ListenServer(srvLink, ServerConfig{
		Env: srvEnv, ListenPort: 443, PSK: []byte("psk"), VerifyChecksum: true,
	})
	defer srv.Close()

	mux := NewClientMux(cliLink, true)
	defer mux.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	c1, err := DialClientOnMux(ctx, mux, ClientConfig{
		Env: cliEnv, ServerIP: srvEnv.LocalIP, ServerPort: 443, PSK: []byte("psk"), VerifyChecksum: true,
	})
	if err != nil {
		t.Fatalf("DialClientOnMux c1: %v", err)
	}
	defer c1.Close()

	c2, err := DialClientOnMux(ctx, mux, ClientConfig{
		Env: cliEnv, ServerIP: srvEnv.LocalIP, ServerPort: 443, PSK: []byte("psk"), VerifyChecksum: true,
	})
	if err != nil {
		t.Fatalf("DialClientOnMux c2: %v", err)
	}
	defer c2.Close()

	if srv.ActiveCount() != 2 {
		t.Fatalf("ActiveCount = %d, want 2", srv.ActiveCount())
	}

	_, _ = c1.WriteTo([]byte("from-c1"), c1.RemoteAddr())
	_, _ = c2.WriteTo([]byte("from-c2"), c2.RemoteAddr())

	buf := make([]byte, 1600)
	got := map[string]bool{}
	for i := range 2 {
		n, from, err := srv.ReadFrom(buf)
		if err != nil {
			t.Fatalf("srv.ReadFrom %d: %v", i, err)
		}
		got[string(buf[:n])] = true
		_, _ = srv.WriteTo([]byte("ack-"+string(buf[:n])), from)
	}
	if !got["from-c1"] || !got["from-c2"] {
		t.Fatalf("unexpected received map: %v", got)
	}

	n1, _, err := c1.ReadFrom(buf)
	if err != nil || string(buf[:n1]) != "ack-from-c1" {
		t.Fatalf("c1 got (%q, %v)", buf[:n1], err)
	}
	n2, _, err := c2.ReadFrom(buf)
	if err != nil || string(buf[:n2]) != "ack-from-c2" {
		t.Fatalf("c2 got (%q, %v)", buf[:n2], err)
	}
}

func TestTLSCamouflageHandshakeDataAndSNIEnforcement(t *testing.T) {
	cliLink, srvLink := rawlink.NewMockPair()
	defer cliLink.Close()
	defer srvLink.Close()
	cliEnv, srvEnv := testEnvs()

	srv, err := ListenServer(srvLink, ServerConfig{
		Env:        srvEnv,
		ListenPort: 443,
		PSK:        []byte("tls-faketcp-psk"),
		Cipher:     "aes-256-gcm",
		TLS: crypto.TLSOptions{
			Enabled:     true,
			ServerNames: []string{"www.microsoft.com"},
		},
		VerifyChecksum: true,
	})
	if err != nil {
		t.Fatalf("ListenServer: %v", err)
	}
	defer srv.Close()

	// Inspect wire TCP payloads leaving the client to assert valid TLS 1.3 record types.
	// Note: Chrome 155 ClientHello (~1955B) spans 2 TCP segments, so continuation segments
	// (with FlagPSH set on the tail after a 1360B FlagACK-only head) are expected.
	var sawClientHello, sawAppData atomic.Int32
	cliLink.SetOnWrite(func(raw []byte) {
		var pf packet.ParsedFrame
		if packet.ParseFrame(raw, false, &pf) == nil && len(pf.Payload) > 5 {
			switch pf.Payload[0] {
			case crypto.TLSRecordHandshake:
				sawClientHello.Add(1)
			case crypto.TLSRecordAppData:
				sawAppData.Add(1)
			}
		}
	})

	mux := NewClientMux(cliLink, true)
	defer mux.Close()

	// 1. Client with disallowed SNI times out (silently dropped by server)
	badCtx, badCancel := context.WithTimeout(context.Background(), 350*time.Millisecond)
	defer badCancel()
	if _, err := DialClientOnMux(badCtx, mux, ClientConfig{
		Env:        cliEnv,
		ServerIP:   srvEnv.LocalIP,
		ServerPort: 443,
		PSK:        []byte("tls-faketcp-psk"),
		Cipher:     "aes-256-gcm",
		TLS: crypto.TLSOptions{
			Enabled:     true,
			SNI:         "evil.example.com",
			Fingerprint: "firefox",
		},
		VerifyChecksum:   true,
		HandshakeTimeout: 350 * time.Millisecond,
	}); err == nil {
		t.Fatalf("expected DialClient with disallowed SNI to fail")
	}

	// 2. Client with allowed SNI succeeds and transfers 1350B bidirectionally inside TLS AppData records
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	cli, err := DialClientOnMux(ctx, mux, ClientConfig{
		Env:        cliEnv,
		ServerIP:   srvEnv.LocalIP,
		ServerPort: 443,
		PSK:        []byte("tls-faketcp-psk"),
		Cipher:     "aes-256-gcm",
		TLS: crypto.TLSOptions{
			Enabled:     true,
			SNI:         "www.microsoft.com",
			ALPN:        []string{"h2", "http/1.1"},
			Fingerprint: "chrome",
		},
		VerifyChecksum: true,
	})
	if err != nil {
		t.Fatalf("DialClientOnMux(TLS): %v", err)
	}
	defer cli.Close()

	payload := bytes.Repeat([]byte{0x7C}, 1350)
	if _, err := cli.WriteTo(payload, cli.RemoteAddr()); err != nil {
		t.Fatalf("cli.WriteTo: %v", err)
	}
	buf := make([]byte, 1600)
	n, from, err := srv.ReadFrom(buf)
	if err != nil || !bytes.Equal(buf[:n], payload) {
		t.Fatalf("srv.ReadFrom mismatch: n=%d err=%v", n, err)
	}
	reply := bytes.Repeat([]byte{0xC7}, 1350)
	if _, err := srv.WriteTo(reply, from); err != nil {
		t.Fatalf("srv.WriteTo: %v", err)
	}
	n, _, err = cli.ReadFrom(buf)
	if err != nil || !bytes.Equal(buf[:n], reply) {
		t.Fatalf("cli.ReadFrom mismatch: n=%d err=%v", n, err)
	}

	if sawClientHello.Load() == 0 || sawAppData.Load() == 0 {
		t.Errorf("expected ClientHello (%d) and TLS AppData (%d) frames on wire", sawClientHello.Load(), sawAppData.Load())
	}
}

func TestClientServerIPv6AndDualStack(t *testing.T) {
	cliLink, srvLink := rawlink.NewMockPair()
	defer cliLink.Close()
	defer srvLink.Close()

	cliEnv := rawlink.NetEnv{
		InterfaceName: "eth0",
		LocalIP:       netip.MustParseAddr("2001:db8::10"),
		LocalMAC:      [6]byte{0x02, 0x11, 0x22, 0x33, 0x44, 0x55},
		GatewayIP:     netip.MustParseAddr("fe80::1"),
		GatewayMAC:    [6]byte{0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee},
	}
	srvEnv := rawlink.NetEnv{
		InterfaceName: "eth0",
		LocalIP:       netip.IPv6Unspecified(),
		LocalMAC:      [6]byte{0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee},
	}
	serverV6 := netip.MustParseAddr("2001:db8::1")

	srv, err := ListenServer(srvLink, ServerConfig{
		Env:            srvEnv,
		ListenPort:     443,
		DualStack:      true,
		PSK:            []byte("test-psk-ipv6"),
		Cipher:         "chacha20-poly1305",
		TLS:            crypto.TLSOptions{Enabled: true, ServerNames: []string{"www.microsoft.com"}},
		VerifyChecksum: true,
	})
	if err != nil {
		t.Fatalf("ListenServer: %v", err)
	}
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	cli, err := DialClient(ctx, cliLink, ClientConfig{
		Env:            cliEnv,
		ServerIP:       serverV6,
		ServerPort:     443,
		PSK:            []byte("test-psk-ipv6"),
		Cipher:         "chacha20-poly1305",
		TLS:            crypto.TLSOptions{Enabled: true, SNI: "www.microsoft.com"},
		VerifyChecksum: true,
	})
	if err != nil {
		t.Fatalf("DialClient IPv6: %v", err)
	}
	defer cli.Close()

	payload := bytes.Repeat([]byte{0x6A}, 1350)
	if _, err := cli.WriteTo(payload, cli.RemoteAddr()); err != nil {
		t.Fatalf("cli.WriteTo: %v", err)
	}
	buf := make([]byte, 1600)
	n, from, err := srv.ReadFrom(buf)
	if err != nil || !bytes.Equal(buf[:n], payload) {
		t.Fatalf("srv.ReadFrom IPv6: n=%d err=%v", n, err)
	}
	reply := bytes.Repeat([]byte{0xA6}, 1350)
	if _, err := srv.WriteTo(reply, from); err != nil {
		t.Fatalf("srv.WriteTo IPv6: %v", err)
	}
	n, _, err = cli.ReadFrom(buf)
	if err != nil || !bytes.Equal(buf[:n], reply) {
		t.Fatalf("cli.ReadFrom IPv6: n=%d err=%v", n, err)
	}
}

func TestChrome155MultiSegmentOutOfOrderAuth(t *testing.T) {
	cliLink, srvLink := rawlink.NewMockPair()
	defer cliLink.Close()
	defer srvLink.Close()
	cliEnv, srvEnv := testEnvs()
	psk := []byte("chrome155-ooo-psk")

	srv, err := ListenServer(srvLink, ServerConfig{
		Env:            srvEnv,
		ListenPort:     443,
		PSK:            psk,
		Cipher:         "aes-256-gcm",
		TLS:            crypto.TLSOptions{Enabled: true, ServerNames: []string{"www.microsoft.com"}},
		VerifyChecksum: true,
	})
	if err != nil {
		t.Fatalf("ListenServer: %v", err)
	}
	defer srv.Close()

	tpl := packet.NewHeaderTemplate(cliEnv.LocalMAC[:], srvEnv.LocalMAC[:], cliEnv.LocalIP, srvEnv.LocalIP, 54399, 443)
	var buf [packet.MaxFrameSize]byte
	synN := tpl.BuildSYN(buf[:], 7000, 1)
	_ = cliLink.WritePacketData(buf[:synN])

	var parsed packet.ParsedFrame
	var srvISN uint32
	for {
		raw, err := cliLink.ZeroCopyReadPacketData()
		if err != nil {
			t.Fatalf("read SYN-ACK: %v", err)
		}
		if packet.ParseFrame(raw, true, &parsed) == nil && (parsed.Flags&(packet.FlagSYN|packet.FlagACK)) == (packet.FlagSYN|packet.FlagACK) {
			srvISN = parsed.Seq
			break
		}
	}

	cliHS, chBytes, err := crypto.NewTLSClientHandshake(psk, 7000, srvISN, crypto.TLSOptions{
		Enabled:     true,
		SNI:         "www.microsoft.com",
		ALPN:        []string{"h2", "http/1.1"},
		Fingerprint: "chrome",
	})
	if err != nil {
		t.Fatalf("NewTLSClientHandshake: %v", err)
	}
	if len(chBytes) <= 1360 {
		t.Fatalf("expected multi-segment Chrome 155 ClientHello, got %d bytes", len(chBytes))
	}

	// Send segment 2 BEFORE segment 1 (WAN reordering).
	seg1 := chBytes[:1360]
	seg2 := chBytes[1360:]
	copy(buf[packet.FixedHeaderLen:], seg2)
	n2, err := tpl.BuildDataFrame(buf[:], len(seg2), 7001+uint32(len(seg1)), srvISN+1, 2)
	if err != nil {
		t.Fatalf("BuildDataFrame seg2: %v", err)
	}
	_ = cliLink.WritePacketData(buf[:n2])

	time.Sleep(10 * time.Millisecond)

	copy(buf[packet.FixedHeaderLen:], seg1)
	n1, err := tpl.BuildDataFrame(buf[:], len(seg1), 7001, srvISN+1, 3)
	if err != nil {
		t.Fatalf("BuildDataFrame seg1: %v", err)
	}
	_ = cliLink.WritePacketData(buf[:n1])

	// Server must reassemble both segments and return a valid ServerHello flight.
	time.AfterFunc(2*time.Second, func() { _ = cliLink.Close() })
	var cliCipher *crypto.SessionCipher
	for {
		raw, err := cliLink.ZeroCopyReadPacketData()
		if err != nil {
			t.Fatalf("read ServerHello: %v", err)
		}
		if perr := packet.ParseFrame(raw, true, &parsed); perr != nil || len(parsed.Payload) == 0 {
			continue
		}
		if c, cerr := cliHS.Complete(parsed.Payload, "aes-256-gcm"); cerr == nil {
			cliCipher = c
			break
		}
	}
	if cliCipher == nil {
		t.Fatal("server failed to authenticate out-of-order multi-segment Chrome 155 ClientHello")
	}

	// Verify encrypted application data flows cleanly after promotion.
	want := []byte("post-chrome155-handshake-payload")
	nSeal, err := cliCipher.SealInto(buf[packet.FixedHeaderLen:], want)
	if err != nil {
		t.Fatalf("SealInto: %v", err)
	}
	nFrame, err := tpl.BuildDataFrame(buf[:], nSeal, 7001+uint32(len(chBytes)), srvISN+1, 4)
	if err != nil {
		t.Fatalf("BuildDataFrame data: %v", err)
	}
	_ = cliLink.WritePacketData(buf[:nFrame])

	_ = srv.SetReadDeadline(time.Now().Add(2 * time.Second))
	got := make([]byte, 256)
	gn, _, err := srv.ReadFrom(got)
	if err != nil {
		t.Fatalf("srv.ReadFrom: %v", err)
	}
	if !bytes.Equal(got[:gn], want) {
		t.Fatalf("got %q, want %q", got[:gn], want)
	}
}
