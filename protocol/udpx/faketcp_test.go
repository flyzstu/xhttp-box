//go:build linux && with_udpx

package udpx

import (
	"bytes"
	"context"
	"crypto/rand"
	"io"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/protocol/internal/crypto"
	"github.com/sagernet/sing-box/protocol/internal/faketcp"
	"github.com/sagernet/sing-box/protocol/internal/rawlink"
	M "github.com/sagernet/sing/common/metadata"
)

func TestFakeTCPCarrierLoopbackBrutal(t *testing.T) {
	cLink, sLink := rawlink.NewMockPair()
	defer cLink.Close()
	defer sLink.Close()

	clientEnv := rawlink.NetEnv{
		InterfaceName: "mock0",
		LocalIP:       netip.MustParseAddr("10.0.0.2"),
		LocalMAC:      [6]byte{0x02, 0, 0, 0, 0, 2},
		GatewayMAC:    [6]byte{0x02, 0, 0, 0, 0, 1},
	}
	serverEnv := rawlink.NetEnv{
		InterfaceName: "mock0",
		LocalIP:       netip.MustParseAddr("10.0.0.1"),
		LocalMAC:      [6]byte{0x02, 0, 0, 0, 0, 1},
		GatewayMAC:    [6]byte{0x02, 0, 0, 0, 0, 2},
	}

	psk := []byte("udpx-faketcp-test-psk-0123456789")
	sc, err := faketcp.ListenServer(sLink, faketcp.ServerConfig{
		Env:            serverEnv,
		ListenPort:     58443,
		PSK:            psk,
		Cipher:         "chacha20-poly1305",
		TLS:            crypto.TLSOptions{Enabled: true, ServerNames: []string{"cache1-hkg1.steamcontent.com"}},
		VerifyChecksum: true,
		PendingLimit:   64,
		PendingTimeout: 5 * time.Second,
		SessionTimeout: 30 * time.Second,
	})
	if err != nil {
		t.Fatalf("ListenServer: %v", err)
	}
	defer sc.Close()

	mux := faketcp.NewClientMux(cLink, false)
	defer mux.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	fc, err := faketcp.DialClientOnMux(ctx, mux, faketcp.ClientConfig{
		Env:               clientEnv,
		ServerIP:          serverEnv.LocalIP,
		ServerPort:        58443,
		PSK:               psk,
		Cipher:            "chacha20-poly1305",
		TLS:               crypto.TLSOptions{Enabled: true, SNI: "cache1-hkg1.steamcontent.com"},
		VerifyChecksum:    true,
		KeepaliveInterval: 5 * time.Second,
		HandshakeTimeout:  5 * time.Second,
	})
	if err != nil {
		t.Fatalf("DialClientOnMux: %v", err)
	}
	defer fc.Close()

	cPacketIO := newFakeTCPClientLink(fc)
	defer cPacketIO.Close()

	sPacketIO := newFakeTCPServerLink(sc, fc.LocalAddr(), nil)
	defer sPacketIO.Close()

	go func() {
		var buf [2048]byte
		for {
			n, _, rerr := sc.ReadFrom(buf[:])
			if rerr != nil {
				return
			}
			cp := make([]byte, n)
			copy(cp, buf[:n])
			sPacketIO.deliver(cp)
		}
	}()

	sTr, err := newSession(sPacketIO, false, false, "brutal")
	if err != nil {
		t.Fatalf("server newSession: %v", err)
	}
	defer sTr.Close()

	cTr, err := newSession(cPacketIO, true, false, "brutal")
	if err != nil {
		t.Fatalf("client newSession: %v", err)
	}
	defer cTr.Close()

	// Echo server stream
	errCh := make(chan error, 1)
	go func() {
		st, aerr := sTr.AcceptStream(ctx)
		if aerr != nil {
			errCh <- aerr
			return
		}
		defer st.Close()
		_, cerr := io.Copy(st, st)
		errCh <- cerr
	}()

	st, err := cTr.OpenStream(ctx)
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}
	defer st.Close()

	payload := make([]byte, 256*1024)
	if _, err := rand.Read(payload); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}

	writeDone := make(chan error, 1)
	go func() {
		_, werr := st.Write(payload)
		writeDone <- werr
	}()

	got := make([]byte, len(payload))
	if _, err := io.ReadFull(st, got); err != nil {
		t.Fatalf("ReadFull: %v", err)
	}
	if err := <-writeDone; err != nil {
		t.Fatalf("Write: %v", err)
	}
	if !bytes.Equal(payload, got) {
		t.Fatalf("echo mismatch")
	}
}

func TestResolveFakeTCPServerIP(t *testing.T) {
	orig := fakeTCPLookupNetIP
	t.Cleanup(func() { fakeTCPLookupNetIP = orig })

	v4a := netip.MustParseAddr("203.0.113.10")
	v4b := netip.MustParseAddr("203.0.113.20")
	v6a := netip.MustParseAddr("2001:db8::10")

	fakeTCPLookupNetIP = func(_ context.Context, host string) ([]netip.Addr, error) {
		if host == "v6only.example.com" {
			return []netip.Addr{v6a}, nil
		}
		return []netip.Addr{v6a, v4a, v4b}, nil
	}

	// Default prefers IPv4 over IPv6.
	got, err := resolveFakeTCPServerIP(context.Background(), "dual.example.com", "", netip.Addr{})
	if err != nil || got != v4a {
		t.Fatalf("default resolve = (%v, %v), want %v", got, err, v4a)
	}

	// Prefer stickiness prevents flapping across round-robin answers.
	got, err = resolveFakeTCPServerIP(context.Background(), "dual.example.com", "", v4b)
	if err != nil || got != v4b {
		t.Fatalf("sticky resolve = (%v, %v), want %v", got, err, v4b)
	}

	// local_ip pins address family to IPv6.
	got, err = resolveFakeTCPServerIP(context.Background(), "dual.example.com", "2001:db8::1", netip.Addr{})
	if err != nil || got != v6a {
		t.Fatalf("v6 pinned resolve = (%v, %v), want %v", got, err, v6a)
	}

	// IPv6-only domain falls back to IPv6 when local_ip is unset.
	got, err = resolveFakeTCPServerIP(context.Background(), "v6only.example.com", "", netip.Addr{})
	if err != nil || got != v6a {
		t.Fatalf("v6only resolve = (%v, %v), want %v", got, err, v6a)
	}
}

func TestFakeTCPDNSHotSwitch(t *testing.T) {
	origLookup := fakeTCPLookupNetIP
	t.Cleanup(func() { fakeTCPLookupNetIP = origLookup })

	ip1 := netip.MustParseAddr("203.0.113.1")
	ip2 := netip.MustParseAddr("203.0.113.2")
	var current atomic.Pointer[netip.Addr]
	current.Store(&ip1)

	fakeTCPLookupNetIP = func(_ context.Context, _ string) ([]netip.Addr, error) {
		return []netip.Addr{*current.Load()}, nil
	}

	var openCalls atomic.Int32
	openMock := func(serverIP netip.Addr) (*faketcp.ClientMux, rawlink.NetEnv, error) {
		openCalls.Add(1)
		cLink, sLink := rawlink.NewMockPair()
		t.Cleanup(func() {
			_ = cLink.Close()
			_ = sLink.Close()
		})
		return faketcp.NewClientMux(cLink, true), rawlink.NetEnv{
			InterfaceName: "mock0",
			LocalIP:       netip.MustParseAddr("10.0.0.2"),
		}, nil
	}

	mux1, env1, err := openMock(ip1)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	c := &client{
		addr: M.Socksaddr{Fqdn: "node.example.com", Port: 443},
		ctx:  ctx,
		fakeState: &fakeTCPClientState{
			mux:      mux1,
			env:      env1,
			serverIP: ip1,
			isDomain: true,
			openMux:  openMock,
		},
	}
	defer c.fakeState.close()

	// No DNS change -> no hot-switch.
	c.refreshFakeTCPDNSOnce()
	if got := c.fakeState.currentIP(); got != ip1 || openCalls.Load() != 1 {
		t.Fatalf("unexpected switch on unchanged IP: ip=%v opens=%d", got, openCalls.Load())
	}

	// DNS changes to ip2 -> hot-switches mux and closes old mux.
	current.Store(&ip2)
	c.refreshFakeTCPDNSOnce()
	muxNow, _, ipNow, err := c.fakeState.snapshot()
	if err != nil {
		t.Fatalf("snapshot after hot-switch: %v", err)
	}
	if ipNow != ip2 || muxNow == mux1 || openCalls.Load() != 2 {
		t.Fatalf("hot-switch state mismatch: ip=%v sameMux=%v opens=%d", ipNow, muxNow == mux1, openCalls.Load())
	}
	// Old mux must be closed.
	if _, err := mux1.ReservePort(); err == nil {
		t.Fatal("expected old ClientMux to be closed after hot-switch")
	}
}
