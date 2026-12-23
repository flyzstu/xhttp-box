//go:build linux && with_kcp_over_tcp

package tunnel

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/sing-box/protocol/internal/faketcp"
	"github.com/sagernet/sing-box/protocol/internal/rawlink"
	"github.com/sagernet/sing-box/protocol/kcpovertcp/internal/config"

	"github.com/xtaci/smux"
)

// blockingPair wires a pool against a server whose handler blocks in Read until
// the stream is closed, which is exactly the leak serveSession has to unwind.
func blockingPair(t *testing.T) (
	pool *ClientPool,
	srv *Server,
	cleanup func(),
	started chan struct{},
	readErrs chan error,
	handlers *sync.WaitGroup,
) {
	t.Helper()
	cliLink, srvLink := rawlink.NewMockPair()

	cliEnv := rawlink.NetEnv{
		InterfaceName: "eth0",
		LocalIP:       netip.MustParseAddr("192.168.100.10"),
		LocalMAC:      [6]byte{0x02, 0x11, 0x22, 0x33, 0x44, 0x55},
		GatewayMAC:    [6]byte{0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee},
	}
	srvEnv := rawlink.NetEnv{
		InterfaceName: "eth0",
		LocalIP:       netip.MustParseAddr("203.0.113.10"),
		LocalMAC:      [6]byte{0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee},
	}

	cfg, err := config.Parse([]byte("psk: tunnel-test-psk\nserver_addr: 203.0.113.10:443\nlisten_addr: 203.0.113.10:443\n"))
	if err != nil {
		t.Fatalf("config.Parse: %v", err)
	}
	cfg.KCP.Mode = "fast3"

	srvConn, err := faketcp.ListenServer(srvLink, faketcp.ServerConfig{
		Env:            srvEnv,
		ListenPort:     443,
		PSK:            []byte(cfg.PSK),
		Cipher:         cfg.Cipher,
		VerifyChecksum: true,
	})
	if err != nil {
		t.Fatalf("ListenServer: %v", err)
	}

	started = make(chan struct{}, 8)
	readErrs = make(chan error, 8)
	handlers = &sync.WaitGroup{}

	srv, err = NewServer(srvConn, cfg, func(stream net.Conn) {
		defer stream.Close()
		defer handlers.Done()
		started <- struct{}{}
		_, readErr := stream.Read(make([]byte, 8))
		readErrs <- readErr
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	go func() { _ = srv.Serve(ctx) }()

	mux := faketcp.NewClientMux(cliLink, true)
	pool, err = NewClientPool(func(dctx context.Context) (*faketcp.ClientConn, error) {
		return faketcp.DialClientOnMux(dctx, mux, faketcp.ClientConfig{
			Env:              cliEnv,
			ServerIP:         srvEnv.LocalIP,
			ServerPort:       443,
			PSK:              []byte(cfg.PSK),
			Cipher:           cfg.Cipher,
			VerifyChecksum:   true,
			HandshakeTimeout: 4 * time.Second,
		})
	}, cfg, nil)
	if err != nil {
		t.Fatalf("NewClientPool: %v", err)
	}

	cleanup = func() {
		cancel()
		_ = pool.Close()
		_ = srv.Close()
		_ = mux.Close()
		_ = srvLink.Close()
		_ = cliLink.Close()
	}
	t.Cleanup(cleanup)
	return pool, srv, cleanup, started, readErrs, handlers
}

func waitFor(t *testing.T, deadline time.Duration, cond func() bool, msg string) {
	t.Helper()
	end := time.Now().Add(deadline)
	for time.Now().Before(end) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal(msg)
}

// TestServerClosesStreamsOnSessionClose covers the per-session stream registry:
// a handler blocked in Read must be released when the session ends, and the
// tracked stream count must drain back to zero.
func TestServerClosesStreamsOnSessionClose(t *testing.T) {
	pool, srv, _, started, readErrs, handlers := blockingPair(t)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	handlers.Add(1)
	stream, err := pool.OpenStream(ctx)
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}
	defer stream.Close()

	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("server handler never started")
	}
	waitFor(t, 2*time.Second, func() bool { return srv.ActiveStreams() == 1 },
		"server did not track the accepted stream")

	// Kill the KCP session: the tracked streams must be closed before the
	// session teardown unblocks the handler, leaving nothing behind.
	if err := srv.Close(); err != nil {
		t.Fatalf("srv.Close: %v", err)
	}

	waitFor(t, 3*time.Second, func() bool { return srv.ActiveStreams() == 0 },
		"tracked streams did not drain to zero after session close")

	select {
	case readErr := <-readErrs:
		if readErr == nil {
			t.Fatal("handler Read returned no error after session close")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("handler still blocked in Read after session close")
	}

	done := make(chan struct{})
	go func() {
		handlers.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("stream handler leaked after session close")
	}
}

// TestStreamSetEnforcesCap pins the per-session stream ceiling: once the cap is
// reached every further stream is rejected instead of growing the session.
func TestStreamSetEnforcesCap(t *testing.T) {
	set := &streamSet{streams: make(map[*smux.Stream]struct{}, maxStreamsPerSession)}
	// Distinct pointers only: the registry rejects concurrency, not lifetimes.
	held := make([]*smux.Stream, 0, maxStreamsPerSession)
	for i := range maxStreamsPerSession {
		stream := new(smux.Stream)
		held = append(held, stream)
		if !set.add(stream) {
			t.Fatalf("add #%d rejected below the cap", i+1)
		}
	}
	if set.add(new(smux.Stream)) {
		t.Fatalf("add accepted stream past the %d cap", maxStreamsPerSession)
	}
	if got := set.len(); got != maxStreamsPerSession {
		t.Fatalf("len = %d, want %d", got, maxStreamsPerSession)
	}
	set.remove(held[0])
	if set.len() != maxStreamsPerSession-1 {
		t.Fatalf("len after remove = %d, want %d", set.len(), maxStreamsPerSession-1)
	}
}
