//go:build with_udpx

package udpx

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/quic-go/monotime"
	"github.com/sagernet/sing-box/protocol/udpx/internal/session"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/stretchr/testify/require"
)

func TestPassthroughCC(t *testing.T) {
	cc := newPassthroughCC()
	cwnd := cc.GetCongestionWindow()
	require.Equal(t, passthroughCwnd, cwnd)
	require.False(t, cc.CanSend(cwnd))
	require.True(t, cc.CanSend(cwnd-1))
	require.True(t, cc.CanSend(0))
	require.True(t, cc.HasPacingBudget(monotime.Now()))
	require.True(t, cc.TimeUntilSend(0).IsZero())
	require.False(t, cc.InSlowStart())
	require.False(t, cc.InRecovery())
	cc.OnPacketSent(monotime.Now(), 0, 1, 1200, true)
	cc.OnPacketAcked(1, 1200, 1200, monotime.Now())
	require.Equal(t, cwnd, cc.GetCongestionWindow())
	cc.OnCongestionEvent(2, 1200, 1200)
	require.Equal(t, cwnd, cc.GetCongestionWindow())
	cc.OnRetransmissionTimeout(true)
	require.Equal(t, cwnd, cc.GetCongestionWindow())
	cc.SetMaxDatagramSize(1280)
	require.Equal(t, cwnd, cc.GetCongestionWindow())
}

type udpxTestServer struct {
	srv      *server
	pc       net.PacketConn
	l        *quic.Listener
	ctx      context.Context
	cancel   context.CancelFunc
	accepted atomic.Int32
	connCh   chan *quic.Conn
}

func newUDPXServer(t *testing.T, sec Security) *udpxTestServer {
	t.Helper()
	cfg, err := sec.config(true, "")
	require.NoError(t, err)
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	require.NoError(t, err)
	l, err := quic.Listen(pc, cfg, settings())
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(t.Context())
	s := &udpxTestServer{pc: pc, l: l, ctx: ctx, cancel: cancel, connCh: make(chan *quic.Conn, 32)}
	s.srv = &server{ctx: ctx, router: echo{}}
	go func() {
		for {
			q, err := l.Accept(ctx)
			if err != nil {
				return
			}
			s.accepted.Add(1)
			select {
			case s.connCh <- q:
			default:
			}
			go s.srv.serve(q)
		}
	}()
	t.Cleanup(func() {
		cancel()
		l.Close()
		pc.Close()
	})
	return s
}

func newUDPXClient(t *testing.T, ctx context.Context, sec Security, server net.Addr, configure func(*client)) *client {
	t.Helper()
	cfg, err := sec.config(false, "localhost")
	require.NoError(t, err)
	c := &client{ctx: ctx, cfg: cfg, dial: N.SystemDialer, addr: M.SocksaddrFromNet(server)}
	if configure != nil {
		configure(c)
	}
	return c
}

func echoPayload(conn net.Conn, payload []byte, timeout time.Duration) error {
	if err := conn.SetDeadline(time.Now().Add(timeout)); err != nil {
		return err
	}
	if _, err := conn.Write(payload); err != nil {
		return err
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, got); err != nil {
		return err
	}
	if !bytes.Equal(payload, got) {
		return errors.New("payload mismatch")
	}
	return nil
}

type countingDialer struct {
	base   N.Dialer
	open   atomic.Int32
	opened atomic.Int32
	closed atomic.Int32
}

func (d *countingDialer) DialContext(ctx context.Context, network string, dst M.Socksaddr) (net.Conn, error) {
	return d.base.DialContext(ctx, network, dst)
}

func (d *countingDialer) ListenPacket(ctx context.Context, dst M.Socksaddr) (net.PacketConn, error) {
	pc, err := d.base.ListenPacket(ctx, dst)
	if err != nil {
		return nil, err
	}
	d.open.Add(1)
	d.opened.Add(1)
	return &countingPacketConn{PacketConn: pc, d: d}, nil
}

type countingPacketConn struct {
	net.PacketConn
	d    *countingDialer
	once sync.Once
}

func (c *countingPacketConn) Close() error {
	err := c.PacketConn.Close()
	c.once.Do(func() {
		c.d.open.Add(-1)
		c.d.closed.Add(1)
	})
	return err
}

func TestPoolReuseAndMultiplex(t *testing.T) {
	sec := credentials(t)
	srv := newUDPXServer(t, sec)
	clientCtx, clientCancel := context.WithCancel(t.Context())
	c := newUDPXClient(t, clientCtx, sec, srv.pc.LocalAddr(), func(c *client) {
		c.poolSize = 4
		c.maxStreams = 32
	})
	t.Cleanup(func() {
		clientCancel()
		c.closePool()
	})
	dst := M.ParseSocksaddr("example.org:443")
	const streams = 5
	conns := make([]net.Conn, 0, streams)
	for range streams {
		conn, err := c.DialContext(clientCtx, "tcp", dst)
		require.NoError(t, err)
		conns = append(conns, conn)
	}
	require.Equal(t, int32(1), srv.accepted.Load(), "sequential dials must reuse one pooled session")

	var wg sync.WaitGroup
	errs := make(chan error, streams)
	for i, conn := range conns {
		wg.Add(1)
		go func(i int, conn net.Conn) {
			defer wg.Done()
			payload := bytes.Repeat([]byte{byte('a' + i)}, 4096)
			errs <- echoPayload(conn, payload, 10*time.Second)
		}(i, conn)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		require.NoError(t, err)
	}

	require.NoError(t, conns[0].Close())
	require.NoError(t, echoPayload(conns[1], bytes.Repeat([]byte("z"), 2048), 10*time.Second))
	for _, conn := range conns[1:] {
		require.NoError(t, conn.Close())
	}
	require.Equal(t, int32(1), srv.accepted.Load(), "closing one stream must not tear down the pooled session")
}

func TestPoolConcurrentStreamsBounded(t *testing.T) {
	sec := credentials(t)
	srv := newUDPXServer(t, sec)
	clientCtx, clientCancel := context.WithCancel(t.Context())
	c := newUDPXClient(t, clientCtx, sec, srv.pc.LocalAddr(), func(c *client) {
		c.poolSize = 3
		c.maxStreams = 2
	})
	t.Cleanup(func() {
		clientCancel()
		c.closePool()
	})
	dst := M.ParseSocksaddr("example.org:443")
	const streams = 5
	conns := make([]net.Conn, streams)
	var wg sync.WaitGroup
	errs := make(chan error, streams)
	for i := range streams {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			conn, err := c.DialContext(clientCtx, "tcp", dst)
			if err != nil {
				errs <- fmt.Errorf("dial %d: %w", i, err)
				return
			}
			conns[i] = conn
			if err := echoPayload(conn, bytes.Repeat([]byte{byte('A' + i)}, 8192), 10*time.Second); err != nil {
				errs <- fmt.Errorf("echo %d: %w", i, err)
				return
			}
			errs <- nil
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		require.NoError(t, err)
	}
	require.LessOrEqual(t, int(srv.accepted.Load()), 3)
	for _, conn := range conns {
		require.NoError(t, conn.Close())
	}
}

func TestPoolWaitsWhenFullAndWakesOnClose(t *testing.T) {
	sec := credentials(t)
	srv := newUDPXServer(t, sec)
	clientCtx, clientCancel := context.WithCancel(t.Context())
	c := newUDPXClient(t, clientCtx, sec, srv.pc.LocalAddr(), func(c *client) {
		c.poolSize = 1
		c.maxStreams = 2
	})
	t.Cleanup(func() {
		clientCancel()
		c.closePool()
	})
	dst := M.ParseSocksaddr("example.org:443")
	conns := make([]net.Conn, 0, 3)
	for range 2 {
		conn, err := c.DialContext(clientCtx, "tcp", dst)
		require.NoError(t, err)
		conns = append(conns, conn)
	}
	require.Equal(t, int32(1), srv.accepted.Load())

	type dialResult struct {
		conn net.Conn
		err  error
	}
	dialCtx, dialCancel := context.WithTimeout(clientCtx, 5*time.Second)
	defer dialCancel()
	resultCh := make(chan dialResult, 1)
	go func() {
		conn, err := c.DialContext(dialCtx, "tcp", dst)
		resultCh <- dialResult{conn: conn, err: err}
	}()
	select {
	case res := <-resultCh:
		if res.conn != nil {
			_ = res.conn.Close()
		}
		t.Fatalf("third dial must block while pool is at max streams: err=%v", res.err)
	case <-time.After(200 * time.Millisecond):
	}

	require.NoError(t, conns[0].Close())
	select {
	case res := <-resultCh:
		require.NoError(t, res.err)
		conns = append(conns, res.conn)
	case <-time.After(5 * time.Second):
		t.Fatal("third dial did not wake after stream close")
	}
	require.NoError(t, echoPayload(conns[2], []byte("woke"), 5*time.Second))
	require.Equal(t, int32(1), srv.accepted.Load(), "closing a stream must not kill the pooled session")
	c.poolMu.Lock()
	require.Len(t, c.pool, 1)
	c.poolMu.Unlock()
	for _, conn := range conns[1:] {
		require.NoError(t, conn.Close())
	}
}

func TestPoolRecoversFromDeadSession(t *testing.T) {
	sec := credentials(t)
	srv := newUDPXServer(t, sec)
	clientCtx, clientCancel := context.WithCancel(t.Context())
	c := newUDPXClient(t, clientCtx, sec, srv.pc.LocalAddr(), func(c *client) {
		c.poolSize = 2
		c.maxStreams = 32
	})
	t.Cleanup(func() {
		clientCancel()
		c.closePool()
	})
	dst := M.ParseSocksaddr("example.org:443")
	conn, err := c.DialContext(clientCtx, "tcp", dst)
	require.NoError(t, err)
	require.NoError(t, echoPayload(conn, []byte("first"), 5*time.Second))
	require.Equal(t, int32(1), srv.accepted.Load())

	var serverConn *quic.Conn
	select {
	case serverConn = <-srv.connCh:
	case <-time.After(5 * time.Second):
		t.Fatal("missing server connection")
	}
	require.NoError(t, serverConn.CloseWithError(1, "simulated failure"))
	_ = conn.Close()
	require.Eventually(t, func() bool { return serverConn.Context().Err() != nil }, 5*time.Second, 10*time.Millisecond)

	conn2, err := c.DialContext(clientCtx, "tcp", dst)
	require.NoError(t, err)
	defer conn2.Close()
	require.NoError(t, echoPayload(conn2, []byte("second"), 10*time.Second))
	require.Equal(t, int32(2), srv.accepted.Load())
}

func TestStripesAndCleanup(t *testing.T) {
	sec := credentials(t)
	srv := newUDPXServer(t, sec)
	baseline := runtime.NumGoroutine()
	clientCtx, clientCancel := context.WithCancel(t.Context())
	cd := &countingDialer{base: N.SystemDialer}
	c := newUDPXClient(t, clientCtx, sec, srv.pc.LocalAddr(), func(c *client) {
		c.dial = cd
		c.poolSize = 1
		c.maxStreams = 32
		c.stripes = 3
	})
	t.Cleanup(func() {
		clientCancel()
		c.closePool()
	})
	dst := M.ParseSocksaddr("example.org:443")
	conn, err := c.DialContext(clientCtx, "tcp", dst)
	require.NoError(t, err)

	c.poolMu.Lock()
	require.Len(t, c.pool, 1)
	ps := c.pool[0]
	c.poolMu.Unlock()
	require.Len(t, ps.qs, 3)
	ports := make(map[string]struct{}, 3)
	for _, q := range ps.qs {
		ports[q.LocalAddr().String()] = struct{}{}
	}
	require.Len(t, ports, 3, "each stripe must use a distinct local UDP port")
	require.Equal(t, int32(3), cd.open.Load())

	payload := make([]byte, 64*1024)
	for i := range payload {
		payload[i] = byte(i * 31)
	}
	require.NoError(t, echoPayload(conn, payload, 15*time.Second))

	srv.srv.stripeMu.Lock()
	require.Len(t, srv.srv.stripeGroups, 1)
	var group *stripeGroup
	for _, g := range srv.srv.stripeGroups {
		group = g
	}
	srv.srv.stripeMu.Unlock()
	require.Equal(t, 3, group.ml.activeConnCount())
	ps.ml.mu.Lock()
	clientPaths := make([]uint16, 0, len(ps.ml.conns))
	for _, mc := range ps.ml.conns {
		clientPaths = append(clientPaths, mc.path)
	}
	ps.ml.mu.Unlock()
	require.ElementsMatch(t, []uint16{0, 1, 2}, clientPaths, "each stripe must bind its negotiated path id")
	group.ml.mu.Lock()
	serverPaths := make([]uint16, 0, len(group.ml.conns))
	for _, mc := range group.ml.conns {
		serverPaths = append(serverPaths, mc.path)
	}
	group.ml.mu.Unlock()
	require.ElementsMatch(t, []uint16{0, 1, 2}, serverPaths, "server stripes must bind the client's path ids")
	for _, n := range ps.ml.sentPerConn() {
		require.Greater(t, n, uint64(0), "every stripe should carry data")
	}
	for _, n := range group.ml.recvPerConn() {
		require.Greater(t, n, uint64(0), "every stripe should receive data")
	}
	for _, n := range ps.ml.recvPerConn() {
		require.Greater(t, n, uint64(0), "every client stripe should receive data")
	}
	for _, n := range group.ml.sentPerConn() {
		require.Greater(t, n, uint64(0), "every server stripe should send data")
	}
	stats, ok := ps.tr.(interface{ Stats() session.Stats })
	require.True(t, ok)
	require.Zero(t, stats.Stats().Retransmits, "striped delivery must not report spurious retransmits")

	require.NoError(t, conn.Close())
	clientCancel()
	c.closePool()
	require.Eventually(t, func() bool { return srv.srv.stripeGroupCount() == 0 }, 5*time.Second, 10*time.Millisecond)
	require.Eventually(t, func() bool { return cd.open.Load() == 0 }, 5*time.Second, 10*time.Millisecond)
	require.Eventually(t, func() bool { return runtime.NumGoroutine() <= baseline+4 }, 5*time.Second, 10*time.Millisecond)
}

func TestStripeSinglePathFailureRecovery(t *testing.T) {
	sec := credentials(t)
	srv := newUDPXServer(t, sec)
	clientCtx, clientCancel := context.WithCancel(t.Context())
	c := newUDPXClient(t, clientCtx, sec, srv.pc.LocalAddr(), func(c *client) {
		c.poolSize = 1
		c.maxStreams = 32
		c.stripes = 3
	})
	t.Cleanup(func() {
		clientCancel()
		c.closePool()
	})
	dst := M.ParseSocksaddr("example.org:443")
	conn, err := c.DialContext(clientCtx, "tcp", dst)
	require.NoError(t, err)
	defer conn.Close()
	require.NoError(t, echoPayload(conn, []byte("before"), 10*time.Second))

	c.poolMu.Lock()
	require.Len(t, c.pool, 1)
	ps := c.pool[0]
	c.poolMu.Unlock()
	ps.qs[0].CloseWithError(0, "path test failure")
	require.Eventually(t, func() bool { return ps.ml.activeConnCount() == 2 }, 5*time.Second, 10*time.Millisecond)
	payload := bytes.Repeat([]byte("after-path-failure"), 512)
	require.NoError(t, echoPayload(conn, payload, 20*time.Second), "remaining stripes must keep the session alive")
	require.False(t, ps.closed.Load())
}

func TestPortHoppingSustained(t *testing.T) {
	oldGrace := socketRetireGrace
	socketRetireGrace = 50 * time.Millisecond
	t.Cleanup(func() { socketRetireGrace = oldGrace })

	sec := credentials(t)
	srv := newUDPXServer(t, sec)
	clientCtx, clientCancel := context.WithCancel(t.Context())
	cd := &countingDialer{base: N.SystemDialer}
	c := newUDPXClient(t, clientCtx, sec, srv.pc.LocalAddr(), func(c *client) {
		c.dial = cd
		c.poolSize = 1
	})
	t.Cleanup(func() {
		clientCancel()
		c.closePool()
	})
	dst := M.ParseSocksaddr("example.org:443")
	conn, err := c.DialContext(clientCtx, "tcp", dst)
	require.NoError(t, err)
	defer conn.Close()

	var q *quic.Conn
	var p *paths
	c.active.Range(func(k, v any) bool {
		q = k.(*quic.Conn)
		p = v.(*paths)
		return false
	})
	require.NotNil(t, q)
	require.NotNil(t, p)

	for i := range 6 {
		oldAddr := p.activeAddr()
		require.NoError(t, c.migrate(clientCtx, q, p), "migration %d", i)
		require.NotEqual(t, oldAddr, p.activeAddr(), "migration %d", i)
		require.NoError(t, echoPayload(conn, []byte(fmt.Sprintf("hop-%d", i)), 10*time.Second))
		require.LessOrEqual(t, p.socketCount(), maxRetiredSockets+1)
		require.LessOrEqual(t, int(cd.open.Load()), maxRetiredSockets+1)
	}
	require.GreaterOrEqual(t, cd.opened.Load(), int32(7))
	require.Eventually(t, func() bool {
		return p.socketCount() == 1 && p.retiredCount() == 0 && cd.open.Load() == 1
	}, 5*time.Second, 10*time.Millisecond)

	clientCancel()
	c.closePool()
	require.Eventually(t, func() bool { return cd.open.Load() == 0 }, 5*time.Second, 10*time.Millisecond)
}

func TestHopLoopBackground(t *testing.T) {
	oldGrace := socketRetireGrace
	socketRetireGrace = 50 * time.Millisecond
	t.Cleanup(func() { socketRetireGrace = oldGrace })

	sec := credentials(t)
	srv := newUDPXServer(t, sec)
	clientCtx, clientCancel := context.WithCancel(t.Context())
	cd := &countingDialer{base: N.SystemDialer}
	c := newUDPXClient(t, clientCtx, sec, srv.pc.LocalAddr(), func(c *client) {
		c.dial = cd
		c.poolSize = 1
		c.hopInterval = 40 * time.Millisecond
	})
	t.Cleanup(func() {
		clientCancel()
		c.closePool()
	})
	dst := M.ParseSocksaddr("example.org:443")
	conn, err := c.DialContext(clientCtx, "tcp", dst)
	require.NoError(t, err)
	defer conn.Close()
	go c.hopLoop()
	require.Eventually(t, func() bool {
		return cd.opened.Load() >= 3 && int(cd.open.Load()) <= 3
	}, 5*time.Second, 10*time.Millisecond)
	require.NoError(t, echoPayload(conn, []byte("hopping"), 10*time.Second))
	clientCancel()
	c.closePool()
	require.Eventually(t, func() bool { return cd.open.Load() == 0 }, 5*time.Second, 10*time.Millisecond)
}

func TestParseServerPorts(t *testing.T) {
	spans, err := parseServerPorts("")
	require.NoError(t, err)
	require.Nil(t, spans)

	spans, err = parseServerPorts("58443, 58450-58460")
	require.NoError(t, err)
	require.Equal(t, []portSpan{{58443, 58443}, {58450, 58460}}, spans)

	for _, bad := range []string{"0", "65536", "500-400", "abc", "58443,,58444"} {
		_, err = parseServerPorts(bad)
		require.Error(t, err, bad)
	}
}

// startUDPPortRedirect simulates iptables REDIRECT from an external UDP port
// to the single QUIC server listener, preserving per-client NAT return mapping.
func startUDPPortRedirect(t *testing.T, target net.Addr) (uint16, *atomic.Int64) {
	t.Helper()
	front, err := net.ListenPacket("udp4", "127.0.0.1:0")
	require.NoError(t, err)
	hits := &atomic.Int64{}
	var mu sync.Mutex
	peers := make(map[string]net.PacketConn)
	t.Cleanup(func() {
		front.Close()
		mu.Lock()
		for _, bc := range peers {
			bc.Close()
		}
		mu.Unlock()
	})
	go func() {
		buf := make([]byte, 64*1024)
		for {
			n, cliAddr, err := front.ReadFrom(buf)
			if err != nil {
				return
			}
			hits.Add(1)
			key := cliAddr.String()
			mu.Lock()
			bc, ok := peers[key]
			if !ok {
				bc, err = net.ListenPacket("udp4", "127.0.0.1:0")
				if err != nil {
					mu.Unlock()
					continue
				}
				peers[key] = bc
				go func(bc net.PacketConn, dst net.Addr) {
					rbuf := make([]byte, 64*1024)
					for {
						rn, _, rerr := bc.ReadFrom(rbuf)
						if rerr != nil {
							return
						}
						_, _ = front.WriteTo(rbuf[:rn], dst)
					}
				}(bc, cliAddr)
			}
			mu.Unlock()
			_, _ = bc.WriteTo(buf[:n], target)
		}
	}()
	return uint16(front.LocalAddr().(*net.UDPAddr).Port), hits
}

func TestDestinationPortHopping(t *testing.T) {
	oldGrace := socketRetireGrace
	socketRetireGrace = 50 * time.Millisecond
	t.Cleanup(func() { socketRetireGrace = oldGrace })

	sec := credentials(t)
	srv := newUDPXServer(t, sec)
	p1, h1 := startUDPPortRedirect(t, srv.pc.LocalAddr())
	p2, h2 := startUDPPortRedirect(t, srv.pc.LocalAddr())
	p3, h3 := startUDPPortRedirect(t, srv.pc.LocalAddr())
	spans, err := parseServerPorts(fmt.Sprintf("%d,%d,%d", p1, p2, p3))
	require.NoError(t, err)

	clientCtx, clientCancel := context.WithCancel(t.Context())
	c := newUDPXClient(t, clientCtx, sec, srv.pc.LocalAddr(), func(c *client) {
		c.poolSize = 1
		c.serverPorts = spans
	})
	t.Cleanup(func() {
		clientCancel()
		c.closePool()
	})
	dst := M.ParseSocksaddr("example.org:443")
	conn, err := c.DialContext(clientCtx, "tcp", dst)
	require.NoError(t, err)
	defer conn.Close()

	var q *quic.Conn
	var p *paths
	c.active.Range(func(k, v any) bool {
		q = k.(*quic.Conn)
		p = v.(*paths)
		return false
	})
	require.NotNil(t, q)
	require.NotNil(t, p)

	seenRemote := map[uint16]struct{}{p.hop.currentRemotePort(): {}}
	for i := range 6 {
		require.NoError(t, c.migrate(clientCtx, q, p), "migrate %d", i)
		seenRemote[p.hop.currentRemotePort()] = struct{}{}
		require.NoError(t, echoPayload(conn, []byte(fmt.Sprintf("dst-hop-%d", i)), 10*time.Second))
	}
	require.GreaterOrEqual(t, len(seenRemote), 2, "must hop across multiple server destination ports")
	hitPorts := 0
	for _, h := range []*atomic.Int64{h1, h2, h3} {
		if h.Load() > 0 {
			hitPorts++
		}
	}
	require.GreaterOrEqual(t, hitPorts, 2, "packets must traverse multiple server destination ports")
}

func TestMakeBeforeBreakStripeRotation(t *testing.T) {
	oldGrace := stripeDrainGrace
	stripeDrainGrace = 80 * time.Millisecond
	t.Cleanup(func() { stripeDrainGrace = oldGrace })

	sec := credentials(t)
	srv := newUDPXServer(t, sec)
	p1, h1 := startUDPPortRedirect(t, srv.pc.LocalAddr())
	p2, h2 := startUDPPortRedirect(t, srv.pc.LocalAddr())
	p3, h3 := startUDPPortRedirect(t, srv.pc.LocalAddr())
	spans, err := parseServerPorts(fmt.Sprintf("%d,%d,%d", p1, p2, p3))
	require.NoError(t, err)

	clientCtx, clientCancel := context.WithCancel(t.Context())
	cd := &countingDialer{base: N.SystemDialer}
	c := newUDPXClient(t, clientCtx, sec, srv.pc.LocalAddr(), func(c *client) {
		c.dial = cd
		c.poolSize = 1
		c.maxStreams = 32
		c.stripes = 3
		c.serverPorts = spans
	})
	t.Cleanup(func() {
		clientCancel()
		c.closePool()
	})
	dst := M.ParseSocksaddr("example.org:443")
	conn, err := c.DialContext(clientCtx, "tcp", dst)
	require.NoError(t, err)

	c.poolMu.Lock()
	require.Len(t, c.pool, 1)
	ps := c.pool[0]
	c.poolMu.Unlock()
	require.NotNil(t, ps.ml)
	require.Equal(t, 3, ps.stripes)

	seenRemote := make(map[uint16]struct{})
	collectRemote := func() {
		ps.qsMu.Lock()
		qs := append([]*quic.Conn(nil), ps.qs...)
		ps.qsMu.Unlock()
		for _, q := range qs {
			if v, ok := c.active.Load(q); ok {
				seenRemote[v.(*paths).hop.currentRemotePort()] = struct{}{}
			}
		}
	}
	collectRemote()
	for i := range 6 {
		require.NoError(t, c.rotateStripe(clientCtx, ps, i%3), "rotate %d", i)
		collectRemote()
		require.NoError(t, echoPayload(conn, []byte(fmt.Sprintf("mbb-%d", i)), 10*time.Second), "echo %d", i)
	}
	require.GreaterOrEqual(t, len(seenRemote), 2, "must rotate across multiple destination ports")
	hitPorts := 0
	for _, h := range []*atomic.Int64{h1, h2, h3} {
		if h.Load() > 0 {
			hitPorts++
		}
	}
	require.GreaterOrEqual(t, hitPorts, 2, "packets must traverse multiple server destination ports")

	require.Eventually(t, func() bool { return cd.open.Load() == 3 }, 5*time.Second, 10*time.Millisecond)
	require.Eventually(t, func() bool {
		ps.ml.mu.Lock()
		n := len(ps.ml.conns)
		ps.ml.mu.Unlock()
		return n == 3
	}, 5*time.Second, 10*time.Millisecond)

	require.NoError(t, conn.Close())
	clientCancel()
	c.closePool()
	require.Eventually(t, func() bool { return srv.srv.stripeGroupCount() == 0 }, 5*time.Second, 10*time.Millisecond)
	require.Eventually(t, func() bool { return cd.open.Load() == 0 }, 5*time.Second, 10*time.Millisecond)
}
