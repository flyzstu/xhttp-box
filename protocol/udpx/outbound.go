//go:build with_udpx

package udpx

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"io"
	"math"
	mathrand "math/rand/v2"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/dialer"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/udpx/internal/contract"
	"github.com/sagernet/sing-box/protocol/udpx/internal/session"
	"github.com/sagernet/sing/common/bufio"
	"github.com/sagernet/sing/common/json/badoption"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/pipe"
)

const (
	defaultPoolSize      = 4
	maxPoolSize          = 64
	defaultMaxStreams    = 32
	maxStreamsPerSession = 64
	maxRetiredSockets    = 2
)

func normalizePoolSize(n int) int {
	if n <= 0 {
		return defaultPoolSize
	}
	if n > maxPoolSize {
		return maxPoolSize
	}
	return n
}

func normalizeMaxStreams(n int) int {
	if n <= 0 {
		return defaultMaxStreams
	}
	if n > maxStreamsPerSession {
		return maxStreamsPerSession
	}
	return n
}

func normalizeStripes(n int) int {
	if n <= 0 {
		return 1
	}
	if n > maxStripes {
		return maxStripes
	}
	return n
}

type portSpan struct {
	lo, hi uint16
}

func parseServerPorts(spec string) ([]portSpan, error) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return nil, nil
	}
	parts := strings.Split(spec, ",")
	spans := make([]portSpan, 0, len(parts))
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			return nil, net.InvalidAddrError("udpx: empty port entry in server_ports")
		}
		if loStr, hiStr, ok := strings.Cut(part, "-"); ok {
			lo, err1 := strconv.Atoi(strings.TrimSpace(loStr))
			hi, err2 := strconv.Atoi(strings.TrimSpace(hiStr))
			if err1 != nil || err2 != nil || lo < 1 || hi > 65535 || lo > hi {
				return nil, net.InvalidAddrError("udpx: invalid port range in server_ports")
			}
			spans = append(spans, portSpan{lo: uint16(lo), hi: uint16(hi)})
		} else {
			p, err := strconv.Atoi(part)
			if err != nil || p < 1 || p > 65535 {
				return nil, net.InvalidAddrError("udpx: invalid port in server_ports")
			}
			spans = append(spans, portSpan{lo: uint16(p), hi: uint16(p)})
		}
	}
	return spans, nil
}

func (c *client) pickServerPort(exclude uint16) uint16 {
	if len(c.serverPorts) == 0 {
		return c.addr.Port
	}
	total := 0
	for _, s := range c.serverPorts {
		total += int(s.hi-s.lo) + 1
	}
	if total <= 0 {
		return c.addr.Port
	}
	pick := func() uint16 {
		idx := mathrand.IntN(total)
		for _, s := range c.serverPorts {
			n := int(s.hi-s.lo) + 1
			if idx < n {
				return s.lo + uint16(idx)
			}
			idx -= n
		}
		return c.addr.Port
	}
	p := pick()
	if total > 1 && exclude != 0 {
		for range 4 {
			if p != exclude {
				break
			}
			p = pick()
		}
	}
	return p
}

func (c *client) targetAddr(port uint16) M.Socksaddr {
	dst := c.addr
	if port != 0 {
		dst.Port = port
	}
	return dst
}

type OutboundOptions struct {
	option.DialerOptions
	option.ServerOptions
	Security
	ServerName           string             `json:"server_name"`
	ServerPorts          string             `json:"server_ports,omitempty"`
	PoolSize             int                `json:"pool_size,omitempty"`
	MaxStreamsPerSession int                `json:"max_streams_per_session,omitempty"`
	Stripes              int                `json:"stripes,omitempty"`
	HopInterval          badoption.Duration `json:"hop_interval,omitempty"`
}
type client struct {
	outbound.Adapter
	logger       log.ContextLogger
	cfg          *tls.Config
	dial         N.Dialer
	addr         M.Socksaddr
	serverPorts  []portSpan
	fec          bool
	outerCC      bool
	cc           string
	brutalMbps   float64
	pathStrategy string
	fecPolicy    string
	pathExplore  bool
	transport    string
	psk          string
	cipher       string
	iface        string
	localIP      string
	gatewayMAC   string
	serverName   string
	fakeState    *fakeTCPClientState
	poolSize     int
	maxStreams   int
	stripes      int
	hopInterval  time.Duration
	active       sync.Map
	hopCursor    atomic.Uint64
	ctx          context.Context
	cancel       context.CancelFunc

	poolMu   sync.Mutex
	pool     []*pooledSession
	pending  int
	poolWait chan struct{}
}

type pooledSession struct {
	tr        session.Experiment
	sessionID [16]byte
	stripes   int
	qsMu      sync.Mutex
	qs        []*quic.Conn
	ml        *multiLink
	closer    io.Closer
	alive     func() bool
	streams   atomic.Int32
	closed    atomic.Bool
	openSem   chan struct{}
	rotateMu  sync.Mutex
}

type pooledStream struct {
	contract.Stream
	c    *client
	ps   *pooledSession
	once sync.Once
}

func (s *pooledStream) Close() error {
	err := s.Stream.Close()
	s.once.Do(func() {
		s.ps.streams.Add(-1)
		s.c.poolMu.Lock()
		s.c.notifyPoolLocked()
		s.c.poolMu.Unlock()
	})
	return err
}

func (ps *pooledSession) healthy() bool {
	if ps.closed.Load() {
		return false
	}
	if ps.alive != nil {
		return ps.alive()
	}
	ps.qsMu.Lock()
	defer ps.qsMu.Unlock()
	for _, q := range ps.qs {
		if q.Context().Err() == nil {
			return true
		}
	}
	return false
}

func (ps *pooledSession) allDead() bool {
	ps.qsMu.Lock()
	defer ps.qsMu.Unlock()
	for _, q := range ps.qs {
		if q.Context().Err() == nil {
			return false
		}
	}
	return true
}

func (ps *pooledSession) close() {
	if !ps.closed.CompareAndSwap(false, true) {
		return
	}
	_ = ps.tr.Close()
	ps.qsMu.Lock()
	qs := append([]*quic.Conn(nil), ps.qs...)
	ps.qsMu.Unlock()
	for _, q := range qs {
		q.CloseWithError(0, "")
	}
	if ps.ml != nil {
		_ = ps.ml.Close()
	}
	if ps.closer != nil {
		_ = ps.closer.Close()
	}
}

func RegisterOutbound(r *outbound.Registry) {
	outbound.Register[OutboundOptions](r, Type, func(ctx context.Context, _ adapter.Router, logger log.ContextLogger, tag string, o OutboundOptions) (adapter.Outbound, error) {
		if err := validateTransport(o.Transport); err != nil {
			return nil, err
		}
		if err := validateSecurity(o.Security); err != nil {
			return nil, err
		}
		var cfg *tls.Config
		if o.Transport != "faketcp" {
			var err error
			cfg, err = o.config(false, o.ServerName)
			if err != nil {
				return nil, err
			}
		} else if o.PSK == "" {
			return nil, errors.New("udpx: faketcp requires psk")
		}
		dst := o.ServerOptions.Build()
		if o.Transport == "faketcp" {
			if (!dst.IsIP() && !dst.IsFqdn()) || dst.Port == 0 {
				return nil, net.InvalidAddrError("udpx: faketcp server IP/domain and port required")
			}
		} else if !dst.IsIP() || dst.Port == 0 {
			return nil, net.InvalidAddrError("udpx: server IP and port required")
		}
		serverPorts, err := parseServerPorts(o.ServerPorts)
		if err != nil {
			return nil, err
		}
		d, err := dialer.New(ctx, o.DialerOptions, false)
		if err != nil {
			return nil, err
		}
		lifetime, cancel := context.WithCancel(ctx)
		hopInterval := time.Duration(o.HopInterval)
		if hopInterval < 0 {
			hopInterval = 0
		}
		return &client{
			Adapter:      outbound.NewAdapterWithDialerOptions(Type, tag, []string{N.NetworkTCP, N.NetworkUDP}, o.DialerOptions),
			logger:       logger,
			cfg:          cfg,
			dial:         d,
			addr:         dst,
			serverPorts:  serverPorts,
			fec:          o.FEC,
			outerCC:      o.OuterCC,
			cc:           o.CC,
			brutalMbps:   o.BrutalMbps,
			pathStrategy: o.PathStrategy,
			fecPolicy:    o.FECPolicy,
			pathExplore:  o.PathExplore,
			transport:    o.Transport,
			psk:          o.PSK,
			cipher:       o.Cipher,
			iface:        o.Interface,
			localIP:      o.LocalIP,
			gatewayMAC:   o.GatewayMAC,
			serverName:   o.ServerName,
			poolSize:     normalizePoolSize(o.PoolSize),
			maxStreams:   normalizeMaxStreams(o.MaxStreamsPerSession),
			stripes:      normalizeStripes(o.Stripes),
			hopInterval:  hopInterval,
			ctx:          lifetime,
			cancel:       cancel,
		}, nil
	})
}
func (c *client) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	if stage == adapter.StartStateStart {
		if c.transport == "faketcp" {
			if err := c.startFakeTCP(scope); err != nil {
				return err
			}
		}
		scope.Add(func() error {
			c.cancel()
			c.closePool()
			return nil
		})
		if c.hopInterval > 0 && c.transport != "faketcp" {
			go c.hopLoop()
		}
	}
	return nil
}

func (c *client) poolSizeOrDefault() int   { return normalizePoolSize(c.poolSize) }
func (c *client) maxStreamsOrDefault() int { return normalizeMaxStreams(c.maxStreams) }
func (c *client) stripesOrDefault() int    { return normalizeStripes(c.stripes) }

func (c *client) sessionConfig() Security {
	return Security{BrutalMbps: c.brutalMbps, PathStrategy: c.pathStrategy, FECPolicy: c.fecPolicy, PathExplore: c.pathExplore}
}

var socketRetireGrace = 15 * time.Second

type hopAddr struct {
	mu   sync.RWMutex
	addr string
}

func (a *hopAddr) Network() string { return "udp" }
func (a *hopAddr) String() string {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.addr
}
func (a *hopAddr) set(addr string) {
	a.mu.Lock()
	a.addr = addr
	a.mu.Unlock()
}

type hopPacket struct {
	data []byte
	addr net.Addr
	err  error
}

type hopSocket struct {
	pc         net.PacketConn
	active     atomic.Bool
	stop       chan struct{}
	stopOnce   sync.Once
	closeOnce  sync.Once
	readerDone chan struct{}
}

func (hs *hopSocket) close() {
	hs.stopOnce.Do(func() { close(hs.stop) })
	hs.closeOnce.Do(func() { _ = hs.pc.Close() })
}

type retiredSocket struct {
	hs    *hopSocket
	timer *time.Timer
}

// hopConn is a net.PacketConn whose active UDP socket can be swapped for port
// hopping without recreating the outer QUIC transport. Old sockets stay open
// for a grace period so delayed packets are still received, then are closed
// while the QUIC connection itself remains alive.
type hopConn struct {
	mu            sync.Mutex
	closed        bool
	current       net.PacketConn
	activeSocket  *hopSocket
	retired       []*retiredSocket
	inbox         chan hopPacket
	closeCh       chan struct{}
	closeOnce     sync.Once
	wg            sync.WaitGroup
	local         hopAddr
	origRemote    uint16
	remotePort    atomic.Uint32
	readDeadline  pipe.Deadline
	writeDeadline pipe.Deadline
}

func newHopConn(pc net.PacketConn, remotePort uint16) *hopConn {
	h := &hopConn{
		current:       pc,
		inbox:         make(chan hopPacket, 256),
		closeCh:       make(chan struct{}),
		origRemote:    remotePort,
		readDeadline:  pipe.MakeDeadline(),
		writeDeadline: pipe.MakeDeadline(),
	}
	if remotePort != 0 {
		h.remotePort.Store(uint32(remotePort))
	}
	h.local.set(pc.LocalAddr().String())
	hs := &hopSocket{pc: pc, stop: make(chan struct{}), readerDone: make(chan struct{})}
	hs.active.Store(true)
	h.activeSocket = hs
	h.startReader(hs)
	return h
}

func (h *hopConn) startReader(hs *hopSocket) {
	h.wg.Add(1)
	go func() {
		defer h.wg.Done()
		defer close(hs.readerDone)
		buf := make([]byte, 64*1024)
		for {
			n, addr, err := hs.pc.ReadFrom(buf)
			if err != nil {
				select {
				case <-hs.stop:
					return
				default:
				}
				if hs.active.Load() && !h.isClosed() {
					select {
					case h.inbox <- hopPacket{err: err}:
					case <-h.closeCh:
					}
				}
				return
			}
			data := append([]byte(nil), buf[:n]...)
			select {
			case h.inbox <- hopPacket{data: data, addr: addr}:
			case <-hs.stop:
				return
			case <-h.closeCh:
				return
			}
		}
	}()
}

func (h *hopConn) isClosed() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.closed
}

func (h *hopConn) swap(pc net.PacketConn, newRemotePort uint16) error {
	hs := &hopSocket{pc: pc, stop: make(chan struct{}), readerDone: make(chan struct{})}
	hs.active.Store(true)
	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		hs.close()
		return net.ErrClosed
	}
	old := h.activeSocket
	if old != nil {
		old.active.Store(false)
	}
	h.current = pc
	h.activeSocket = hs
	h.local.set(pc.LocalAddr().String())
	if newRemotePort != 0 {
		h.remotePort.Store(uint32(newRemotePort))
	}
	var closeNow []*hopSocket
	if old != nil {
		rs := &retiredSocket{hs: old}
		rs.timer = time.AfterFunc(socketRetireGrace, func() { h.retireExpired(rs) })
		h.retired = append(h.retired, rs)
		for len(h.retired) > maxRetiredSockets {
			victim := h.retired[0]
			h.retired = h.retired[1:]
			if victim.timer != nil {
				victim.timer.Stop()
			}
			closeNow = append(closeNow, victim.hs)
		}
	}
	h.mu.Unlock()
	h.startReader(hs)
	for _, victim := range closeNow {
		victim.close()
	}
	return nil
}

func (h *hopConn) retireExpired(rs *retiredSocket) {
	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		return
	}
	found := false
	for i, r := range h.retired {
		if r == rs {
			h.retired = append(h.retired[:i], h.retired[i+1:]...)
			found = true
			break
		}
	}
	h.mu.Unlock()
	if found {
		rs.hs.close()
	}
}

func (h *hopConn) ReadFrom(p []byte) (int, net.Addr, error) {
	for {
		if h.isClosed() {
			return 0, nil, net.ErrClosed
		}
		select {
		case <-h.closeCh:
			return 0, nil, net.ErrClosed
		case <-h.readDeadline.Wait():
			return 0, nil, os.ErrDeadlineExceeded
		case pkt := <-h.inbox:
			if pkt.err != nil {
				return 0, nil, pkt.err
			}
			addr := pkt.addr
			if h.origRemote != 0 {
				if ua, ok := addr.(*net.UDPAddr); ok && ua.Port != int(h.origRemote) {
					cp := *ua
					cp.Port = int(h.origRemote)
					addr = &cp
				}
			}
			return copy(p, pkt.data), addr, nil
		}
	}
}

func (h *hopConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	h.mu.Lock()
	pc := h.current
	closed := h.closed
	h.mu.Unlock()
	if closed || pc == nil {
		return 0, net.ErrClosed
	}
	if rp := uint16(h.remotePort.Load()); rp != 0 {
		if ua, ok := addr.(*net.UDPAddr); ok && ua.Port != int(rp) {
			cp := *ua
			cp.Port = int(rp)
			addr = &cp
		}
	}
	return pc.WriteTo(p, addr)
}

func (h *hopConn) Close() error {
	h.closeOnce.Do(func() { close(h.closeCh) })
	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		return nil
	}
	h.closed = true
	var sockets []*hopSocket
	if h.activeSocket != nil {
		sockets = append(sockets, h.activeSocket)
		h.activeSocket = nil
	}
	for _, rs := range h.retired {
		if rs.timer != nil {
			rs.timer.Stop()
		}
		sockets = append(sockets, rs.hs)
	}
	h.retired = nil
	h.current = nil
	h.mu.Unlock()
	for _, hs := range sockets {
		hs.close()
	}
	h.wg.Wait()
	return nil
}

func (h *hopConn) LocalAddr() net.Addr { return &h.local }
func (h *hopConn) SetDeadline(t time.Time) error {
	h.readDeadline.Set(t)
	h.writeDeadline.Set(t)
	return nil
}
func (h *hopConn) SetReadDeadline(t time.Time) error  { h.readDeadline.Set(t); return nil }
func (h *hopConn) SetWriteDeadline(t time.Time) error { h.writeDeadline.Set(t); return nil }

func (h *hopConn) socketCount() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return 0
	}
	n := len(h.retired)
	if h.activeSocket != nil {
		n++
	}
	return n
}

func (h *hopConn) retiredCount() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.retired)
}

func (h *hopConn) activeAddr() string { return h.local.String() }
func (h *hopConn) currentRemotePort() uint16 {
	return uint16(h.remotePort.Load())
}

type paths struct {
	migrateMu sync.Mutex
	mu        sync.Mutex
	transport *quic.Transport
	hop       *hopConn
	closed    bool
}

func newPaths(t *quic.Transport, hc *hopConn) *paths {
	return &paths{transport: t, hop: hc}
}

func closeSocket(t *quic.Transport) { t.Close(); t.Conn.Close() }

func (p *paths) close() {
	p.migrateMu.Lock()
	defer p.migrateMu.Unlock()
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return
	}
	p.closed = true
	t := p.transport
	p.mu.Unlock()
	if t != nil {
		closeSocket(t)
	}
}

func (p *paths) isClosed() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.closed
}

func (p *paths) socketCount() int   { return p.hop.socketCount() }
func (p *paths) retiredCount() int  { return p.hop.retiredCount() }
func (p *paths) activeAddr() string { return p.hop.activeAddr() }

func (c *client) dialQUIC(ctx context.Context, alpn string, excludePort ...uint16) (*quic.Conn, *paths, error) {
	if c.cfg == nil {
		return nil, nil, errors.New("udpx: QUIC dial attempted without TLS config (faketcp mode?)")
	}
	ctx, cancel := context.WithTimeout(ctx, setupTimeout)
	defer cancel()
	stop := context.AfterFunc(c.ctx, cancel)
	defer stop()
	var exclude uint16
	if len(excludePort) > 0 {
		exclude = excludePort[0]
	}
	dst := c.targetAddr(c.pickServerPort(exclude))
	pc, err := c.dial.ListenPacket(ctx, dst)
	if err != nil {
		return nil, nil, err
	}
	hc := newHopConn(pc, dst.Port)
	t := &quic.Transport{Conn: hc}
	cfg := c.cfg.Clone()
	cfg.NextProtos = []string{alpn}
	q, err := t.Dial(ctx, dst.UDPAddr(), cfg, settings())
	if err != nil {
		closeSocket(t)
		return nil, nil, err
	}
	p := newPaths(t, hc)
	c.active.Store(q, p)
	stopShutdown := context.AfterFunc(c.ctx, func() { q.CloseWithError(0, "") })
	context.AfterFunc(q.Context(), func() {
		stopShutdown()
		c.active.Delete(q)
		p.close()
	})
	return q, p, nil
}

func (c *client) connect(ctx context.Context, alpn string) (*quic.Conn, session.Experiment, error) {
	q, _, err := c.dialQUIC(ctx, alpn)
	if err != nil {
		return nil, nil, err
	}
	var info handshakeInfo
	if _, err = rand.Read(info.sessionID[:]); err != nil {
		q.CloseWithError(1, "setup failed")
		return nil, nil, err
	}
	info.stripeTotal = 1
	if _, err = clientHandshake(ctx, q, info); err != nil {
		q.CloseWithError(1, "setup failed")
		return nil, nil, err
	}
	if !c.outerCC {
		q.SetCongestionControl(newPassthroughCC())
	}
	tr, err := newSession(link{q}, true, c.fec, c.cc)
	if err != nil {
		q.CloseWithError(1, "setup failed")
		return nil, nil, err
	}
	_ = tr.SetZeroRTTOpen(true)
	if err = configureSession(tr, c.sessionConfig()); err != nil {
		_ = tr.Close()
		q.CloseWithError(1, "setup failed")
		return nil, nil, err
	}
	return q, tr, nil
}

func (c *client) dialPooled(ctx context.Context) (*pooledSession, error) {
	if c.transport == "faketcp" {
		return c.dialFakeTCPSession(ctx)
	}
	stripes := c.stripesOrDefault()
	var sessionID [16]byte
	if _, err := rand.Read(sessionID[:]); err != nil {
		return nil, err
	}
	info := handshakeInfo{sessionID: sessionID, stripeTotal: uint8(stripes)}
	if stripes == 1 {
		q, _, err := c.dialQUIC(ctx, tcpALPN)
		if err != nil {
			return nil, err
		}
		if _, err := clientHandshake(ctx, q, info); err != nil {
			q.CloseWithError(1, "setup failed")
			return nil, err
		}
		if !c.outerCC {
			q.SetCongestionControl(newPassthroughCC())
		}
		tr, err := newSession(link{q}, true, c.fec, c.cc)
		if err != nil {
			q.CloseWithError(1, "setup failed")
			return nil, err
		}
		if err = configureSession(tr, c.sessionConfig()); err != nil {
			_ = tr.Close()
			q.CloseWithError(1, "setup failed")
			return nil, err
		}
		return &pooledSession{tr: tr, sessionID: sessionID, stripes: 1, qs: []*quic.Conn{q}, openSem: make(chan struct{}, 16)}, nil
	}
	ml := newMultiLink()
	type stripeResult struct {
		q   *quic.Conn
		err error
	}
	results := make([]stripeResult, stripes)
	dialCtx, dialCancel := context.WithCancel(ctx)
	defer dialCancel()
	var wg sync.WaitGroup
	for i := 0; i < stripes; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			sinfo := handshakeInfo{
				sessionID:   sessionID,
				stripeIndex: uint8(idx),
				stripeTotal: uint8(stripes),
			}
			q, _, err := c.dialQUIC(dialCtx, tcpALPN)
			if err != nil {
				dialCancel()
				results[idx].err = err
				return
			}
			legacy, err := clientHandshake(dialCtx, q, sinfo)
			if err != nil {
				q.CloseWithError(1, "setup failed")
				dialCancel()
				results[idx].err = err
				return
			}
			if legacy {
				q.CloseWithError(1, "setup failed")
				dialCancel()
				results[idx].err = errors.New("udpx: peer does not support striped sessions")
				return
			}
			if !c.outerCC {
				q.SetCongestionControl(newPassthroughCC())
			}
			results[idx].q = q
		}(i)
	}
	wg.Wait()
	var firstErr error
	for _, r := range results {
		if r.err != nil && firstErr == nil {
			firstErr = r.err
		}
	}
	if firstErr != nil {
		for _, r := range results {
			if r.q != nil {
				r.q.CloseWithError(1, "setup failed")
			}
		}
		ml.Close()
		return nil, firstErr
	}
	qs := make([]*quic.Conn, 0, stripes)
	for i, r := range results {
		ml.attach(r.q, uint16(i))
		qs = append(qs, r.q)
	}
	tr, err := newSession(ml, true, c.fec, c.cc)
	if err != nil {
		ml.Close()
		return nil, err
	}
	if err = tr.SetActivePaths(stripes); err != nil {
		_ = tr.Close()
		ml.Close()
		return nil, err
	}
	if err = configureSession(tr, c.sessionConfig()); err != nil {
		_ = tr.Close()
		ml.Close()
		return nil, err
	}
	return &pooledSession{tr: tr, sessionID: sessionID, stripes: stripes, qs: qs, ml: ml, openSem: make(chan struct{}, 16)}, nil
}

func (c *client) watchPooled(ps *pooledSession) {
	ps.qsMu.Lock()
	qs := append([]*quic.Conn(nil), ps.qs...)
	ps.qsMu.Unlock()
	for _, q := range qs {
		context.AfterFunc(q.Context(), func() { c.onPoolConnDone(ps) })
	}
	if c.ctx != nil {
		context.AfterFunc(c.ctx, func() { c.removePooled(ps) })
	}
}

func (c *client) onPoolConnDone(ps *pooledSession) {
	if !ps.allDead() {
		return
	}
	c.removePooled(ps)
}

func (c *client) notifyPoolLocked() {
	if c.poolWait != nil {
		close(c.poolWait)
		c.poolWait = nil
	}
}

func (c *client) waitPoolLocked() chan struct{} {
	if c.poolWait == nil {
		c.poolWait = make(chan struct{})
	}
	return c.poolWait
}

func (c *client) removePooled(ps *pooledSession) {
	c.poolMu.Lock()
	for i, p := range c.pool {
		if p == ps {
			c.pool = append(c.pool[:i], c.pool[i+1:]...)
			break
		}
	}
	c.notifyPoolLocked()
	c.poolMu.Unlock()
	ps.close()
}

func (c *client) closePool() {
	c.poolMu.Lock()
	pool := c.pool
	c.pool = nil
	c.notifyPoolLocked()
	c.poolMu.Unlock()
	for _, ps := range pool {
		ps.close()
	}
}

func (c *client) prunePoolLocked() []*pooledSession {
	var dead []*pooledSession
	kept := c.pool[:0]
	for _, ps := range c.pool {
		if ps.healthy() {
			kept = append(kept, ps)
		} else {
			dead = append(dead, ps)
		}
	}
	c.pool = kept
	return dead
}

func (c *client) acquirePooled(ctx context.Context) (*pooledSession, error) {
	maxStreams := int32(c.maxStreamsOrDefault())
	for {
		c.poolMu.Lock()
		dead := c.prunePoolLocked()
		var best *pooledSession
		var bestStreams int32 = math.MaxInt32
		for _, ps := range c.pool {
			n := ps.streams.Load()
			if n >= maxStreams {
				continue
			}
			if n < bestStreams {
				best = ps
				bestStreams = n
			}
		}
		if best != nil {
			best.streams.Add(1)
			c.poolMu.Unlock()
			for _, ps := range dead {
				ps.close()
			}
			return best, nil
		}
		if len(c.pool)+c.pending < c.poolSizeOrDefault() {
			c.pending++
			c.poolMu.Unlock()
			for _, ps := range dead {
				ps.close()
			}
			ps, err := c.dialPooled(ctx)
			c.poolMu.Lock()
			c.pending--
			if err != nil {
				c.notifyPoolLocked()
				c.poolMu.Unlock()
				return nil, err
			}
			if c.ctx != nil && c.ctx.Err() != nil {
				c.notifyPoolLocked()
				c.poolMu.Unlock()
				ps.close()
				return nil, net.ErrClosed
			}
			ps.streams.Add(1)
			c.pool = append(c.pool, ps)
			c.notifyPoolLocked()
			c.poolMu.Unlock()
			c.watchPooled(ps)
			return ps, nil
		}
		wait := c.waitPoolLocked()
		c.poolMu.Unlock()
		for _, ps := range dead {
			ps.close()
		}
		select {
		case <-wait:
		case <-ctx.Done():
			return nil, context.Cause(ctx)
		}
	}
}

func (c *client) openPooledStream(ctx context.Context, ps *pooledSession, dst M.Socksaddr) (net.Conn, error) {
	select {
	case ps.openSem <- struct{}{}:
	case <-ctx.Done():
		return nil, context.Cause(ctx)
	}
	st, err := ps.tr.OpenStream(ctx)
	<-ps.openSem
	if err != nil {
		return nil, err
	}
	if err = M.SocksaddrSerializer.WriteAddrPort(st, dst); err != nil {
		st.Close()
		return nil, err
	}
	return &pooledStream{Stream: st, c: c, ps: ps}, nil
}

func (c *client) releasePooledStream(ps *pooledSession) {
	ps.streams.Add(-1)
	c.poolMu.Lock()
	c.notifyPoolLocked()
	c.poolMu.Unlock()
}

func (c *client) InterfaceUpdated(ctx context.Context) {
	c.active.Range(func(k, v any) bool { go c.migrate(ctx, k.(*quic.Conn), v.(*paths)); return true })
}

func (c *client) rotateStripe(ctx context.Context, ps *pooledSession, idx int) error {
	if ps.ml == nil || ps.closed.Load() {
		return session.ErrBusy
	}
	if !ps.rotateMu.TryLock() {
		return session.ErrBusy
	}
	defer ps.rotateMu.Unlock()
	ps.qsMu.Lock()
	if idx < 0 || idx >= len(ps.qs) || ps.qs[idx] == nil {
		ps.qsMu.Unlock()
		return session.ErrBusy
	}
	oldQ := ps.qs[idx]
	ps.qsMu.Unlock()
	var exclude uint16
	if v, ok := c.active.Load(oldQ); ok {
		exclude = v.(*paths).hop.currentRemotePort()
	}
	info := handshakeInfo{
		sessionID:   ps.sessionID,
		stripeIndex: uint8(idx),
		stripeTotal: uint8(ps.stripes),
	}
	dialCtx, cancel := context.WithTimeout(ctx, setupTimeout)
	defer cancel()
	newQ, _, err := c.dialQUIC(dialCtx, tcpALPN, exclude)
	if err != nil {
		return err
	}
	legacy, err := clientHandshake(dialCtx, newQ, info)
	if err != nil {
		newQ.CloseWithError(1, "setup failed")
		return err
	}
	if legacy {
		newQ.CloseWithError(1, "setup failed")
		return errors.New("udpx: peer does not support striped sessions")
	}
	if !c.outerCC {
		newQ.SetCongestionControl(newPassthroughCC())
	}
	if !ps.ml.replace(newQ, uint16(idx), stripeDrainGrace) {
		newQ.CloseWithError(0, "")
		return session.ErrBusy
	}
	ps.qsMu.Lock()
	if ps.closed.Load() {
		ps.qsMu.Unlock()
		newQ.CloseWithError(0, "")
		return session.ErrBusy
	}
	ps.qs[idx] = newQ
	ps.qsMu.Unlock()
	context.AfterFunc(newQ.Context(), func() { c.onPoolConnDone(ps) })
	return nil
}

func (c *client) hopLoop() {
	interval := c.hopInterval
	if interval <= 0 || c.ctx == nil {
		return
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-c.ctx.Done():
			return
		case <-ticker.C:
			type rotateTarget struct {
				ps  *pooledSession
				idx int
			}
			type entry struct {
				q *quic.Conn
				p *paths
			}
			var rotates []rotateTarget
			pooledConns := make(map[*quic.Conn]struct{})
			c.poolMu.Lock()
			pool := append([]*pooledSession(nil), c.pool...)
			c.poolMu.Unlock()
			for _, ps := range pool {
				if ps.ml == nil || ps.closed.Load() {
					continue
				}
				ps.qsMu.Lock()
				qs := append([]*quic.Conn(nil), ps.qs...)
				ps.qsMu.Unlock()
				for _, q := range qs {
					if q != nil {
						pooledConns[q] = struct{}{}
					}
				}
				for i := range qs {
					rotates = append(rotates, rotateTarget{ps: ps, idx: i})
				}
			}
			var singles []entry
			c.active.Range(func(k, v any) bool {
				q := k.(*quic.Conn)
				if _, ok := pooledConns[q]; ok {
					return true
				}
				singles = append(singles, entry{q: q, p: v.(*paths)})
				return true
			})
			total := len(rotates) + len(singles)
			if total == 0 {
				continue
			}
			// Staggered hopping: rotate one stripe or single-path connection
			// per tick so the remaining paths keep full throughput without
			// simultaneous path-validation stalls.
			idx := int(c.hopCursor.Add(1)-1) % total
			if idx < len(rotates) {
				t := rotates[idx]
				go c.rotateStripe(c.ctx, t.ps, t.idx)
			} else {
				e := singles[idx-len(rotates)]
				go c.migrate(c.ctx, e.q, e.p)
			}
		}
	}
}

func (c *client) migrate(ctx context.Context, q *quic.Conn, p *paths) error {
	if !p.migrateMu.TryLock() {
		return session.ErrBusy
	}
	defer p.migrateMu.Unlock()
	if q.Context().Err() != nil || p.isClosed() {
		return session.ErrBusy
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	newRemotePort := c.pickServerPort(p.hop.currentRemotePort())
	pc, err := c.dial.ListenPacket(ctx, c.targetAddr(newRemotePort))
	if err != nil {
		return err
	}
	if err = p.hop.swap(pc, newRemotePort); err != nil {
		_ = pc.Close()
		return err
	}
	return nil
}

func (c *client) DialContext(ctx context.Context, network string, dst M.Socksaddr) (net.Conn, error) {
	if !dst.IsValid() || dst.Port == 0 {
		return nil, net.InvalidAddrError("invalid destination")
	}
	switch N.NetworkName(network) {
	case N.NetworkUDP:
		p, err := c.ListenPacket(ctx, dst)
		if err != nil {
			return nil, err
		}
		return bufio.NewBindPacketConn(p, dst), nil
	case N.NetworkTCP:
		ctx, cancel := context.WithTimeout(ctx, setupTimeout)
		defer cancel()
		for attempt := 0; ; attempt++ {
			ps, err := c.acquirePooled(ctx)
			if err != nil {
				return nil, err
			}
			conn, err := c.openPooledStream(ctx, ps, dst)
			if err == nil {
				return conn, nil
			}
			c.releasePooledStream(ps)
			if ctx.Err() != nil {
				return nil, err
			}
			if !ps.healthy() || errors.Is(err, net.ErrClosed) || errors.Is(err, io.EOF) {
				c.removePooled(ps)
			}
			if attempt >= 1 {
				return nil, err
			}
		}
	default:
		return nil, net.UnknownNetworkError(network)
	}
}
func (c *client) ListenPacket(ctx context.Context, _ M.Socksaddr) (net.PacketConn, error) {
	if c.transport == "faketcp" {
		return c.listenFakeTCPPacket(ctx)
	}
	q, tr, err := c.connect(ctx, udpALPN)
	if err != nil {
		return nil, err
	}
	return newPacketConn(link{q}, tr), nil
}
