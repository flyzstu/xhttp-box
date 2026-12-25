//go:build linux && with_udpx

package udpx

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/protocol/internal/crypto"
	"github.com/sagernet/sing-box/protocol/internal/faketcp"
	"github.com/sagernet/sing-box/protocol/internal/rawlink"
	"github.com/sagernet/sing-box/protocol/udpx/internal/contract"
	"github.com/sagernet/sing-box/protocol/udpx/internal/session"
	"github.com/sagernet/sing-box/protocol/udpx/internal/wire"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	M "github.com/sagernet/sing/common/metadata"
)

const (
	fakeTCPKeepalive         = 10 * time.Second
	fakeTCPTimeout           = 10 * time.Second
	fakeTCPDialAttemptWindow = 3500 * time.Millisecond
	fakeTCPDialMaxAttempts   = 2
	fakeTCPSessIdle          = 120 * time.Second
	fakeTCPInboxSize         = 256
	fakeTCPDNSResolveTimeout = 10 * time.Second
)

var (
	fakeTCPDNSRefreshInterval = 60 * time.Second
	fakeTCPLookupNetIP        = func(ctx context.Context, host string) ([]netip.Addr, error) {
		return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	}
)

type fakeTCPClientState struct {
	mu       sync.RWMutex
	mux      *faketcp.ClientMux
	env      rawlink.NetEnv
	serverIP netip.Addr
	isDomain bool
	closed   bool
	openMux  func(serverIP netip.Addr) (*faketcp.ClientMux, rawlink.NetEnv, error)
}

func (s *fakeTCPClientState) snapshot() (*faketcp.ClientMux, rawlink.NetEnv, netip.Addr, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed || s.mux == nil {
		return nil, rawlink.NetEnv{}, netip.Addr{}, net.ErrClosed
	}
	return s.mux, s.env, s.serverIP, nil
}

func (s *fakeTCPClientState) currentIP() netip.Addr {
	s.mu.RLock()
	ip := s.serverIP
	s.mu.RUnlock()
	return ip
}

func (s *fakeTCPClientState) hotSwitch(newIP netip.Addr) (changed bool, oldMux *faketcp.ClientMux, err error) {
	newIP = newIP.Unmap()
	s.mu.RLock()
	if s.closed || s.serverIP == newIP {
		s.mu.RUnlock()
		return false, nil, nil
	}
	openFn := s.openMux
	s.mu.RUnlock()

	newMux, newEnv, err := openFn(newIP)
	if err != nil {
		return false, nil, err
	}

	s.mu.Lock()
	if s.closed || s.serverIP == newIP {
		s.mu.Unlock()
		_ = newMux.Close()
		return false, nil, nil
	}
	oldMux = s.mux
	s.mux = newMux
	s.env = newEnv
	s.serverIP = newIP
	s.mu.Unlock()
	return true, oldMux, nil
}

func (s *fakeTCPClientState) close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	mux := s.mux
	s.mux = nil
	s.mu.Unlock()
	if mux != nil {
		return mux.Close()
	}
	return nil
}

// resolveFakeTCPServerIP resolves host to a single normalized IP address.
// If localIP is set, the resolved address matches its IP family.
// If preferIP is valid and still present in the DNS answer, it is kept to avoid
// flapping across round-robin records; otherwise IPv4 is preferred over IPv6.
func resolveFakeTCPServerIP(ctx context.Context, host, localIP string, preferIP netip.Addr) (netip.Addr, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if preferIP.IsValid() {
		preferIP = preferIP.Unmap()
	}
	addrs, err := fakeTCPLookupNetIP(ctx, host)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("udpx: resolve server host %q: %w", host, err)
	}
	var wantV6 *bool
	if localIP != "" {
		if lip, parseErr := netip.ParseAddr(localIP); parseErr == nil && lip.Zone() == "" {
			v6 := lip.Unmap().Is6()
			wantV6 = &v6
		}
	}
	var firstV4, firstV6 netip.Addr
	for _, a := range addrs {
		if !a.IsValid() || a.Zone() != "" {
			continue
		}
		a = a.Unmap()
		if wantV6 != nil && a.Is6() != *wantV6 {
			continue
		}
		if preferIP.IsValid() && a == preferIP {
			return preferIP, nil
		}
		if a.Is4() && !firstV4.IsValid() {
			firstV4 = a
		} else if a.Is6() && !firstV6.IsValid() {
			firstV6 = a
		}
	}
	if wantV6 != nil {
		if *wantV6 && firstV6.IsValid() {
			return firstV6, nil
		}
		if !*wantV6 && firstV4.IsValid() {
			return firstV4, nil
		}
		fam := "IPv4"
		if *wantV6 {
			fam = "IPv6"
		}
		return netip.Addr{}, fmt.Errorf("udpx: resolved server host %q has no %s address matching local_ip %s", host, fam, localIP)
	}
	if firstV4.IsValid() {
		return firstV4, nil
	}
	if firstV6.IsValid() {
		return firstV6, nil
	}
	return netip.Addr{}, fmt.Errorf("udpx: no IP address found for server host %q", host)
}

type fakeTCPClientLink struct {
	conn   *faketcp.ClientConn
	closed atomic.Bool
}

func newFakeTCPClientLink(conn *faketcp.ClientConn) *fakeTCPClientLink {
	return &fakeTCPClientLink{conn: conn}
}

func (l *fakeTCPClientLink) alive() bool { return !l.closed.Load() }

func (l *fakeTCPClientLink) Close() error {
	l.closed.Store(true)
	return l.conn.Close()
}

func (l *fakeTCPClientLink) Send(ctx context.Context, p contract.Packet) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return l.SendDirect(p)
}

func (l *fakeTCPClientLink) SendDirect(p contract.Packet) error {
	if len(p.Bytes) > wire.MaxDatagramSize {
		return net.ErrClosed
	}
	if _, err := l.conn.WriteTo(p.Bytes, nil); err != nil {
		l.closed.Store(true)
		return errors.Join(net.ErrClosed, err)
	}
	return nil
}

func (l *fakeTCPClientLink) Receive(ctx context.Context) (contract.Packet, error) {
	stop := context.AfterFunc(ctx, func() {
		_ = l.conn.SetReadDeadline(time.Now())
	})
	defer stop()
	var buf [wire.MaxDatagramSize + 64]byte
	for {
		n, _, err := l.conn.ReadFrom(buf[:])
		if err != nil {
			if ctx.Err() != nil {
				return contract.Packet{}, ctx.Err()
			}
			l.closed.Store(true)
			return contract.Packet{}, err
		}
		if n > 0 && buf[0] == wire.VersionM2 {
			cp := make([]byte, n)
			copy(cp, buf[:n])
			return contract.Packet{Bytes: cp}, nil
		}
	}
}

type fakeTCPServerLink struct {
	sc       *faketcp.ServerConn
	peerAddr net.Addr
	inbox    chan contract.Packet
	done     chan struct{}
	once     sync.Once
	onClose  func()
}

func newFakeTCPServerLink(sc *faketcp.ServerConn, peerAddr net.Addr, onClose func()) *fakeTCPServerLink {
	return &fakeTCPServerLink{
		sc:       sc,
		peerAddr: peerAddr,
		inbox:    make(chan contract.Packet, fakeTCPInboxSize),
		done:     make(chan struct{}),
		onClose:  onClose,
	}
}

func (l *fakeTCPServerLink) deliver(b []byte) bool {
	select {
	case <-l.done:
		return false
	default:
	}
	select {
	case l.inbox <- contract.Packet{Bytes: b}:
		return true
	default:
		// Drop on overflow; UDPX ARQ recovers.
		return true
	}
}

func (l *fakeTCPServerLink) Send(ctx context.Context, p contract.Packet) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return l.SendDirect(p)
}

func (l *fakeTCPServerLink) SendDirect(p contract.Packet) error {
	if len(p.Bytes) > wire.MaxDatagramSize {
		return net.ErrClosed
	}
	if _, err := l.sc.WriteTo(p.Bytes, l.peerAddr); err != nil {
		return errors.Join(net.ErrClosed, err)
	}
	return nil
}

func (l *fakeTCPServerLink) Receive(ctx context.Context) (contract.Packet, error) {
	select {
	case p := <-l.inbox:
		return p, nil
	case <-l.done:
		return contract.Packet{}, net.ErrClosed
	case <-ctx.Done():
		return contract.Packet{}, ctx.Err()
	}
}

func (l *fakeTCPServerLink) Close() error {
	l.once.Do(func() {
		close(l.done)
		if l.onClose != nil {
			l.onClose()
		}
	})
	return nil
}

func (s *server) startFakeTCP(scope *adapter.Scope) error {
	port := s.listenPort
	if port == 0 {
		return errors.New("udpx: faketcp requires non-zero listen_port")
	}
	local := s.localIP
	if local == "" && s.listenIP != "" && s.listenIP != "0.0.0.0" && s.listenIP != "::" {
		local = s.listenIP
	}
	dualStack := false
	targetIP := netip.IPv4Unspecified()
	if local == "" && (s.listenIP == "" || s.listenIP == "::") {
		dualStack = true
		targetIP = netip.IPv6Unspecified()
	} else if local != "" {
		if ip, perr := netip.ParseAddr(local); perr == nil && ip.Unmap().Is6() {
			targetIP = netip.IPv6Unspecified()
		}
	}
	env, err := rawlink.DiscoverNetEnv(targetIP, s.iface, local, s.gatewayMAC)
	if err != nil {
		return err
	}
	link, err := rawlink.OpenLive(env.InterfaceName, rawlink.FilterSpec{
		IsServer:  true,
		DualStack: dualStack,
		LocalIP:   env.LocalIP,
		Port:      port,
	})
	if err != nil {
		return err
	}
	scope.Add(link.Close)
	cipher := s.cipher
	if cipher == "" {
		cipher = "chacha20-poly1305"
	}
	sc, err := faketcp.ListenServer(link, faketcp.ServerConfig{
		Env:            *env,
		ListenPort:     port,
		DualStack:      dualStack,
		PSK:            []byte(s.psk),
		Cipher:         cipher,
		TLS:            crypto.TLSOptions{Enabled: true, ServerNames: s.serverNames},
		VerifyChecksum: true,
		PendingLimit:   4096,
		PendingTimeout: fakeTCPTimeout,
		SessionTimeout: fakeTCPSessIdle,
	})
	if err != nil {
		return err
	}
	scope.Add(sc.Close)
	go s.serveFakeTCP(sc)
	return nil
}

func (s *server) serveFakeTCP(sc *faketcp.ServerConn) {
	var peersMu sync.Mutex
	peers := make(map[string]*fakeTCPServerLink)

	defer func() {
		peersMu.Lock()
		for _, pl := range peers {
			_ = pl.Close()
		}
		peersMu.Unlock()
	}()

	var buf [wire.MaxDatagramSize + 64]byte
	for {
		n, addr, err := sc.ReadFrom(buf[:])
		if err != nil {
			return
		}
		if n == 0 || buf[0] != wire.VersionM2 {
			continue
		}
		cp := make([]byte, n)
		copy(cp, buf[:n])
		key := addr.String()

		peersMu.Lock()
		pl := peers[key]
		if pl == nil {
			pl = newFakeTCPServerLink(sc, addr, func() {
				peersMu.Lock()
				delete(peers, key)
				peersMu.Unlock()
			})
			peers[key] = pl
			peersMu.Unlock()

			tr, err := newSession(pl, false, s.fec, s.cc)
			if err != nil {
				_ = pl.Close()
				continue
			}
			if err = configureSession(tr, s.sessionConfig()); err != nil {
				_ = tr.Close()
				_ = pl.Close()
				continue
			}
			ctx := log.ContextWithNewID(s.ctx)
			go func(peerAddr net.Addr, peerLink *fakeTCPServerLink) {
				defer peerLink.Close()
				go s.serveFakeTCPUDP(ctx, peerAddr, peerLink, tr)
				s.serveTCPStreams(ctx, peerAddr, tr)
			}(addr, pl)
		} else {
			peersMu.Unlock()
		}
		pl.deliver(cp)
	}
}

func (c *client) openFakeTCPMux(serverIP netip.Addr) (*faketcp.ClientMux, rawlink.NetEnv, error) {
	env, err := rawlink.DiscoverNetEnv(serverIP, c.iface, c.localIP, c.gatewayMAC)
	if err != nil {
		return nil, rawlink.NetEnv{}, err
	}
	link, err := rawlink.OpenLive(env.InterfaceName, rawlink.FilterSpec{
		IsServer: false,
		LocalIP:  env.LocalIP,
		RemoteIP: serverIP,
		Port:     c.addr.Port,
	})
	if err != nil {
		return nil, rawlink.NetEnv{}, err
	}
	return faketcp.NewClientMux(link, true), *env, nil
}

func (c *client) startFakeTCP(scope *adapter.Scope) error {
	var serverIP netip.Addr
	isDomain := c.addr.IsFqdn()
	if isDomain {
		rctx, cancel := context.WithTimeout(c.ctx, fakeTCPDNSResolveTimeout)
		ip, err := resolveFakeTCPServerIP(rctx, c.addr.Fqdn, c.localIP, netip.Addr{})
		cancel()
		if err != nil {
			return err
		}
		serverIP = ip
		if c.logger != nil {
			c.logger.Info("udpx faketcp resolved ", c.addr.Fqdn, " -> ", serverIP.String())
		}
	} else {
		serverIP = c.addr.Addr.Unmap()
	}
	mux, env, err := c.openFakeTCPMux(serverIP)
	if err != nil {
		return err
	}
	state := &fakeTCPClientState{
		mux:      mux,
		env:      env,
		serverIP: serverIP,
		isDomain: isDomain,
		openMux:  c.openFakeTCPMux,
	}
	scope.Add(state.close)
	c.fakeState = state
	if isDomain {
		go c.fakeTCPDNSRefreshLoop()
	}
	return nil
}

func (c *client) fakeTCPDNSRefreshLoop() {
	interval := fakeTCPDNSRefreshInterval
	if interval <= 0 {
		return
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-c.ctx.Done():
			return
		case <-ticker.C:
			c.refreshFakeTCPDNSOnce()
		}
	}
}

func (c *client) refreshFakeTCPDNSOnce() {
	state := c.fakeState
	if state == nil || !state.isDomain {
		return
	}
	curIP := state.currentIP()
	rctx, cancel := context.WithTimeout(c.ctx, fakeTCPDNSResolveTimeout)
	newIP, err := resolveFakeTCPServerIP(rctx, c.addr.Fqdn, c.localIP, curIP)
	cancel()
	if err != nil {
		if c.logger != nil {
			c.logger.Warn("udpx faketcp DNS refresh for ", c.addr.Fqdn, " failed: ", err)
		}
		return
	}
	if newIP == curIP {
		return
	}
	changed, oldMux, err := state.hotSwitch(newIP)
	if err != nil {
		if c.logger != nil {
			c.logger.Warn("udpx faketcp DNS hot-switch ", curIP, " -> ", newIP, " failed: ", err)
		}
		return
	}
	if !changed {
		return
	}
	if c.logger != nil {
		c.logger.Info("udpx faketcp DNS hot-switched ", c.addr.Fqdn, ": ", curIP, " -> ", newIP)
	}
	c.closePool()
	if oldMux != nil {
		_ = oldMux.Close()
	}
}

func (c *client) dialFakeTCPConn(ctx context.Context) (*faketcp.ClientConn, error) {
	cipher := c.cipher
	if cipher == "" {
		cipher = "chacha20-poly1305"
	}
	var lastErr error
	for attempt := range fakeTCPDialMaxAttempts {
		if ctx.Err() != nil {
			if lastErr != nil {
				return nil, lastErr
			}
			return nil, ctx.Err()
		}
		mux, env, serverIP, err := c.fakeState.snapshot()
		if err != nil {
			return nil, err
		}
		cfg := faketcp.ClientConfig{
			Env:               env,
			ServerIP:          serverIP,
			ServerPort:        c.addr.Port,
			PSK:               []byte(c.psk),
			Cipher:            cipher,
			TLS:               crypto.TLSOptions{Enabled: true, SNI: c.serverName},
			VerifyChecksum:    true,
			KeepaliveInterval: fakeTCPKeepalive,
			HandshakeTimeout:  fakeTCPDialAttemptWindow,
		}
		fc, err := faketcp.DialClientOnMux(ctx, mux, cfg)
		if err == nil {
			return fc, nil
		}
		lastErr = err
		if attempt+1 >= fakeTCPDialMaxAttempts || ctx.Err() != nil {
			break
		}
	}
	return nil, lastErr
}

func (c *client) dialFakeTCPSession(ctx context.Context) (*pooledSession, error) {
	if c.fakeState == nil {
		return nil, errors.New("udpx: faketcp client not started")
	}
	fc, err := c.dialFakeTCPConn(ctx)
	if err != nil {
		return nil, err
	}
	ftLink := newFakeTCPClientLink(fc)
	tr, err := newSession(ftLink, true, c.fec, c.cc)
	if err != nil {
		_ = ftLink.Close()
		return nil, err
	}
	if err = configureSession(tr, c.sessionConfig()); err != nil {
		_ = tr.Close()
		_ = ftLink.Close()
		return nil, err
	}
	_ = tr.SetZeroRTTOpen(true)
	return &pooledSession{
		tr:      tr,
		stripes: 1,
		closer:  ftLink,
		alive:   ftLink.alive,
		openSem: make(chan struct{}, 16),
	}, nil
}

func (s *server) serveFakeTCPUDP(ctx context.Context, peerAddr net.Addr, peerLink *fakeTCPServerLink, tr session.Experiment) {
	p := newPacketConnWithAddr(ctx, peerLink.sc.LocalAddr(), tr)
	b := buf.NewSize(1200)
	dst, err := p.ReadPacket(b)
	if err != nil {
		b.Release()
		return
	}
	md := adapter.InboundContext{
		Inbound:     s.Tag(),
		InboundType: Type,
		Source:      M.SocksaddrFromNet(peerAddr),
		Destination: dst,
	}
	s.router.RoutePacketConnectionEx(ctx, bufio.NewCachedPacketConn(p, b, dst), md, nil)
}

func (c *client) listenFakeTCPPacket(ctx context.Context) (net.PacketConn, error) {
	if c.fakeState == nil {
		return nil, errors.New("udpx: faketcp client not started")
	}
	fc, err := c.dialFakeTCPConn(ctx)
	if err != nil {
		return nil, err
	}
	ftLink := newFakeTCPClientLink(fc)
	tr, err := newSession(ftLink, true, c.fec, c.cc)
	if err != nil {
		_ = ftLink.Close()
		return nil, err
	}
	if err = configureSession(tr, c.sessionConfig()); err != nil {
		_ = tr.Close()
		_ = ftLink.Close()
		return nil, err
	}
	return newPacketConnWithAddr(c.ctx, fc.LocalAddr(), tr), nil
}
