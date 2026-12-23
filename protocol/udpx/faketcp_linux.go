//go:build linux && with_udpx

package udpx

import (
	"context"
	"errors"
	"net"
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
	fakeTCPSessIdle  = 120 * time.Second
	fakeTCPInboxSize = 256
)

type fakeTCPClientState struct {
	mux      *faketcp.ClientMux
	env      rawlink.NetEnv
	serverIP [4]byte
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
	env, err := rawlink.DiscoverNetEnv([4]byte{}, s.iface, local, s.gatewayMAC)
	if err != nil {
		return err
	}
	link, err := rawlink.OpenLive(env.InterfaceName, rawlink.FilterSpec{
		IsServer: true,
		LocalIP:  env.LocalIP,
		Port:     port,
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

func (c *client) startFakeTCP(scope *adapter.Scope) error {
	ip4 := c.addr.Addr.As4()
	env, err := rawlink.DiscoverNetEnv(ip4, c.iface, c.localIP, c.gatewayMAC)
	if err != nil {
		return err
	}
	link, err := rawlink.OpenLive(env.InterfaceName, rawlink.FilterSpec{
		IsServer: false,
		LocalIP:  env.LocalIP,
		RemoteIP: ip4,
		Port:     c.addr.Port,
	})
	if err != nil {
		return err
	}
	mux := faketcp.NewClientMux(link, true)
	scope.Add(mux.Close)
	c.fakeState = &fakeTCPClientState{
		mux:      mux,
		env:      *env,
		serverIP: ip4,
	}
	return nil
}

func (c *client) dialFakeTCPConn(ctx context.Context) (*faketcp.ClientConn, error) {
	cipher := c.cipher
	if cipher == "" {
		cipher = "chacha20-poly1305"
	}
	cfg := faketcp.ClientConfig{
		Env:               c.fakeState.env,
		ServerIP:          c.fakeState.serverIP,
		ServerPort:        c.addr.Port,
		PSK:               []byte(c.psk),
		Cipher:            cipher,
		TLS:               crypto.TLSOptions{Enabled: true, SNI: c.serverName},
		VerifyChecksum:    true,
		KeepaliveInterval: fakeTCPKeepalive,
		HandshakeTimeout:  fakeTCPDialAttemptWindow,
	}
	var lastErr error
	for attempt := range fakeTCPDialMaxAttempts {
		if ctx.Err() != nil {
			if lastErr != nil {
				return nil, lastErr
			}
			return nil, ctx.Err()
		}
		fc, err := faketcp.DialClientOnMux(ctx, c.fakeState.mux, cfg)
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
