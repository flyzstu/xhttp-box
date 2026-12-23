//go:build linux && with_kcp_over_tcp

package kcpovertcp

import (
	"context"
	"net"
	"net/netip"
	"os"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/protocol/internal/crypto"
	"github.com/sagernet/sing-box/protocol/internal/faketcp"
	"github.com/sagernet/sing-box/protocol/internal/rawlink"
	"github.com/sagernet/sing-box/protocol/internal/socks5"
	"github.com/sagernet/sing-box/protocol/kcpovertcp/internal/config"
	"github.com/sagernet/sing-box/protocol/kcpovertcp/internal/tunnel"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

const Type = "kcp-over-tcp"

type Options struct {
	PSK string `json:"psk"`
	// Interface and LocalIP are optional discovery overrides for hosts whose
	// veth/route table cannot answer for them.
	Interface  string `json:"interface,omitempty"`
	LocalIP    string `json:"local_ip,omitempty"`
	ServerName string `json:"server_name"`
	Mode       string `json:"mode,omitempty"`
	MTU        int    `json:"mtu,omitempty"`
	Window     int    `json:"window,omitempty"`
	Data       int    `json:"data_shards,omitempty"`
	Parity     int    `json:"parity_shards,omitempty"`
}
type ClientOptions struct {
	Options
	Server      string `json:"server"`
	Port        uint16 `json:"server_port"`
	Connections int    `json:"conn_num,omitempty"`
	// GatewayMAC overrides ARP/neighbor discovery for the outbound next hop.
	GatewayMAC string `json:"gateway_mac,omitempty"`
}
type ServerOptions struct {
	Options
	Listen string `json:"listen"`
	Port   uint16 `json:"listen_port"`
}

func (o Options) build(mode, host string, port uint16, n int, gatewayMAC string) (*config.Config, error) {
	if net.ParseIP(host).To4() == nil || port == 0 || o.ServerName == "" || len(o.PSK) < 16 || n < 0 || n > 32 || o.Window < 0 || o.Window > 65535 || o.Data > 255 || o.Parity > 255 || o.Data+o.Parity > 255 {
		return nil, E.New("invalid KCP endpoint, secret, name, window, shard or pool size")
	}
	if o.LocalIP != "" && net.ParseIP(o.LocalIP).To4() == nil {
		return nil, E.New("invalid local_ip ", o.LocalIP)
	}
	if gatewayMAC != "" {
		if mac, err := net.ParseMAC(gatewayMAC); err != nil || len(mac) != 6 {
			return nil, E.New("invalid gateway_mac ", gatewayMAC)
		}
	}

	addr := M.Socksaddr{Addr: M.ParseSocksaddr(host).Addr, Port: port}.String()
	c := &config.Config{Mode: mode, Interface: o.Interface, LocalIP: o.LocalIP, GatewayMAC: gatewayMAC, PSK: o.PSK, ConnNum: n, TLS: config.TLSConfig{Enabled: true, SNI: o.ServerName, ServerNames: []string{o.ServerName}}, KCP: config.KCPConfig{Mode: o.Mode, MTU: o.MTU, SndWnd: o.Window, RcvWnd: o.Window, DataShards: o.Data, ParityShards: o.Parity}}
	if mode == "client" {
		c.ServerAddr = addr
	} else {
		c.ListenAddr = addr
	}
	c.ApplyDefaults()
	return c, c.Validate(mode)
}

type client struct {
	outbound.Adapter
	logger log.ContextLogger
	cfg    *config.Config
	pool   *tunnel.ClientPool
	ctx    context.Context
	stats  *Stats
}

// Stats exposes the live counters for this outbound.
func (c *client) Stats() *Stats {
	return c.stats
}

func RegisterOutbound(r *outbound.Registry) {
	outbound.Register[ClientOptions](r, Type, func(_ context.Context, _ adapter.Router, logger log.ContextLogger, tag string, o ClientOptions) (adapter.Outbound, error) {
		c, err := o.build("client", o.Server, o.Port, o.Connections, o.GatewayMAC)
		if err != nil {
			return nil, err
		}
		return &client{Adapter: outbound.NewAdapter(Type, tag, []string{N.NetworkTCP, N.NetworkUDP}, nil), logger: logger, cfg: c, stats: new(Stats)}, nil
	})
}

func (c *client) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	if stage != adapter.StartStateStart {
		return nil
	}
	cfg := c.cfg
	ip, port, err := config.ParseIPv4HostPort(cfg.ServerAddr)
	if err != nil {
		return E.Cause(err, Type, ": invalid server address")
	}
	serverIP := netip.AddrFrom4(ip)
	env, err := rawlink.DiscoverNetEnv(serverIP, cfg.Interface, cfg.LocalIP, cfg.GatewayMAC)
	if err != nil {
		return E.Cause(err, Type, ": network discovery")
	}
	link, err := rawlink.OpenLive(env.InterfaceName, rawlink.FilterSpec{LocalIP: env.LocalIP, RemoteIP: serverIP, Port: port})
	if err != nil {
		return err
	}
	mux := faketcp.NewClientMux(link, true)
	scope.Add(mux.Close)
	ctx, cancel := context.WithCancel(context.Background())
	pool, err := tunnel.NewClientPool(func(d context.Context) (*faketcp.ClientConn, error) {
		return faketcp.DialClientOnMux(d, mux, faketcp.ClientConfig{Env: *env, ServerIP: serverIP, ServerPort: port, PSK: []byte(cfg.PSK), Cipher: cfg.Cipher, TLS: crypto.TLSOptions{Enabled: true, SNI: cfg.TLS.SNI, ALPN: cfg.TLS.ALPN, Fingerprint: cfg.TLS.Fingerprint}, VerifyChecksum: true, KeepaliveInterval: cfg.KeepaliveInterval, HandshakeTimeout: cfg.PendingTimeout, Hooks: c.stats.Hooks()})
	}, cfg, func() { c.stats.Reconnects.Add(1) })
	if err != nil {
		cancel()
		return err
	}
	c.pool = pool
	c.ctx = ctx
	go c.stats.sampleLoop(ctx)
	go c.stats.logReports(ctx, c.logger)
	scope.Add(func() error { cancel(); return pool.Close() })
	return nil
}

func (c *client) open(ctx context.Context, cmd byte, target string) (net.Conn, error) {
	if c.pool == nil {
		return nil, net.ErrClosed
	}
	d, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	stop := context.AfterFunc(c.ctx, cancel)
	defer stop()
	s, err := c.pool.OpenStream(d)
	if err != nil {
		return nil, err
	}

	until, _ := d.Deadline()
	s.SetWriteDeadline(until)
	interrupt := context.AfterFunc(d, func() { s.Close() })
	err = socks5.WriteStreamHeader(s, cmd, target)
	if !interrupt() || d.Err() != nil {
		err = d.Err()
	}
	if err != nil {
		s.Close()
		return nil, err
	}
	s.SetWriteDeadline(time.Time{})
	return s, nil
}

func (c *client) DialContext(ctx context.Context, network string, dst M.Socksaddr) (net.Conn, error) {
	switch N.NetworkName(network) {
	case N.NetworkTCP:
		return c.open(ctx, socks5.CmdTCP, dst.String())
	case N.NetworkUDP:
		p, err := c.ListenPacket(ctx, dst)
		if err != nil {
			return nil, err
		}
		return bufio.NewBindPacketConn(p, dst), nil
	}
	return nil, os.ErrInvalid
}

func (c *client) ListenPacket(ctx context.Context, _ M.Socksaddr) (net.PacketConn, error) {
	if c.pool == nil {
		return nil, net.ErrClosed
	}
	return newUDPBindConn(ctx, c.open), nil
}

type server struct {
	inbound.Adapter
	cfg    *config.Config
	router adapter.Router
	logger log.ContextLogger
	ctx    context.Context
	stats  *Stats
}

// Stats exposes the live counters for this inbound.
func (s *server) Stats() *Stats {
	return s.stats
}

func RegisterInbound(r *inbound.Registry) {
	inbound.Register[ServerOptions](r, Type, func(ctx context.Context, router adapter.Router, l log.ContextLogger, tag string, o ServerOptions) (adapter.Inbound, error) {
		cfg, err := o.build("server", o.Listen, o.Port, 1, "")
		if err != nil {
			return nil, err
		}
		return &server{Adapter: inbound.NewAdapter(Type, tag), cfg: cfg, router: router, logger: l, ctx: ctx, stats: new(Stats)}, nil
	})
}

func (s *server) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	if stage != adapter.StartStateStart {
		return nil
	}
	c := s.cfg
	ip, port, err := config.ParseIPv4HostPort(c.ListenAddr)
	if err != nil {
		return err
	}
	local := c.LocalIP
	if local == "" && ip != ([4]byte{}) {
		local = net.IP(ip[:]).String()
	}
	env, err := rawlink.DiscoverNetEnv(netip.IPv4Unspecified(), c.Interface, local, "")
	if err != nil {
		return E.Cause(err, Type, ": network discovery for ", c.ListenAddr)
	}
	link, err := rawlink.OpenLive(env.InterfaceName, rawlink.FilterSpec{IsServer: true, LocalIP: env.LocalIP, Port: port})
	if err != nil {
		return err
	}
	scope.Add(link.Close)
	fc, err := faketcp.ListenServer(link, faketcp.ServerConfig{Env: *env, ListenPort: port, PSK: []byte(c.PSK), Cipher: c.Cipher, TLS: crypto.TLSOptions{Enabled: true, ServerNames: c.TLS.ServerNames}, VerifyChecksum: true, PendingLimit: c.PendingLimit, PendingTimeout: c.PendingTimeout, SessionTimeout: c.SessionTimeout, Hooks: s.stats.Hooks()})
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(s.ctx)
	srv, err := tunnel.NewServer(fc, c, func(conn net.Conn) { s.handle(ctx, conn) })
	if err != nil {
		cancel()
		fc.Close()
		return err
	}
	go s.stats.sampleLoop(ctx)
	go s.stats.logReports(ctx, s.logger)
	done := make(chan struct{})
	go func() {
		defer close(done)
		if e := srv.Serve(ctx); e != nil {
			s.logger.Error(e)
		}
	}()
	scope.Add(func() error { cancel(); err := srv.Close(); <-done; return err })
	return nil
}

func (s *server) handle(ctx context.Context, conn net.Conn) {
	conn.SetReadDeadline(time.Now().Add(15 * time.Second))
	cmd, target, err := socks5.ReadStreamHeader(conn)
	if err != nil {
		conn.Close()
		return
	}
	md := adapter.InboundContext{Inbound: s.Tag(), InboundType: Type, Source: M.SocksaddrFromNet(conn.RemoteAddr())}
	// The header's target is the request's address only for a TCP stream. For
	// a UDP association it names where the client sends its datagrams, not
	// where they go: the router must pick the remote from the first datagram's
	// own target, so the header target is deliberately dropped here.
	if cmd == socks5.CmdTCP {
		md.Destination = M.ParseSocksaddr(target)
		conn.SetReadDeadline(time.Time{})
		s.router.RouteConnectionEx(ctx, conn, md, nil)
		return
	}
	assoc := &association{conn: conn}
	b := buf.NewSize(socks5.MaxUDPPayload)
	md.Destination, err = assoc.ReadPacket(b)
	if err != nil {
		b.Release()
		conn.Close()
		return
	}
	conn.SetReadDeadline(time.Time{})
	s.router.RoutePacketConnectionEx(ctx, bufio.NewCachedPacketConn(assoc, b, md.Destination), md, nil)
}
