//go:build with_udpx

package udpx

import (
	"context"
	"crypto/tls"
	"net"
	"sync"
	"time"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/dialer"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/udpx/internal/session"
	"github.com/sagernet/sing/common/bufio"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

type OutboundOptions struct {
	option.DialerOptions
	option.ServerOptions
	Security
	ServerName string `json:"server_name"`
}
type client struct {
	outbound.Adapter
	cfg    *tls.Config
	dial   N.Dialer
	addr   M.Socksaddr
	fec    bool
	active sync.Map
	ctx    context.Context
	cancel context.CancelFunc
}

func RegisterOutbound(r *outbound.Registry) {
	outbound.Register[OutboundOptions](r, Type, func(ctx context.Context, _ adapter.Router, _ log.ContextLogger, tag string, o OutboundOptions) (adapter.Outbound, error) {
		cfg, err := o.config(false, o.ServerName)
		if err != nil {
			return nil, err
		}
		dst := o.ServerOptions.Build()
		if !dst.IsIP() || dst.Port == 0 {
			return nil, net.InvalidAddrError("udpx: server IP and port required")
		}
		d, err := dialer.New(ctx, o.DialerOptions, false)
		if err != nil {
			return nil, err
		}
		lifetime, cancel := context.WithCancel(ctx)
		return &client{Adapter: outbound.NewAdapterWithDialerOptions(Type, tag, []string{N.NetworkTCP, N.NetworkUDP}, o.DialerOptions), cfg: cfg, dial: d, addr: dst, fec: o.FEC, ctx: lifetime, cancel: cancel}, nil
	})
}
func (c *client) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	if stage == adapter.StartStateStart {
		scope.Add(func() error { c.cancel(); return nil })
	}
	return nil
}

type paths struct {
	sync.Mutex
	sockets []*quic.Transport
}

func closeSocket(t *quic.Transport) { t.Close(); t.Conn.Close() }
func (c *client) connect(ctx context.Context, alpn string) (*quic.Conn, session.Experiment, error) {
	ctx, cancel := context.WithTimeout(ctx, setupTimeout)
	defer cancel()
	stop := context.AfterFunc(c.ctx, cancel)
	defer stop()
	pc, err := c.dial.ListenPacket(ctx, c.addr)
	if err != nil {
		return nil, nil, err
	}
	t := &quic.Transport{Conn: pc}
	cfg := c.cfg.Clone()
	cfg.NextProtos = []string{alpn}
	q, err := t.Dial(ctx, c.addr.UDPAddr(), cfg, settings())
	if err != nil {
		closeSocket(t)
		return nil, nil, err
	}
	paths := &paths{sockets: []*quic.Transport{t}}
	c.active.Store(q, paths)
	shutdown := context.AfterFunc(c.ctx, func() { q.CloseWithError(0, "") })
	context.AfterFunc(q.Context(), func() {
		shutdown()
		c.active.Delete(q)
		paths.Lock()
		defer paths.Unlock()
		for _, socket := range paths.sockets {
			closeSocket(socket)
		}
	})
	tr, err := establish(ctx, q, true, c.fec)
	if err != nil {
		q.CloseWithError(1, "setup failed")
		return nil, nil, err
	}
	return q, tr, nil
}
func (c *client) InterfaceUpdated(ctx context.Context) {
	c.active.Range(func(k, v any) bool { go c.migrate(ctx, k.(*quic.Conn), v.(*paths)); return true })
}
func (c *client) migrate(ctx context.Context, q *quic.Conn, p *paths) error {
	if !p.TryLock() {
		return session.ErrBusy
	}
	defer p.Unlock()
	if q.Context().Err() != nil || len(p.sockets) >= 4 {
		return session.ErrBusy
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	pc, err := c.dial.ListenPacket(ctx, c.addr)
	if err != nil {
		return err
	}
	t := &quic.Transport{Conn: pc}
	path, err := q.AddPath(t)
	if err == nil {
		err = path.Probe(ctx)
	}
	if err == nil {
		err = path.Switch()
	}
	if err != nil {
		if path != nil {
			path.Close()
		}
		closeSocket(t)
		return err
	}
	// Keep old CID mappings alive for delayed packets, bounded per connection.
	p.sockets = append(p.sockets, t)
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
		_, tr, err := c.connect(ctx, tcpALPN)
		if err != nil {
			return nil, err
		}
		st, err := tr.OpenStream(ctx)
		if err != nil {
			tr.Close()
			return nil, err
		}
		if err = M.SocksaddrSerializer.WriteAddrPort(st, dst); err != nil {
			tr.Close()
			return nil, err
		}
		return &ownedStream{st, tr}, nil
	default:
		return nil, net.UnknownNetworkError(network)
	}
}
func (c *client) ListenPacket(ctx context.Context, _ M.Socksaddr) (net.PacketConn, error) {
	q, tr, err := c.connect(ctx, udpALPN)
	if err != nil {
		return nil, err
	}
	return newPacketConn(link{q}, tr), nil
}
