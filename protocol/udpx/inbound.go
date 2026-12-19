//go:build with_udpx

package udpx

import (
	"context"
	"crypto/tls"
	"time"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-box/common/listener"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	M "github.com/sagernet/sing/common/metadata"
)

const Type = "udpx"

type InboundOptions struct {
	option.ListenOptions
	Security
}
type server struct {
	inbound.Adapter
	ctx      context.Context
	listener *listener.Listener
	router   adapter.ConnectionRouterEx
	cfg      *tls.Config
	fec      bool
}

func RegisterInbound(r *inbound.Registry) {
	inbound.Register[InboundOptions](r, Type, func(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, o InboundOptions) (adapter.Inbound, error) {
		cfg, err := o.config(true, "")
		if err != nil {
			return nil, err
		}
		return &server{Adapter: inbound.NewAdapter(Type, tag), ctx: ctx, router: router, cfg: cfg, fec: o.FEC, listener: listener.New(listener.Options{Context: ctx, Logger: logger, Listen: o.ListenOptions})}, nil
	})
}
func (s *server) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	if stage != adapter.StartStateStart {
		return nil
	}
	pc, err := s.listener.ListenUDP()
	if err != nil {
		return err
	}
	scope.Add(s.listener.Close)
	l, err := quic.Listen(pc, s.cfg, settings())
	if err != nil {
		return err
	}
	scope.Add(l.Close)
	go func() {
		for {
			q, err := l.Accept(s.ctx)
			if err != nil {
				return
			}
			go s.serve(q)
		}
	}()
	return nil
}
func (s *server) serve(q *quic.Conn) {
	tr, err := establish(s.ctx, q, false, s.fec)
	if err != nil {
		q.CloseWithError(1, "setup failed")
		return
	}
	ctx := log.ContextWithNewID(s.ctx)
	md := adapter.InboundContext{Inbound: s.Tag(), InboundType: Type, Source: M.SocksaddrFromNet(q.RemoteAddr())}
	if q.ConnectionState().TLS.NegotiatedProtocol == udpALPN {
		p := newPacketConn(link{q}, tr)
		p.SetReadDeadline(time.Now().Add(setupTimeout))
		conn := p
		b := buf.NewSize(1200)
		md.Destination, err = conn.ReadPacket(b)
		if err != nil {
			b.Release()
			p.Close()
			return
		}
		p.SetReadDeadline(time.Time{})
		s.router.RoutePacketConnectionEx(ctx, bufio.NewCachedPacketConn(conn, b, md.Destination), md, nil)
		return
	}
	wait, cancel := context.WithTimeout(s.ctx, setupTimeout)
	defer cancel()
	st, err := tr.AcceptStream(wait)
	if err != nil {
		tr.Close()
		return
	}
	st.SetReadDeadline(time.Now().Add(setupTimeout))
	md.Destination, err = M.SocksaddrSerializer.ReadAddrPort(st)
	if err != nil || !md.Destination.IsValid() || md.Destination.Port == 0 {
		tr.Close()
		return
	}
	st.SetReadDeadline(time.Time{})
	s.router.RouteConnectionEx(ctx, &ownedStream{st, tr}, md, nil)
}
