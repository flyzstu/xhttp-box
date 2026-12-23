//go:build with_udpx

package udpx

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-box/common/listener"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/udpx/internal/contract"
	"github.com/sagernet/sing-box/protocol/udpx/internal/session"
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
	ctx          context.Context
	listener     *listener.Listener
	router       adapter.ConnectionRouterEx
	cfg          *tls.Config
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
	serverNames  []string
	listenIP     string
	listenPort   uint16

	stripeMu     sync.Mutex
	stripeGroups map[[16]byte]*stripeGroup
}

type stripeGroup struct {
	ml *multiLink
	tr session.Experiment
}

func RegisterInbound(r *inbound.Registry) {
	inbound.Register[InboundOptions](r, Type, func(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, o InboundOptions) (adapter.Inbound, error) {
		if err := validateTransport(o.Transport); err != nil {
			return nil, err
		}
		if err := validateSecurity(o.Security); err != nil {
			return nil, err
		}
		var cfg *tls.Config
		if o.Transport != "faketcp" {
			var err error
			cfg, err = o.config(true, "")
			if err != nil {
				return nil, err
			}
		} else if o.PSK == "" {
			return nil, errors.New("udpx: faketcp requires psk")
		}
		var listenIP string
		if o.Listen != nil {
			listenIP = o.Listen.Build(netip.IPv4Unspecified()).String()
		}
		return &server{
			Adapter:      inbound.NewAdapter(Type, tag),
			ctx:          ctx,
			router:       router,
			cfg:          cfg,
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
			serverNames:  o.ServerNames,
			listenIP:     listenIP,
			listenPort:   o.ListenPort,
			listener:     listener.New(listener.Options{Context: ctx, Logger: logger, Listen: o.ListenOptions}),
		}, nil
	})
}
func (s *server) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	if stage != adapter.StartStateStart {
		return nil
	}
	if s.transport == "faketcp" {
		return s.startFakeTCP(scope)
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
	info, err := serverHandshake(s.ctx, q)
	if err != nil {
		q.CloseWithError(1, "setup failed")
		return
	}
	if !s.outerCC {
		q.SetCongestionControl(newPassthroughCC())
	}
	ctx := log.ContextWithNewID(s.ctx)
	md := adapter.InboundContext{Inbound: s.Tag(), InboundType: Type, Source: M.SocksaddrFromNet(q.RemoteAddr())}
	if q.ConnectionState().TLS.NegotiatedProtocol == udpALPN {
		tr, err := newSession(link{q}, false, s.fec, s.cc)
		if err != nil {
			q.CloseWithError(1, "setup failed")
			return
		}
		if err = configureSession(tr, s.sessionConfig()); err != nil {
			_ = tr.Close()
			q.CloseWithError(1, "setup failed")
			return
		}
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
	if info.stripeTotal <= 1 {
		tr, err := newSession(link{q}, false, s.fec, s.cc)
		if err != nil {
			q.CloseWithError(1, "setup failed")
			return
		}
		if err = configureSession(tr, s.sessionConfig()); err != nil {
			_ = tr.Close()
			q.CloseWithError(1, "setup failed")
			return
		}
		s.serveTCPStreams(ctx, q.RemoteAddr(), tr)
		return
	}
	s.attachStripe(q, info, ctx)
}

func (s *server) sessionConfig() Security {
	return Security{BrutalMbps: s.brutalMbps, PathStrategy: s.pathStrategy, FECPolicy: s.fecPolicy, PathExplore: s.pathExplore}
}

func (s *server) serveTCPStreams(ctx context.Context, source net.Addr, tr session.Experiment) {
	defer tr.Close()
	for {
		st, err := tr.AcceptStream(s.ctx)
		if err != nil {
			return
		}
		md := adapter.InboundContext{Inbound: s.Tag(), InboundType: Type, Source: M.SocksaddrFromNet(source)}
		go s.handleTCPStream(ctx, st, md)
	}
}

func (s *server) handleTCPStream(ctx context.Context, st contract.Stream, md adapter.InboundContext) {
	st.SetReadDeadline(time.Now().Add(setupTimeout))
	dst, err := M.SocksaddrSerializer.ReadAddrPort(st)
	if err != nil || !dst.IsValid() || dst.Port == 0 {
		st.Close()
		return
	}
	st.SetReadDeadline(time.Time{})
	md.Destination = dst
	s.router.RouteConnectionEx(ctx, st, md, nil)
}

func (s *server) attachStripe(q *quic.Conn, info handshakeInfo, ctx context.Context) {
	s.stripeMu.Lock()
	if s.stripeGroups == nil {
		s.stripeGroups = make(map[[16]byte]*stripeGroup)
	}
	group := s.stripeGroups[info.sessionID]
	s.stripeMu.Unlock()
	if group != nil {
		group.ml.replace(q, uint16(info.stripeIndex), stripeDrainGrace)
		return
	}
	ml := newMultiLink()
	tr, err := newSession(ml, false, s.fec, s.cc)
	if err != nil {
		ml.Close()
		q.CloseWithError(1, "setup failed")
		return
	}
	if err = tr.SetActivePaths(int(info.stripeTotal)); err != nil {
		_ = tr.Close()
		ml.Close()
		q.CloseWithError(1, "setup failed")
		return
	}
	if err = configureSession(tr, s.sessionConfig()); err != nil {
		_ = tr.Close()
		ml.Close()
		q.CloseWithError(1, "setup failed")
		return
	}
	group = &stripeGroup{ml: ml, tr: tr}
	s.stripeMu.Lock()
	if s.stripeGroups == nil {
		s.stripeGroups = make(map[[16]byte]*stripeGroup)
	}
	existing := s.stripeGroups[info.sessionID]
	if existing != nil {
		s.stripeMu.Unlock()
		tr.Close()
		ml.Close()
		existing.ml.replace(q, uint16(info.stripeIndex), stripeDrainGrace)
		return
	}
	s.stripeGroups[info.sessionID] = group
	s.stripeMu.Unlock()
	ml.attach(q, uint16(info.stripeIndex))
	go s.serveTCPStreams(ctx, q.RemoteAddr(), tr)
	go func(id [16]byte, g *stripeGroup) {
		<-g.ml.Done()
		s.stripeMu.Lock()
		if s.stripeGroups[id] == g {
			delete(s.stripeGroups, id)
		}
		s.stripeMu.Unlock()
		_ = g.tr.Close()
	}(info.sessionID, group)
}

func (s *server) stripeGroupCount() int {
	s.stripeMu.Lock()
	defer s.stripeMu.Unlock()
	return len(s.stripeGroups)
}

func (s *server) stripeGroup(id [16]byte) *stripeGroup {
	s.stripeMu.Lock()
	defer s.stripeMu.Unlock()
	return s.stripeGroups[id]
}
