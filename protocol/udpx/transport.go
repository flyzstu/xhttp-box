//go:build with_udpx

package udpx

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/quic-go/congestion"
	"github.com/sagernet/quic-go/monotime"
	"github.com/sagernet/sing-box/protocol/udpx/internal/contract"
	"github.com/sagernet/sing-box/protocol/udpx/internal/session"
	"github.com/sagernet/sing-box/protocol/udpx/internal/wire"
)

const (
	tcpALPN      = "udpx/3/tcp"
	udpALPN      = "udpx/3/udp"
	setupTimeout = 10 * time.Second

	handshakeVersionSize = 1
	handshakeMetaSize    = 18
	handshakeSize        = handshakeVersionSize + handshakeMetaSize
	maxStripes           = 8

	passthroughCwnd congestion.ByteCount = 4 * 1024 * 1024
)

type Security struct {
	CertificatePath string `json:"certificate_path"`
	KeyPath         string `json:"key_path"`
	CAPath          string `json:"ca_path"`
	FEC             bool   `json:"fec,omitempty"`
	// OuterCC keeps QUIC's own congestion controller on the outer connection.
	// By default it is disabled so congestion control and pacing are owned by
	// the inner UDPX session only.
	OuterCC bool `json:"outer_cc,omitempty"`
	// CC selects the inner congestion controller ("cubic", "bbr", or "brutal").
	CC string `json:"cc,omitempty"`
	// Transport selects the outer carrier: "" / "quic" (default) or "faketcp".
	Transport   string   `json:"transport,omitempty"`
	PSK         string   `json:"psk,omitempty"`
	Cipher      string   `json:"cipher,omitempty"`
	Interface   string   `json:"interface,omitempty"`
	LocalIP     string   `json:"local_ip,omitempty"`
	GatewayMAC  string   `json:"gateway_mac,omitempty"`
	ServerNames []string `json:"server_names,omitempty"`
}

func validateTransport(transport string) error {
	switch transport {
	case "", "quic", "faketcp":
		return nil
	default:
		return fmt.Errorf("udpx: invalid transport %q (expected \"quic\" or \"faketcp\")", transport)
	}
}

func (o Security) config(server bool, name string) (*tls.Config, error) {
	cert, err := tls.LoadX509KeyPair(o.CertificatePath, o.KeyPath)
	if err != nil {
		return nil, err
	}
	pem, err := os.ReadFile(o.CAPath)
	if err != nil {
		return nil, err
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem) {
		return nil, errors.New("udpx: invalid CA")
	}
	cfg := &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}, SessionTicketsDisabled: true}
	if server {
		cfg.ClientAuth = tls.RequireAndVerifyClientCert
		cfg.ClientCAs = roots
		cfg.NextProtos = []string{tcpALPN, udpALPN}
	} else {
		if name == "" {
			return nil, errors.New("udpx: server_name required")
		}
		cfg.RootCAs = roots
		cfg.ServerName = name
	}
	return cfg, nil
}
func settings() *quic.Config {
	return &quic.Config{EnableDatagrams: true, InitialPacketSize: 1280, MaxIncomingStreams: 1, MaxIncomingUniStreams: -1, HandshakeIdleTimeout: setupTimeout, MaxIdleTimeout: 100 * time.Second, DisablePathManager: true}
}

type clock struct{}
type timer struct{ *time.Timer }

func (clock) Now() time.Time                          { return time.Now() }
func (clock) NewTimer(d time.Duration) contract.Timer { return timer{time.NewTimer(d)} }
func (t timer) C() <-chan time.Time                   { return t.Timer.C }

// passthroughCC is a fixed, generous congestion window without pacing or
// multiplicative decrease. The inner UDPX session already controls congestion
// and pacing; letting the outer QUIC connection react to loss would apply a
// second, independent controller on the same path.
type passthroughCC struct{}

var _ congestion.CongestionControl = (*passthroughCC)(nil)

func newPassthroughCC() *passthroughCC { return &passthroughCC{} }

func (p *passthroughCC) SetRTTStatsProvider(congestion.RTTStatsProvider) {}
func (p *passthroughCC) TimeUntilSend(congestion.ByteCount) monotime.Time {
	return 0
}
func (p *passthroughCC) HasPacingBudget(monotime.Time) bool { return true }
func (p *passthroughCC) OnPacketSent(monotime.Time, congestion.ByteCount, congestion.PacketNumber, congestion.ByteCount, bool) {
}
func (p *passthroughCC) CanSend(bytesInFlight congestion.ByteCount) bool {
	return bytesInFlight < passthroughCwnd
}
func (p *passthroughCC) MaybeExitSlowStart() {}
func (p *passthroughCC) OnPacketAcked(congestion.PacketNumber, congestion.ByteCount, congestion.ByteCount, monotime.Time) {
}
func (p *passthroughCC) OnCongestionEvent(congestion.PacketNumber, congestion.ByteCount, congestion.ByteCount) {
}
func (p *passthroughCC) OnRetransmissionTimeout(bool)            {}
func (p *passthroughCC) SetMaxDatagramSize(congestion.ByteCount) {}
func (p *passthroughCC) InSlowStart() bool                       { return false }
func (p *passthroughCC) InRecovery() bool                        { return false }
func (p *passthroughCC) GetCongestionWindow() congestion.ByteCount {
	return passthroughCwnd
}

type link struct{ q *quic.Conn }

func (l link) Close() error { return l.q.CloseWithError(0, "") }
func (l link) Send(ctx context.Context, p contract.Packet) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if len(p.Bytes) > wire.MaxDatagramSize {
		return net.ErrClosed
	}
	// QUIC queues can block when the path stops draining.
	stop := context.AfterFunc(ctx, func() { l.Close() })
	defer stop()
	if err := l.q.SendDatagram(p.Bytes); err != nil {
		l.Close()
		return errors.Join(net.ErrClosed, err)
	}
	return nil
}
func (l link) Receive(ctx context.Context) (contract.Packet, error) {
	for {
		b, err := l.q.ReceiveDatagram(ctx)
		if err != nil {
			return contract.Packet{}, err
		}
		if len(b) > 0 && b[0] == wire.VersionM2 {
			return contract.Packet{Bytes: b}, nil
		}
	}
}

// multiLink is a PacketIO that stripes one logical UDPX session over several
// independent QUIC connections (separate UDP five-tuples).
type multiLink struct {
	ctx      context.Context
	cancel   context.CancelCauseFunc
	inbox    chan contract.Packet
	done     chan struct{}
	stopOnce sync.Once

	mu     sync.Mutex
	closed bool
	conns  []*multiConn
	next   atomic.Uint64
	wg     sync.WaitGroup
}

type multiConn struct {
	q          *quic.Conn
	path       uint16
	closed     atomic.Bool
	draining   atomic.Bool
	drainTimer *time.Timer
	sent       atomic.Uint64
	recv       atomic.Uint64
}

const multiLinkInbox = 256

var stripeDrainGrace = 5 * time.Second

func newMultiLink() *multiLink {
	ctx, cancel := context.WithCancelCause(context.Background())
	return &multiLink{
		ctx:    ctx,
		cancel: cancel,
		inbox:  make(chan contract.Packet, multiLinkInbox),
		done:   make(chan struct{}),
	}
}

func (ml *multiLink) attach(q *quic.Conn, path uint16) bool {
	mc := &multiConn{q: q, path: path}
	ml.mu.Lock()
	if ml.closed {
		ml.mu.Unlock()
		q.CloseWithError(0, "")
		return false
	}
	ml.conns = append(ml.conns, mc)
	ml.wg.Add(1)
	ml.mu.Unlock()
	go ml.readLoop(mc)
	return true
}

func (ml *multiLink) replace(q *quic.Conn, path uint16, grace time.Duration) bool {
	mc := &multiConn{q: q, path: path}
	ml.mu.Lock()
	if ml.closed {
		ml.mu.Unlock()
		q.CloseWithError(0, "")
		return false
	}
	var replaced []*multiConn
	for _, old := range ml.conns {
		if old.path == path && !old.closed.Load() {
			old.draining.Store(true)
			replaced = append(replaced, old)
		}
	}
	ml.conns = append(ml.conns, mc)
	for _, old := range replaced {
		if old.drainTimer != nil {
			old.drainTimer.Stop()
		}
		old := old
		old.drainTimer = time.AfterFunc(grace, func() { ml.expireConn(old) })
	}
	ml.wg.Add(1)
	ml.mu.Unlock()
	go ml.readLoop(mc)
	return true
}

func (ml *multiLink) expireConn(mc *multiConn) {
	if mc.closed.CompareAndSwap(false, true) {
		mc.q.CloseWithError(0, "")
	}
	ml.mu.Lock()
	for i, c := range ml.conns {
		if c == mc {
			ml.conns = append(ml.conns[:i], ml.conns[i+1:]...)
			break
		}
	}
	mc.drainTimer = nil
	ml.mu.Unlock()
	ml.connGone()
}

func (ml *multiLink) readLoop(mc *multiConn) {
	defer ml.wg.Done()
	defer func() {
		mc.closed.Store(true)
		ml.connGone()
	}()
	for {
		b, err := mc.q.ReceiveDatagram(ml.ctx)
		if err != nil {
			return
		}
		if len(b) == 0 || b[0] != wire.VersionM2 {
			continue
		}
		mc.recv.Add(1)
		select {
		case ml.inbox <- contract.Packet{Path: mc.path, Bytes: b}:
		case <-ml.ctx.Done():
			return
		}
	}
}

func (ml *multiLink) connGone() {
	ml.mu.Lock()
	alive := false
	for _, mc := range ml.conns {
		if !mc.closed.Load() {
			alive = true
			break
		}
	}
	ml.mu.Unlock()
	if !alive {
		ml.shutdown(net.ErrClosed)
	}
}

func (ml *multiLink) shutdown(cause error) {
	ml.stopOnce.Do(func() {
		if cause == nil {
			cause = net.ErrClosed
		}
		ml.mu.Lock()
		ml.closed = true
		ml.mu.Unlock()
		ml.cancel(cause)
		close(ml.done)
	})
}

func (ml *multiLink) Send(ctx context.Context, pkt contract.Packet) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if len(pkt.Bytes) > wire.MaxDatagramSize {
		return net.ErrClosed
	}
	ml.mu.Lock()
	if ml.closed {
		ml.mu.Unlock()
		return net.ErrClosed
	}
	var preferred *multiConn
	conns := make([]*multiConn, 0, len(ml.conns))
	for _, mc := range ml.conns {
		if mc.closed.Load() || mc.draining.Load() || mc.q.Context().Err() != nil {
			continue
		}
		if mc.path == pkt.Path && preferred == nil {
			preferred = mc
			continue
		}
		conns = append(conns, mc)
	}
	ml.mu.Unlock()
	if preferred == nil && len(conns) == 0 {
		return net.ErrClosed
	}
	order := make([]*multiConn, 0, len(conns)+1)
	if preferred != nil {
		order = append(order, preferred)
	}
	if len(conns) > 0 {
		start := int(ml.next.Add(1)-1) % len(conns)
		for i := range conns {
			order = append(order, conns[(start+i)%len(conns)])
		}
	}
	var lastErr error
	for _, mc := range order {
		if mc.closed.Load() || mc.draining.Load() || mc.q.Context().Err() != nil {
			continue
		}
		err := (link{mc.q}).Send(ctx, pkt)
		if err == nil {
			mc.sent.Add(1)
			return nil
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		lastErr = err
		mc.closed.Store(true)
	}
	if lastErr == nil {
		return net.ErrClosed
	}
	return errors.Join(net.ErrClosed, lastErr)
}

func (ml *multiLink) Receive(ctx context.Context) (contract.Packet, error) {
	for {
		if err := ctx.Err(); err != nil {
			return contract.Packet{}, err
		}
		select {
		case pkt := <-ml.inbox:
			return pkt, nil
		case <-ml.ctx.Done():
			cause := context.Cause(ml.ctx)
			if cause == nil {
				cause = net.ErrClosed
			}
			return contract.Packet{}, cause
		case <-ctx.Done():
			return contract.Packet{}, ctx.Err()
		}
	}
}

func (ml *multiLink) Close() error {
	ml.shutdown(net.ErrClosed)
	ml.mu.Lock()
	conns := append([]*multiConn(nil), ml.conns...)
	for _, mc := range ml.conns {
		if mc.drainTimer != nil {
			mc.drainTimer.Stop()
			mc.drainTimer = nil
		}
	}
	ml.mu.Unlock()
	for _, mc := range conns {
		if mc.closed.CompareAndSwap(false, true) {
			mc.q.CloseWithError(0, "")
		}
	}
	ml.wg.Wait()
	return nil
}

func (ml *multiLink) Done() <-chan struct{} { return ml.done }

func (ml *multiLink) activeConnCount() int {
	ml.mu.Lock()
	defer ml.mu.Unlock()
	n := 0
	for _, mc := range ml.conns {
		if !mc.closed.Load() && mc.q.Context().Err() == nil {
			n++
		}
	}
	return n
}

func (ml *multiLink) sentPerConn() []uint64 {
	ml.mu.Lock()
	conns := append([]*multiConn(nil), ml.conns...)
	ml.mu.Unlock()
	counts := make([]uint64, 0, len(conns))
	for _, mc := range conns {
		counts = append(counts, mc.sent.Load())
	}
	return counts
}

func (ml *multiLink) recvPerConn() []uint64 {
	ml.mu.Lock()
	conns := append([]*multiConn(nil), ml.conns...)
	ml.mu.Unlock()
	counts := make([]uint64, 0, len(conns))
	for _, mc := range conns {
		counts = append(counts, mc.recv.Load())
	}
	return counts
}

type handshakeInfo struct {
	sessionID   [16]byte
	stripeIndex uint8
	stripeTotal uint8
}

func (h handshakeInfo) record() [handshakeSize]byte {
	var b [handshakeSize]byte
	b[0] = wire.VersionM2
	copy(b[1:17], h.sessionID[:])
	b[17] = h.stripeIndex
	b[18] = h.stripeTotal
	return b
}

func parseHandshakeMeta(b []byte) (handshakeInfo, error) {
	if len(b) != handshakeMetaSize {
		return handshakeInfo{}, errors.New("udpx: invalid handshake metadata")
	}
	var h handshakeInfo
	copy(h.sessionID[:], b[:16])
	h.stripeIndex = b[16]
	h.stripeTotal = b[17]
	if h.stripeTotal == 0 || h.stripeTotal > maxStripes || h.stripeIndex >= h.stripeTotal {
		return handshakeInfo{}, errors.New("udpx: invalid stripe metadata")
	}
	return h, nil
}

func verifyConn(q *quic.Conn) error {
	state := q.ConnectionState()
	if len(state.TLS.VerifiedChains) == 0 || !state.SupportsDatagrams.Remote || state.Used0RTT || (state.TLS.NegotiatedProtocol != tcpALPN && state.TLS.NegotiatedProtocol != udpALPN) {
		return errors.New("udpx: incompatible handshake")
	}
	return nil
}

// clientHandshake exchanges the version and optional stripe metadata on the
// control stream. It reports legacy when the peer only sent the version byte
// (single-path handshake).
func clientHandshake(ctx context.Context, q *quic.Conn, info handshakeInfo) (bool, error) {
	if err := verifyConn(q); err != nil {
		return false, err
	}
	if err := q.SendDatagram(make([]byte, wire.MaxDatagramSize)); err != nil {
		return false, err
	}
	ctx, cancel := context.WithTimeout(ctx, setupTimeout)
	defer cancel()
	ctrl, err := q.OpenStreamSync(ctx)
	if err != nil {
		return false, err
	}
	deadline, _ := ctx.Deadline()
	ctrl.SetDeadline(deadline)
	stop := context.AfterFunc(ctx, func() { ctrl.CancelRead(1); ctrl.CancelWrite(1) })
	defer stop()
	defer ctrl.Close()
	record := info.record()
	if _, err = ctrl.Write(record[:]); err != nil {
		return false, err
	}
	var version [1]byte
	if _, err = io.ReadFull(ctrl, version[:]); err != nil {
		return false, err
	}
	if version[0] != wire.VersionM2 {
		return false, wire.ErrVersion
	}
	var meta [handshakeMetaSize]byte
	if _, err = io.ReadFull(ctrl, meta[:]); err != nil {
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return true, nil
		}
		return false, err
	}
	remote, err := parseHandshakeMeta(meta[:])
	if err != nil {
		return false, err
	}
	if remote.sessionID != info.sessionID || remote.stripeIndex != info.stripeIndex || remote.stripeTotal != info.stripeTotal {
		return false, errors.New("udpx: handshake mismatch")
	}
	return false, nil
}

func serverHandshake(ctx context.Context, q *quic.Conn) (handshakeInfo, error) {
	if err := verifyConn(q); err != nil {
		return handshakeInfo{}, err
	}
	if err := q.SendDatagram(make([]byte, wire.MaxDatagramSize)); err != nil {
		return handshakeInfo{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, setupTimeout)
	defer cancel()
	ctrl, err := q.AcceptStream(ctx)
	if err != nil {
		return handshakeInfo{}, err
	}
	deadline, _ := ctx.Deadline()
	ctrl.SetDeadline(deadline)
	stop := context.AfterFunc(ctx, func() { ctrl.CancelRead(1); ctrl.CancelWrite(1) })
	defer stop()
	defer ctrl.Close()
	if _, err = ctrl.Write([]byte{wire.VersionM2}); err != nil {
		return handshakeInfo{}, err
	}
	var version [1]byte
	if _, err = io.ReadFull(ctrl, version[:]); err != nil {
		return handshakeInfo{}, err
	}
	if version[0] != wire.VersionM2 {
		return handshakeInfo{}, wire.ErrVersion
	}
	var meta [handshakeMetaSize]byte
	if _, err = io.ReadFull(ctrl, meta[:]); err != nil {
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return handshakeInfo{stripeTotal: 1}, nil
		}
		return handshakeInfo{}, err
	}
	info, err := parseHandshakeMeta(meta[:])
	if err != nil {
		return handshakeInfo{}, err
	}
	if _, err = ctrl.Write(meta[:]); err != nil {
		return handshakeInfo{}, err
	}
	return info, nil
}

func newSession(io contract.PacketIO, client bool, fec bool, cc string) (session.Experiment, error) {
	tr := session.NewM2(client, io, clock{})
	if cc != "" {
		if err := tr.SetCC(cc); err != nil {
			tr.Close()
			return nil, err
		}
	}
	if !fec {
		if err := tr.SetFEC(0, 0); err != nil {
			tr.Close()
			return nil, err
		}
	}
	return tr, nil
}
