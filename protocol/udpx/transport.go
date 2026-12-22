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
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/quic-go/congestion"
	"github.com/sagernet/quic-go/monotime"
	"github.com/sagernet/sing-box/protocol/udpx/internal/contract"
	"github.com/sagernet/sing-box/protocol/udpx/internal/session"
	"github.com/sagernet/sing-box/protocol/udpx/internal/wire"
	E "github.com/sagernet/sing/common/exceptions"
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
	// CC selects the inner congestion controller ("cubic", "bbr", "bbr_quiche",
	// or "brutal"). "bbr_quiche" selects the QUICHE-derived Go BBR from
	// sing-quic/congestion_meta2, not the official C++ QUICHE library.
	CC string `json:"cc,omitempty" enum:"cubic,bbr,bbr_quiche,brutal"`
	// Transport selects the outer carrier: "" / "quic" (default) or "faketcp".
	Transport string `json:"transport,omitempty"`
	// PathStrategy selects multipath scheduling: "round_robin" (default) or
	// experimental "adaptive".
	PathStrategy string `json:"path_strategy,omitempty"`
	// FECPolicy selects fixed (default) or experimental adaptive FEC tiers.
	FECPolicy string `json:"fec_policy,omitempty"`
	// PathExplore enables the independent candidate-stripe experiment. It
	// requires path_strategy "adaptive" and enough established stripes.
	PathExplore bool     `json:"path_explore,omitempty"`
	PSK         string   `json:"psk,omitempty"`
	Cipher      string   `json:"cipher,omitempty"`
	Interface   string   `json:"interface,omitempty"`
	LocalIP     string   `json:"local_ip,omitempty"`
	GatewayMAC  string   `json:"gateway_mac,omitempty"`
	ServerNames []string `json:"server_names,omitempty"`
}

func validateSecurity(o Security) error {
	switch o.CC {
	case "", "cubic", "bbr", "bbr_quiche", "brutal":
	default:
		return E.New("udpx: invalid cc ", o.CC, ` (expected "cubic", "bbr", "bbr_quiche", or "brutal")`)
	}
	switch o.PathStrategy {
	case "", "round_robin", "adaptive":
	default:
		return E.New("udpx: invalid path_strategy ", o.PathStrategy, " (expected \"round_robin\" or \"adaptive\")")
	}
	switch o.FECPolicy {
	case "", "fixed":
	case "auto":
		if !o.FEC {
			return E.New("udpx: fec_policy \"auto\" requires fec enabled")
		}
	default:
		return E.New("udpx: invalid fec_policy ", o.FECPolicy, " (expected \"fixed\" or \"auto\")")
	}
	if o.PathExplore && o.PathStrategy != "adaptive" {
		return E.New("udpx: path_explore requires path_strategy \"adaptive\"")
	}
	return nil
}

func configureSession(tr session.Experiment, o Security) error {
	if err := tr.SetPathStrategy(o.PathStrategy); err != nil {
		return err
	}
	if o.FECPolicy != "" {
		if err := tr.SetFECPolicy(o.FECPolicy); err != nil {
			return err
		}
	}
	if o.PathExplore {
		if err := tr.SetPathExplore(true); err != nil {
			return err
		}
	}
	return nil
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

	mu       sync.Mutex
	closed   bool
	conns    []*multiConn
	paths    map[uint16]contract.PathStatus
	nextGen  uint64
	statusCh chan struct{}
	next     atomic.Uint64
	wg       sync.WaitGroup
}

type multiConn struct {
	q          *quic.Conn
	path       uint16
	gen        uint64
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
		ctx:      ctx,
		cancel:   cancel,
		inbox:    make(chan contract.Packet, multiLinkInbox),
		done:     make(chan struct{}),
		paths:    make(map[uint16]contract.PathStatus),
		statusCh: make(chan struct{}, 1),
	}
}

func (ml *multiLink) notifyStatus() {
	select {
	case ml.statusCh <- struct{}{}:
	default:
	}
}

// refreshPathLocked recomputes the advertised status for one path from the
// active, non-draining connections. A closed old generation must never clear
// a newer generation's active state.
func (ml *multiLink) refreshPathLocked(path uint16) {
	var up bool
	var gen uint64
	for _, mc := range ml.conns {
		if mc.path != path || mc.closed.Load() || mc.draining.Load() || mc.q.Context().Err() != nil {
			continue
		}
		if mc.gen >= gen {
			gen = mc.gen
			up = true
		}
	}
	prev, ok := ml.paths[path]
	if !up {
		if ok && prev.Generation > gen {
			gen = prev.Generation
		}
		if ok && !prev.Up && prev.Generation == gen {
			return
		}
	}
	next := contract.PathStatus{ID: path, Generation: gen, Up: up}
	if ok && prev == next {
		return
	}
	ml.paths[path] = next
	ml.notifyStatus()
}

func (ml *multiLink) attach(q *quic.Conn, path uint16) bool {
	mc := &multiConn{q: q, path: path}
	ml.mu.Lock()
	if ml.closed {
		ml.mu.Unlock()
		q.CloseWithError(0, "")
		return false
	}
	ml.nextGen++
	mc.gen = ml.nextGen
	ml.conns = append(ml.conns, mc)
	ml.refreshPathLocked(path)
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
	ml.nextGen++
	mc.gen = ml.nextGen
	var replaced []*multiConn
	for _, old := range ml.conns {
		if old.path == path && !old.closed.Load() && !old.draining.Load() {
			old.draining.Store(true)
			replaced = append(replaced, old)
		}
	}
	ml.conns = append(ml.conns, mc)
	ml.refreshPathLocked(path)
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
	ml.refreshPathLocked(mc.path)
	ml.mu.Unlock()
	ml.connGone()
}

func (ml *multiLink) readLoop(mc *multiConn) {
	defer ml.wg.Done()
	defer func() {
		mc.closed.Store(true)
		ml.mu.Lock()
		ml.refreshPathLocked(mc.path)
		ml.mu.Unlock()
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
		return &contract.PathSendError{Kind: contract.SendFailureAllClosed, Path: pkt.Path, Err: net.ErrClosed}
	}
	var preferred *multiConn
	active := 0
	for _, mc := range ml.conns {
		if mc.closed.Load() || mc.draining.Load() || mc.q.Context().Err() != nil {
			continue
		}
		active++
		if mc.path == pkt.Path && (preferred == nil || mc.gen > preferred.gen) {
			preferred = mc
		}
	}
	gen := uint64(0)
	if st, ok := ml.paths[pkt.Path]; ok {
		gen = st.Generation
	}
	if preferred != nil {
		gen = preferred.gen
	}
	ml.mu.Unlock()
	if preferred == nil {
		kind := contract.SendFailurePath
		if active == 0 {
			kind = contract.SendFailureAllClosed
		}
		return &contract.PathSendError{Kind: kind, Path: pkt.Path, Generation: gen, Err: net.ErrClosed}
	}
	err := (link{preferred.q}).Send(ctx, pkt)
	if err == nil {
		preferred.sent.Add(1)
		return nil
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	// A write error retires only the selected connection generation. Other
	// paths stay untouched, and an older draining connection can never
	// deactivate a replacement generation.
	ml.mu.Lock()
	preferred.closed.Store(true)
	ml.refreshPathLocked(pkt.Path)
	active = 0
	for _, mc := range ml.conns {
		if !mc.closed.Load() && !mc.draining.Load() && mc.q.Context().Err() == nil {
			active++
		}
	}
	ml.mu.Unlock()
	if active == 0 && preferred.q.Context().Err() != nil {
		ml.connGone()
	}
	kind := contract.SendFailurePath
	if active == 0 {
		kind = contract.SendFailureAllClosed
	}
	return &contract.PathSendError{Kind: kind, Path: pkt.Path, Generation: preferred.gen, Err: errors.Join(net.ErrClosed, err)}
}

// PathStatuses reports the latest connection generation and availability of
// every path seen by this link.
func (ml *multiLink) PathStatuses() []contract.PathStatus {
	ml.mu.Lock()
	defer ml.mu.Unlock()
	out := make([]contract.PathStatus, 0, len(ml.paths))
	for _, st := range ml.paths {
		out = append(out, st)
	}
	slices.SortFunc(out, func(a, b contract.PathStatus) int {
		switch {
		case a.ID < b.ID:
			return -1
		case a.ID > b.ID:
			return 1
		default:
			return 0
		}
	})
	return out
}

func (ml *multiLink) PathChanged() <-chan struct{} { return ml.statusCh }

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
	for id, st := range ml.paths {
		if st.Up {
			st.Up = false
			ml.paths[id] = st
		}
	}
	ml.notifyStatus()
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
