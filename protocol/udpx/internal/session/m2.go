//go:build with_udpx

package session

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/sagernet/sing-box/protocol/udpx/internal/contract"
	"github.com/sagernet/sing-box/protocol/udpx/internal/wire"
)

// PathEvent represents both directions of a simulated CID mapping.
// PacketIO must route Packet.Path and validate the address before activation.
type PathEvent struct {
	ID                            uint16
	Generation                    uint64
	Confirmed, Validated, Retired bool
}
type route struct {
	recent         []wire.Range // descending, non-overlapping, non-adjacent, <= wire.MaxACKRanges
	id             uint16
	generation     uint64
	cc             contract.CongestionControl
	srtt, variance time.Duration
	decoder        decoder
	outstanding    int
	retired        bool
	removeAt       time.Time
	down           bool
	retryAt        time.Time
	adaptive       routeAdaptive
}

type pathStrategy uint8

const (
	strategyRoundRobin pathStrategy = iota
	strategyAdaptive
)

type fecPolicy uint8

const (
	fecPolicyFixed fecPolicy = iota
	fecPolicyAuto
)

func newRoute(id uint16) *route {
	return newRouteWithCC(id, "")
}

func newRouteWithCC(id uint16, ccName string) *route {
	return &route{id: id, cc: newCongestionControl(ccName), srtt: initialSRTT, variance: initialRTTVar}
}

func newCongestionControl(name string) contract.CongestionControl {
	switch name {
	case "bbr":
		return newBBR()
	case "bbr_quiche":
		return newBBRQuiche()
	case "brutal":
		return newBrutal()
	default:
		return newCubic()
	}
}

type experiment struct {
	ccName            string
	zeroRTTOpen       bool
	current           *route
	routes            map[uint16]*route
	active            []*route
	activeRR          int
	used              [1024]uint64
	generation, group uint64
	recovered         uint64
	enc               encoder
	parity            []contract.Shard
	strategy          pathStrategy
	explore           bool
	exploreInit       bool
	exploreCandidate  *route
	exploreCooldown   time.Time
}
type Experiment interface {
	contract.Transport
	SetFEC(k, r byte) error
	ApplyPath(PathEvent) error
	SetActivePaths(count int) error
	SetCC(name string) error
	SetZeroRTTOpen(enabled bool) error
	SetQuality(enabled bool) error
	QualityReport() QualityReport
	SetPathStrategy(name string) error
	SetPathExplore(enabled bool) error
	SetFECPolicy(name string) error
}

// SetPathStrategy selects the outbound multipath scheduling policy. The
// default round_robin preserves the existing behavior; adaptive is
// experimental and opt-in.
func (s *session) SetPathStrategy(name string) error {
	return s.configure(func() error {
		switch name {
		case "", "round_robin":
			s.m2.strategy = strategyRoundRobin
			s.m2.explore = false
			s.m2.exploreCandidate = nil
		case "adaptive":
			s.m2.strategy = strategyAdaptive
		default:
			return wire.ErrMalformed
		}
		s.activateAdaptive()
		return nil
	})
}

// SetPathExplore enables the independent candidate-path experiment. It only
// applies to established stripes (no wire extension) and is disabled
// automatically when fewer than four paths are available.
func (s *session) SetPathExplore(enabled bool) error {
	return s.configure(func() error {
		if !enabled {
			s.clearExplore()
			s.m2.explore = false
			return nil
		}
		if s.m2.strategy != strategyAdaptive {
			return wire.ErrMalformed
		}
		s.m2.explore = true
		s.activateAdaptive()
		return nil
	})
}

// SetFECPolicy selects fixed (default) or adaptive FEC tier selection.
func (s *session) SetFECPolicy(name string) error {
	return s.configure(func() error {
		switch name {
		case "", "fixed":
			s.fecPolicy = fecPolicyFixed
			s.fecAuto = nil
		case "auto":
			now := s.clock.Now()
			s.fecPolicy = fecPolicyAuto
			s.fecAuto = newFECAutoState(now)
			if s.quality == nil {
				s.quality = newQualityTracker(now)
			}
			s.decisionAt = now.Add(time.Second)
		default:
			return wire.ErrMalformed
		}
		return nil
	})
}

// SetQuality toggles loop-owned quality accounting. It does not alter
// scheduling, packet numbers or timers.
func (s *session) SetQuality(enabled bool) error {
	return s.configure(func() error {
		if !enabled {
			s.quality = nil
			s.qualityExplicit = false
			s.decisionAt = time.Time{}
			return nil
		}
		if s.quality == nil {
			s.quality = newQualityTracker(s.clock.Now())
		}
		s.qualityExplicit = true
		return nil
	})
}

func NewM2(client bool, link contract.PacketIO, clock contract.Clock) Experiment {
	return start(client, link, clock, true)
}

func (s *session) SetFEC(k, r byte) error {
	return s.configure(func() error {
		if (k != 0 || r != 0) && !wire.ValidTier(k, r) {
			return wire.ErrMalformed
		}
		if err := s.seal(); err != nil {
			return err
		}
		s.m2.enc = encoder{k: k, r: r}
		return nil
	})
}
func (s *session) ApplyPath(e PathEvent) error { return s.configure(func() error { return s.move(e) }) }

// SetZeroRTTOpen enables 0-RTT stream opening so OpenStream returns
// immediately and pipelines STREAM data right behind the OPEN control frame.
func (s *session) SetZeroRTTOpen(enabled bool) error {
	return s.configure(func() error {
		s.m2.zeroRTTOpen = enabled
		return nil
	})
}

// SetCC selects the per-path congestion controller ("cubic", "bbr",
// "bbr_quiche", or "brutal").
func (s *session) SetCC(name string) error {
	return s.configure(func() error {
		switch name {
		case "", "cubic", "bbr", "bbr_quiche", "brutal":
		default:
			return wire.ErrMalformed
		}
		s.m2.ccName = name
		for _, p := range s.m2.routes {
			p.cc = newCongestionControl(name)
		}
		if s.m2.current != nil {
			s.cc = s.m2.current.cc
		}
		return nil
	})
}

// SetActivePaths configures the set of concurrent paths used to schedule
// outbound packets. Each path owns independent congestion control, RTT and
// loss-detection state. count must be in 1..8; count == 1 keeps the single
// legacy path 0 behavior.
func (s *session) SetActivePaths(count int) error {
	return s.configure(func() error {
		if count < 1 || count > 8 {
			return wire.ErrMalformed
		}
		m := s.m2
		active := make([]*route, count)
		for i := range count {
			id := uint16(i)
			p := m.routes[id]
			if p == nil {
				p = newRouteWithCC(id, m.ccName)
				m.routes[id] = p
				m.used[id/64] |= uint64(1) << (id % 64)
			}
			active[i] = p
		}
		m.active = active
		m.activeRR = 0
		s.refreshPaths()
		s.activateAdaptive()
		return nil
	})
}

// refreshPaths applies the link's advertised connection generations to the
// route table. A down path stays in routes (it can still receive on a draining
// connection) but is excluded from scheduling until a newer generation is up.
func (s *session) refreshPaths() {
	if s.m2 == nil {
		return
	}
	provider, ok := s.io.(contract.PathStatusProvider)
	if !ok {
		return
	}
	for _, st := range provider.PathStatuses() {
		p := s.m2.routes[st.ID]
		if p == nil {
			continue
		}
		if st.Generation < p.generation {
			continue
		}
		if st.Generation == p.generation {
			if !st.Up {
				p.down = true
			}
			continue
		}
		old := p.generation
		p.generation = st.Generation
		p.down = !st.Up
		if st.Up {
			p.retryAt = time.Time{}
		}
		if old != 0 {
			// A replaced connection starts with fresh path samples.
			p.adaptive = routeAdaptive{}
			if s.quality != nil {
				s.quality.resetPath(p.id, st.Generation)
			}
		} else if s.quality != nil {
			s.quality.setPathGeneration(p.id, st.Generation)
		}
	}
}

// pathUnavailable applies a classified send failure unless the route already
// moved on to a newer connection generation.
func (s *session) pathUnavailable(path uint16, generation uint64) {
	if s.m2 == nil {
		return
	}
	p := s.m2.routes[path]
	if p == nil {
		return
	}
	if generation < p.generation {
		return
	}
	if generation > p.generation {
		p.generation = generation
	}
	p.down = true
}
func (s *session) configure(fn func() error) error {
	req := &request{kind: reqConfigure, change: fn, reply: make(chan any, 1)}
	if err := s.submit(context.Background(), req); err != nil {
		return err
	}
	select {
	case <-s.done:
		return s.closeErr
	case v := <-req.reply:
		err, _ := v.(error)
		return err
	}
}

var ErrBusy = errors.New("udpx: pending write or parity, retry after drain")

func (s *session) seal() error {
	m := s.m2
	if s.hasPendingWrites() || len(m.parity) > 0 {
		return ErrBusy
	}
	if len(s.ops) >= maxConnSendSegs+128 {
		return ErrBusy
	}
	if id, n, ok := m.enc.Abandon(); ok {
		s.ops = append(s.ops, &op{kind: opAbandon, seq: s.nextOpSeq, body: &wire.Abandon{Group: id, Used: n}})
		s.nextOpSeq++
	}
	return nil
}

func (s *session) move(e PathEvent) error {
	m := s.m2
	if e.Retired {
		p := m.routes[e.ID]
		if p == nil || p == m.current || !e.Confirmed {
			return wire.ErrMalformed
		}
		p.retired = true
		s.expirePaths()
		return nil
	}
	if e.Generation <= m.generation {
		return nil
	}
	mask := uint64(1) << (e.ID % 64)
	if !e.Confirmed || !e.Validated || m.used[e.ID/64]&mask != 0 || len(m.routes) >= 4 {
		return wire.ErrMalformed
	}
	if err := s.seal(); err != nil {
		return err
	}
	for len(s.txQ) > 0 {
		s.popTxQ()
	}
	m.generation = e.Generation
	m.used[e.ID/64] |= mask
	m.current = newRouteWithCC(e.ID, m.ccName)
	m.current.generation = e.Generation
	m.routes[e.ID] = m.current
	if s.quality != nil {
		s.quality.resetPath(e.ID, e.Generation)
	}
	s.cc = m.current.cc
	if len(m.active) <= 1 {
		m.active = []*route{m.current}
	}
	return nil
}

func (s *session) expirePaths() {
	if s.m2 == nil {
		return
	}
	now := s.clock.Now()
	for id, p := range s.m2.routes {
		p.decoder.Expire(now)
		if p.retired && p.outstanding == 0 {
			if p.removeAt.IsZero() {
				p.removeAt = now.Add(3 * s.pathRTO(p))
			}
			if !now.Before(p.removeAt) {
				p.decoder = decoder{}
				delete(s.m2.routes, id)
			}
		}
	}
}

const rtoMinMargin = 25 * time.Millisecond

func (s *session) pathRTO(p *route) time.Duration {
	if p == nil {
		return s.rto()
	}
	margin := max(4*p.variance, rtoMinMargin)
	return min(maxRTO, max(minRTO, p.srtt+margin+ackCoalesceDelay))
}

func (s *session) activeID() uint16 {
	if s.m2 == nil {
		return 0
	}
	return s.m2.current.id
}

func (s *session) prepare(j *sendJob) bool {
	m := s.m2
	if m == nil || m.enc.k == 0 || j.op.kind != opStream || j.op.sentOnce {
		return true
	}
	if m.enc.group == 0 {
		m.group++
		if m.group == 0 {
			return false
		}
	}
	sh, err := m.enc.Prepare(m.group, wire.StreamBytes(j.body.(*wire.StreamBody)))
	if err != nil {
		return false
	}
	j.body = (*wire.Member)(&sh)
	j.size = wire.ShardSize
	return true
}

func (s *session) member(path uint16, b *wire.Member) bool {
	p := s.m2.routes[path]
	if b.Index < b.K {
		data, err := unpack(b.Data[:])
		if err != nil {
			return false
		}
		st, _ := wire.ParseStream(data)
		if !s.processStream(st, st.Data) {
			return false
		}
	}
	recovered, err := p.decoder.Add(s.clock.Now(), p.srtt, contract.Shard(*b))
	if err == nil {
		for _, data := range recovered {
			st, _ := wire.ParseStream(data)
			if s.processStream(st, st.Data) {
				s.m2.recovered++
			}
		}
	}
	return true
}

func (r *sendRecord) controller(s *session) contract.CongestionControl {
	if r.route != nil {
		return r.route.cc
	}
	return s.cc
}

func (r *sendRecord) rtt(s *session) time.Duration {
	if r.route != nil {
		return r.route.srtt
	}
	return s.srtt
}

const (
	maxRecentACKRanges = 16
	maxRecentACKSpan   = 64
)

func (p *route) recordRecv(pn uint64) {
	if pn == 0 {
		return
	}
	rs := p.recent
	// Fast path: pn extends the highest range (most common ordered arrival).
	if len(rs) > 0 {
		if pn == rs[0].Hi+1 {
			rs[0].Hi = pn
			p.trimRecent()
			return
		}
		if pn >= rs[0].Lo && pn <= rs[0].Hi {
			return
		}
		if pn > rs[0].Hi+1 {
			rs = append(rs, wire.Range{})
			copy(rs[1:], rs)
			rs[0] = wire.Range{Lo: pn, Hi: pn}
			p.recent = rs
			p.trimRecent()
			return
		}
	} else {
		p.recent = append(p.recent, wire.Range{Lo: pn, Hi: pn})
		return
	}
	// General path: find insertion point in descending order and merge adjacent.
	i := 0
	for i < len(rs) && pn < rs[i].Lo {
		i++
	}
	if i < len(rs) && pn >= rs[i].Lo && pn <= rs[i].Hi {
		return
	}
	// Check merge with rs[i-1] (higher) and rs[i] (lower).
	mergeHigh := i > 0 && pn+1 == rs[i-1].Lo
	mergeLow := i < len(rs) && pn == rs[i].Hi+1
	switch {
	case mergeHigh && mergeLow:
		rs[i-1].Lo = rs[i].Lo
		rs = append(rs[:i], rs[i+1:]...)
	case mergeHigh:
		rs[i-1].Lo = pn
	case mergeLow:
		rs[i].Hi = pn
	default:
		rs = append(rs, wire.Range{})
		copy(rs[i+1:], rs[i:])
		rs[i] = wire.Range{Lo: pn, Hi: pn}
	}
	p.recent = rs
	p.trimRecent()
}

// trimRecent bounds ACK ranges to at most maxRecentACKRanges intervals within
// maxRecentACKSpan PNs of the highest received PN so ACK frames stay tiny and
// handleACK only inspects recent send records.
func (p *route) trimRecent() {
	rs := p.recent
	if len(rs) == 0 {
		return
	}
	if len(rs) > maxRecentACKRanges {
		rs = rs[:maxRecentACKRanges]
	}
	hi := rs[0].Hi
	if hi > maxRecentACKSpan {
		floor := hi - maxRecentACKSpan + 1
		keep := 0
		for _, r := range rs {
			if r.Hi < floor {
				break
			}
			if r.Lo < floor {
				r.Lo = floor
			}
			rs[keep] = r
			keep++
		}
		rs = rs[:keep]
	}
	p.recent = rs
}

func (p *route) hasGap() bool {
	return len(p.recent) > 1
}

// Repeat recent positive acknowledgments on the same path. Never infer
// receipt from a gap, including PN gaps filled by ACK-only packets.
func (p *route) ackRanges(pn uint64) []wire.Range {
	p.recordRecv(pn)
	return slices.Clone(p.recent)
}
