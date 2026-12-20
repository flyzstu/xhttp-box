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
	recent         []uint64
	id             uint16
	cc             contract.CongestionControl
	srtt, variance time.Duration
	decoder        decoder
	outstanding    int
	retired        bool
	removeAt       time.Time
}

func newRoute(id uint16) *route {
	return newRouteWithCC(id, "")
}

func newRouteWithCC(id uint16, ccName string) *route {
	var cc contract.CongestionControl
	switch ccName {
	case "bbr":
		cc = newBBR()
	case "brutal":
		cc = newBrutal()
	default:
		cc = newCubic()
	}
	return &route{id: id, cc: cc, srtt: initialSRTT, variance: initialRTTVar}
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
}
type Experiment interface {
	contract.Transport
	SetFEC(k, r byte) error
	ApplyPath(PathEvent) error
	SetActivePaths(count int) error
	SetCC(name string) error
	SetZeroRTTOpen(enabled bool) error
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

// SetCC selects the per-path congestion controller ("cubic", "bbr", or "brutal").
func (s *session) SetCC(name string) error {
	return s.configure(func() error {
		switch name {
		case "", "cubic", "bbr", "brutal":
		default:
			return wire.ErrMalformed
		}
		s.m2.ccName = name
		for _, p := range s.m2.routes {
			switch name {
			case "bbr":
				p.cc = newBBR()
			case "brutal":
				p.cc = newBrutal()
			default:
				p.cc = newCubic()
			}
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
		return nil
	})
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
	if s.sending || len(m.parity) > 0 {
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
	m.current = newRoute(e.ID)
	m.routes[e.ID] = m.current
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

func (s *session) pathRTO(p *route) time.Duration {
	if p == nil {
		return s.rto()
	}
	return min(maxRTO, max(minRTO, p.srtt+4*p.variance))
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

func (p *route) recordRecv(pn uint64) {
	for i, n := range p.recent {
		if n == pn {
			p.recent = append(p.recent[:i], p.recent[i+1:]...)
			break
		}
	}
	if len(p.recent) >= 8 {
		p.recent = p.recent[len(p.recent)-7:]
	}
	p.recent = append(p.recent, pn)
}

// Repeat recent positive acknowledgments on the same path. Never infer
// receipt from a gap, including PN gaps filled by ACK-only packets.
func (p *route) ackRanges(pn uint64) []wire.Range {
	p.recordRecv(pn)
	nums := slices.Clone(p.recent)
	slices.Sort(nums)
	var ranges []wire.Range
	for i := len(nums) - 1; i >= 0; i-- {
		n := nums[i]
		last := len(ranges) - 1
		if last >= 0 && ranges[last].Lo-1 == n {
			ranges[last].Lo = n
		} else {
			ranges = append(ranges, wire.Range{Lo: n, Hi: n})
		}
	}
	return ranges
}
