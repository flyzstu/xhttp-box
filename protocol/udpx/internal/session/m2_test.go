//go:build with_udpx

package session

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/sing-box/protocol/udpx/internal/contract"
	"github.com/sagernet/sing-box/protocol/udpx/internal/link"
	"github.com/sagernet/sing-box/protocol/udpx/internal/wire"

	"github.com/stretchr/testify/require"
)

func TestM2Cubic(t *testing.T) {
	c := newCubic()
	now := testTime()
	for i := uint64(1); i <= 4; i++ {
		p := contract.Sent{PN: i, At: now, Size: 1200}
		c.OnSent(p)
		ok, wait := c.Allow(now, 1200, 1)
		require.False(t, ok)
		require.Positive(t, wait)
		now = now.Add(time.Second / 10)
		if i == 1 {
			c.OnAck(contract.Feedback{Packet: p, Now: now})
		}
	}
	require.Equal(t, 13200, c.WindowBytes())
	for i := uint64(2); i <= 4; i++ {
		c.OnLoss(contract.Feedback{Packet: contract.Sent{PN: i, Size: 1200}})
	}
	require.Equal(t, 9240, c.WindowBytes())
	require.Zero(t, c.used)
	for i := uint64(5); i < 100; i++ {
		now = now.Add(100 * time.Millisecond)
		p := contract.Sent{PN: i, Size: 1200, At: now}
		c.OnSent(p)
		c.OnAck(contract.Feedback{Packet: p, Now: now})
	}
	require.Greater(t, c.WindowBytes(), 12000)
	c.OnSent(contract.Sent{PN: 100, At: now.Add(time.Minute), Size: 1200})
	require.Equal(t, 12000, c.WindowBytes())
}

func TestM2Recovery(t *testing.T) {
	for _, tier := range [][2]byte{{8, 1}, {6, 2}, {4, 2}, {3, 3}} {
		k, r := tier[0], tier[1]
		e := encoder{k: k, r: r}
		var members []contract.Shard
		for i := byte(0); i < k; i++ {
			data := wire.StreamBytes(&wire.StreamBody{ID: 1, Data: []byte{i}})
			m, err := e.Prepare(1, data)
			require.NoError(t, err)
			if i == 0 {
				e.Cancel()
				m, err = e.Prepare(1, data)
				require.NoError(t, err)
				require.Zero(t, m.Index)
			}
			members = append(members, m)
			parity, err := e.Commit()
			require.NoError(t, err)
			members = append(members, parity...)
		}
		var d decoder
		for i, m := range members[r:] {
			buf := make([]byte, wire.ShardSize)
			_, err := wire.EncodeVersion(3, buf, 1, 1, (*wire.Member)(&m))
			require.NoError(t, err)
			_, err = wire.Decode(buf)
			require.ErrorIs(t, err, wire.ErrVersion)
			f, err := wire.DecodeVersion(3, buf)
			require.NoError(t, err)
			out, err := d.Add(testTime(), initialSRTT, contract.Shard(*f.Body.(*wire.Member)))
			require.NoError(t, err)
			if i < int(k)-1 {
				require.Empty(t, out)
				continue
			}
			require.Len(t, out, int(r))
			for j, b := range out {
				st, err := wire.ParseStream(b)
				require.NoError(t, err)
				require.Equal(t, []byte{byte(j)}, st.Data)
			}
		}
		require.Empty(t, d.live)
	}
}

func TestM2Expiry(t *testing.T) {
	var d decoder
	for i := uint64(1); i <= 33; i++ {
		_, err := d.Add(testTime(), initialSRTT, contract.Shard{Group: i, K: 8, R: 1})
		require.NoError(t, err)
	}
	require.Len(t, d.live, 32)
	require.Nil(t, d.live[1])
	require.NoError(t, d.Abandon(2, 1))
	_, err := d.Add(testTime(), initialSRTT, contract.Shard{Group: 2, K: 8, R: 1, Index: 8})
	require.NoError(t, err)
	require.Nil(t, d.live[2])
	d.Expire(testTime().Add(time.Minute))
	require.Empty(t, d.live)
}

func m2Pair(t *testing.T) *testEnv {
	clock := link.NewManualClock(testTime())
	a, b := link.NewMockPair(clock, 0)
	e := &testEnv{clock: clock, pair: a.Pair(), a: a, b: b, client: NewM2(true, a, clock).(*session), server: NewM2(false, b, clock).(*session)}
	t.Cleanup(func() { e.client.Close(); e.server.Close() })
	return e
}

func TestM2Transfer(t *testing.T) {
	for _, drops := range []int{1, 2} {
		e := m2Pair(t)
		c, s := e.openPair(t)
		e.pair.SetScript(func(dir, seq int) link.ScriptEvent {
			return link.ScriptEvent{Drop: dir == 0 && seq > 8-drops && seq <= 8}
		})
		payload := pattern(1137 * 8)
		_, err := c.Write(payload)
		require.NoError(t, err)
		if drops == 1 {
			e.pump(t, "parity recovery", func() bool { return e.server.Stats().Recovered == 1 }, time.Millisecond, 1000)
		} else {
			e.pump(t, "ARQ", func() bool { return e.client.Stats().Retransmits > 0 }, time.Millisecond, 2000)
		}
		require.Equal(t, payload, e.readN(t, s, len(payload)))
		if drops == 1 {
			require.EqualValues(t, 1, e.server.Stats().Recovered)
		} else {
			require.Positive(t, e.client.Stats().Retransmits)
		}
	}
}

func TestM2Migration(t *testing.T) {
	e := m2Pair(t)
	c, s := e.openPair(t)
	_, err := c.Write([]byte("old"))
	require.NoError(t, err)
	require.Equal(t, "old", string(e.readN(t, s, 3)))
	for _, peer := range []*session{e.server, e.client} {
		event := PathEvent{ID: 1, Generation: 1, Confirmed: true}
		require.Error(t, peer.ApplyPath(event))
		event.Validated = true
		e.pump(t, "migration", func() bool {
			err := peer.ApplyPath(event)
			if err == ErrBusy {
				return false
			}
			require.NoError(t, err)
			return true
		}, time.Millisecond, 1000)
		require.NoError(t, peer.ApplyPath(PathEvent{ID: 0, Confirmed: true, Retired: true}))
	}
	payload := pattern(1137 * 9)
	_, err = c.Write(payload)
	require.NoError(t, err)
	require.Equal(t, payload, e.readN(t, s, len(payload)))
	e.pump(t, "switch", func() bool {
		err := e.client.SetFEC(3, 3)
		if err == ErrBusy {
			return false
		}
		require.NoError(t, err)
		return true
	}, time.Millisecond, 1000)
	require.NoError(t, e.client.SendDatagram(context.Background(), 1, []byte("x")))
}

func TestM2PathAccounting(t *testing.T) {
	clock := link.NewManualClock(testTime())
	old := newRoute(0)
	s := &session{clock: clock, nextPN: 2, cc: old.cc, m2: &experiment{current: old, routes: map[uint16]*route{0: old}}}
	s.m2.used[0] = 1
	rec := &sendRecord{route: old, pn: 1, at: clock.Now(), size: 1200, inflight: true, ccTracked: true, op: &op{transient: true}}
	s.recordList = []*sendRecord{rec}
	s.inflight = 1
	s.inflightBytes = 1200
	old.outstanding = 1
	old.cc.OnSent(contract.Sent{PN: 1, At: rec.at, Size: 1200})
	st := newStream(s, 1, true)
	for range maxTxQ {
		require.True(t, s.reserveSend(st, 1))
		o := s.newStreamOp(st, []byte{1}, 0, false)
		o.queued = true
		s.txQ = append(s.txQ, sendJob{op: o})
	}
	move := func(id uint16) error {
		return s.move(PathEvent{ID: id, Generation: uint64(id), Confirmed: true, Validated: true})
	}
	require.NoError(t, move(1))
	require.Empty(t, s.txQ)
	require.Equal(t, maxTxQ, s.sendBudgetUsed)
	for _, o := range s.ops {
		require.False(t, o.queued)
	}
	require.NoError(t, s.move(PathEvent{ID: 0, Confirmed: true, Retired: true}))
	require.True(t, old.removeAt.IsZero())
	ack := &wire.ACKBody{Path: 1, Ranges: []wire.Range{{Lo: 1, Hi: 1}}}
	s.handleACK(ack, clock.Now())
	require.False(t, rec.acked)
	ack.Path = 0
	s.handleACK(ack, clock.Now())
	require.True(t, rec.acked)
	require.Zero(t, old.outstanding)
	require.Equal(t, 12000, s.cc.WindowBytes())
	require.Equal(t, 13200, old.cc.WindowBytes())
	s.expirePaths()
	require.NoError(t, move(2))
	require.NoError(t, move(3))
	require.Error(t, move(4))
	clock.Advance(3*s.pathRTO(old) - time.Nanosecond)
	s.expirePaths()
	require.Len(t, s.m2.routes, 4)
	clock.Advance(time.Nanosecond)
	s.expirePaths()
	require.NoError(t, move(4))
	require.NoError(t, move(1))
	require.EqualValues(t, 4, s.activeID())
}

// Both streams share the same bottleneck. Queue both before the first paced
// data slot and check progress while both still have a backlog.
func TestM2SharedWindow(t *testing.T) {
	e := m2Pair(t)
	a, x := e.openPair(t)
	opens := make(chan contract.Stream, 1)
	go func() { c, _ := e.client.OpenStream(context.Background()); opens <- c }()
	e.pump(t, "second open", func() bool { return len(opens) > 0 }, time.Millisecond, 1000)
	b := <-opens
	y, err := e.server.AcceptStream(context.Background())
	require.NoError(t, err)
	p := pattern(1137 * 128)
	_, err = a.Write(p)
	require.NoError(t, err)
	_, err = b.Write(p)
	require.NoError(t, err)
	e.pump(t, "shared window", func() bool { return e.server.Stats().ConnRecvBytes >= 1137*96 }, time.Millisecond, 4000)
	var left, right int
	require.NoError(t, e.server.configure(func() error { left = e.server.streams[1].recvBytes; right = e.server.streams[3].recvBytes; return nil }))
	require.Greater(t, min(left, right), 1137*24)
	require.Equal(t, p, e.readN(t, x, len(p)))
	require.Equal(t, p, e.readN(t, y, len(p)))
}

func TestM2ActivePathsValidation(t *testing.T) {
	e := m2Pair(t)
	for _, count := range []int{0, 9, -1} {
		require.ErrorIs(t, e.client.SetActivePaths(count), wire.ErrMalformed)
	}
	require.NoError(t, e.client.SetActivePaths(3))
	require.Len(t, e.client.m2.active, 3)
	seen := map[*route]bool{}
	for i, p := range e.client.m2.active {
		require.EqualValues(t, i, p.id)
		require.Same(t, e.client.m2.routes[uint16(i)], p)
		require.False(t, seen[p])
		require.NotNil(t, p.cc)
		seen[p] = true
	}
	require.NotSame(t, e.client.m2.active[0].cc, e.client.m2.active[1].cc)
	require.NoError(t, e.client.SetActivePaths(1))
	require.Equal(t, []*route{e.client.m2.routes[0]}, e.client.m2.active)
}

// pathReorderLink holds path 0 sends until a threshold of packets on other
// paths has been sent, emulating cross-stripe reordering without dropping.
type pathReorderLink struct {
	*link.MockLink

	mu        sync.Mutex
	enabled   bool
	threshold int
	others    int
	held      []contract.Packet
	counts    map[uint16]int
}

func (l *pathReorderLink) enable(threshold int) {
	l.mu.Lock()
	l.enabled = true
	l.threshold = threshold
	l.counts = make(map[uint16]int)
	l.mu.Unlock()
}

func (l *pathReorderLink) pathCounts() map[uint16]int {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make(map[uint16]int, len(l.counts))
	for k, v := range l.counts {
		out[k] = v
	}
	return out
}

func (l *pathReorderLink) Send(ctx context.Context, pkt contract.Packet) error {
	l.mu.Lock()
	if !l.enabled {
		l.mu.Unlock()
		return l.MockLink.Send(ctx, pkt)
	}
	l.counts[pkt.Path]++
	if pkt.Path == 0 && l.others < l.threshold {
		data := append([]byte(nil), pkt.Bytes...)
		l.held = append(l.held, contract.Packet{Path: pkt.Path, Bytes: data})
		l.mu.Unlock()
		return nil
	}
	var flush []contract.Packet
	if pkt.Path != 0 {
		l.others++
		if l.others >= l.threshold && len(l.held) > 0 {
			flush = l.held
			l.held = nil
		}
	}
	l.mu.Unlock()
	err := l.MockLink.Send(ctx, pkt)
	for _, h := range flush {
		if sendErr := l.MockLink.Send(ctx, h); sendErr != nil && err == nil {
			err = sendErr
		}
	}
	return err
}

func TestM2ActivePathsReorderNoFalseLoss(t *testing.T) {
	clock := link.NewManualClock(testTime())
	a, b := link.NewMockPair(clock, 0)
	reorder := &pathReorderLink{MockLink: a}
	e := &testEnv{
		clock:  clock,
		pair:   a.Pair(),
		a:      a,
		b:      b,
		client: NewM2(true, reorder, clock).(*session),
		server: NewM2(false, b, clock).(*session),
	}
	t.Cleanup(func() { e.client.Close(); e.server.Close() })
	c, s := e.openPair(t)
	for _, peer := range []*session{e.client, e.server} {
		e.pump(t, "active paths", func() bool {
			err := peer.SetActivePaths(3)
			if err == ErrBusy {
				return false
			}
			require.NoError(t, err)
			return true
		}, time.Millisecond, 1000)
	}
	reorder.enable(12)
	payload := pattern(1137 * 40)
	_, err := c.Write(payload)
	require.NoError(t, err)
	require.Equal(t, payload, e.readN(t, s, len(payload)))
	require.Zero(t, e.client.Stats().Retransmits, "ACKs on other stripes must not falsely mark path 0 lost")
	counts := reorder.pathCounts()
	require.Len(t, counts, 3)
	for path, n := range counts {
		require.Greater(t, n, 0, "path %d should carry outbound packets", path)
	}
}

func TestM2RecentACK(t *testing.T) {
	p := newRoute(0)
	for _, n := range []uint64{8, 6, 9, 7, 4, 4} {
		p.ackRanges(n)
	}
	require.Equal(t, []wire.Range{{Lo: 6, Hi: 9}, {Lo: 3, Hi: 4}}, p.ackRanges(3))
	for n := uint64(20); n < 30; n++ {
		p.ackRanges(n)
	}
	require.Equal(t, []wire.Range{{Lo: 20, Hi: 30}, {Lo: 6, Hi: 9}, {Lo: 3, Hi: 4}}, p.ackRanges(30))
	// Bounded by maxRecentACKRanges non-adjacent intervals within maxRecentACKSpan.
	for i := uint64(0); i < uint64(maxRecentACKRanges)+10; i++ {
		p.recordRecv(100 + i*2)
	}
	require.Len(t, p.ackRanges(1000), 1)
	p2 := newRoute(0)
	for i := uint64(0); i < uint64(maxRecentACKRanges)+4; i++ {
		p2.recordRecv(100 + i*2)
	}
	require.Len(t, p2.ackRanges(100+uint64(maxRecentACKRanges+4)*2), maxRecentACKRanges)
}
func TestM2LossWithStaleRTT(t *testing.T) {
	c := newCubic()
	now := testTime()
	c.OnAck(contract.Feedback{Packet: contract.Sent{PN: 1}, Now: now, RTT: time.Millisecond})
	for i := uint64(2); i < 6; i++ {
		p := contract.Sent{PN: i, Size: 1200, At: now}
		c.OnSent(p)
		c.OnLoss(contract.Feedback{Packet: p, Now: now})
	}
	require.Equal(t, 8*datagramBudget, c.WindowBytes())
	p := contract.Sent{PN: 6, Size: 1200, At: now}
	c.OnSent(p)
	c.OnLoss(contract.Feedback{Packet: p, Now: now.Add(time.Second)})
	require.Less(t, c.WindowBytes(), 8*datagramBudget)
}
