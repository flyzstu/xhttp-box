//go:build with_udpx

package session

import (
	"context"
	"sync"
	"testing"
	"time"

	quiccongestion "github.com/sagernet/quic-go/congestion"
	"github.com/sagernet/sing-box/protocol/udpx/internal/contract"
	"github.com/sagernet/sing-box/protocol/udpx/internal/link"
	"github.com/sagernet/sing-box/protocol/udpx/internal/wire"

	"github.com/stretchr/testify/require"
)

func quicheAllow(t *testing.T, c *bbrQuiche, now *time.Time, size int) {
	t.Helper()
	for range 2000 {
		ok, wait := c.Allow(*now, size, 0)
		if ok {
			return
		}
		require.Positive(t, wait, "pacing refusal must provide a wake-up delay")
		*now = now.Add(wait)
	}
	t.Fatal("bbr_quiche never allowed send")
}

func TestBBRQuicheLocalPathAccounting(t *testing.T) {
	c := newBBRQuiche()
	now := testTime()
	initialWindow := c.WindowBytes()
	require.Equal(t, 32*datagramBudget, initialWindow, "initial window must be 32 datagrams")

	var sent []contract.Sent
	for i := 1; i <= 32; i++ {
		quicheAllow(t, c, &now, 1200)
		p := contract.Sent{Path: 3, PN: uint64(i), Size: 1200, At: now}
		c.OnSent(p)
		sent = append(sent, p)
		now = now.Add(10 * time.Millisecond)
	}
	// The session-level inflight count passed here is unrelated to this path;
	// the window must be enforced with path-local in-flight bytes.
	ok, wait := c.Allow(now, 1200, 0)
	require.False(t, ok, "path-local bytes must fill the window")
	require.Zero(t, wait, "window refusal waits for feedback, not pacing")
	ok, _ = c.Allow(now, 1200, 1_000_000)
	require.False(t, ok)

	c.OnAck(contract.Feedback{Packet: sent[0], Now: now, RTT: 100 * time.Millisecond})
	firstWindow := c.WindowBytes()
	require.Greater(t, firstWindow, initialWindow, "acknowledgment must grow the window")
	quicheAllow(t, c, &now, 1200)
}

func TestBBRQuicheControlFramesPacedButNotSampled(t *testing.T) {
	c := newBBRQuiche()
	now := testTime()
	var pn uint64
	send := func(size int, control bool) contract.Sent {
		pn++
		quicheAllow(t, c, &now, size)
		p := contract.Sent{Path: 0, PN: pn, Size: size, At: now, Control: control}
		c.OnSent(p)
		return p
	}
	// Establish a data bandwidth sample.
	for range 20 {
		p := send(1200, false)
		now = now.Add(20 * time.Millisecond)
		c.OnAck(contract.Feedback{Packet: p, Now: now, RTT: 40 * time.Millisecond, SRTT: 40 * time.Millisecond})
	}
	rateBefore, ok := c.RateBytesPerSecond()
	require.True(t, ok)
	require.Positive(t, rateBefore)
	windowBefore := c.WindowBytes()

	for range 20 {
		p := send(32, true)
		now = now.Add(50 * time.Millisecond)
		c.OnAck(contract.Feedback{Packet: p, Now: now, RTT: 40 * time.Millisecond, SRTT: 40 * time.Millisecond, Control: true})
	}
	rateAfter, ok := c.RateBytesPerSecond()
	require.True(t, ok)
	require.Equal(t, rateBefore, rateAfter, "control ACKs must not become bandwidth samples")
	require.Equal(t, windowBefore, c.WindowBytes(), "control ACKs must not grow or shrink the window")
	require.Zero(t, c.inflight)
	require.Empty(t, c.packets)

	// Control losses release space without cutting the data window.
	windowBefore = c.WindowBytes()
	controlLost := send(32, true)
	c.OnLoss(contract.Feedback{Packet: controlLost, Now: now.Add(time.Second), Control: true})
	require.Equal(t, windowBefore, c.WindowBytes(), "control loss must not cut the data window")
	require.Zero(t, c.inflight)
}

func TestBBRQuicheDuplicateAndLateFeedback(t *testing.T) {
	c := newBBRQuiche()
	now := testTime()
	p1 := contract.Sent{Path: 1, PN: 1, Size: 1200, At: now}
	c.OnSent(p1)
	require.Equal(t, 1200, c.inflight)
	ack := contract.Feedback{Packet: p1, Now: now.Add(100 * time.Millisecond), RTT: 100 * time.Millisecond}
	c.OnAck(ack)
	rate, _ := c.RateBytesPerSecond()
	window := c.WindowBytes()
	require.Zero(t, c.inflight)
	// Duplicate ACK and unknown feedback are ignored.
	c.OnAck(ack)
	c.OnAck(contract.Feedback{Packet: contract.Sent{PN: 99, Size: 1200}, Now: now.Add(200 * time.Millisecond)})
	require.Equal(t, window, c.WindowBytes())
	rateAfter, _ := c.RateBytesPerSecond()
	require.Equal(t, rate, rateAfter)

	// Loss followed by a late ACK settles the packet once.
	p2 := contract.Sent{Path: 1, PN: 2, Size: 1200, At: now.Add(300 * time.Millisecond)}
	c.OnSent(p2)
	require.Equal(t, 1200, c.inflight)
	c.OnLoss(contract.Feedback{Packet: p2, Now: now.Add(400 * time.Millisecond), SRTT: 100 * time.Millisecond})
	require.Zero(t, c.inflight)
	lostWindow := c.WindowBytes()
	c.OnAck(contract.Feedback{Packet: p2, Now: now.Add(500 * time.Millisecond), RTT: 200 * time.Millisecond})
	require.Zero(t, c.inflight)
	require.Equal(t, lostWindow, c.WindowBytes(), "late ACK must not be processed twice")
	// Duplicate loss is ignored.
	c.OnLoss(contract.Feedback{Packet: p2, Now: now.Add(600 * time.Millisecond)})
	require.Equal(t, lostWindow, c.WindowBytes())
}

func TestBBRQuicheLossRecoveryAndIdle(t *testing.T) {
	c := newBBRQuiche()
	now := testTime()
	var pn uint64
	for range 20 {
		pn++
		p := contract.Sent{PN: pn, Size: 1200, At: now}
		c.OnSent(p)
		now = now.Add(10 * time.Millisecond)
		c.OnAck(contract.Feedback{Packet: p, Now: now, RTT: 50 * time.Millisecond})
	}
	window := c.WindowBytes()
	lost := contract.Sent{PN: 21, Size: 1200, At: now}
	c.OnSent(lost)
	now = now.Add(20 * time.Millisecond)
	c.OnLoss(contract.Feedback{Packet: lost, Now: now, SRTT: 50 * time.Millisecond})
	require.LessOrEqual(t, c.WindowBytes(), window, "loss must not grow the window")

	// Idle recovery: marks app-limited and resumes quickly without a stall.
	now = now.Add(2 * time.Second)
	quicheAllow(t, c, &now, 1200)
	idleSend := contract.Sent{PN: 22, Size: 1200, At: now}
	c.OnSent(idleSend)
	require.Equal(t, 1200, c.inflight)
	now = now.Add(100 * time.Millisecond)
	c.OnAck(contract.Feedback{Packet: idleSend, Now: now, RTT: 100 * time.Millisecond})
	require.Zero(t, c.inflight)
	require.Positive(t, c.WindowBytes())
	rate, ok := c.RateBytesPerSecond()
	require.True(t, ok)
	require.Positive(t, rate)
}

func TestBBRQuichePerPathInstancesAndTransfer(t *testing.T) {
	e := m2Pair(t)
	for _, peer := range []*session{e.client, e.server} {
		require.NoError(t, peer.SetCC("bbr_quiche"))
		require.NoError(t, peer.SetActivePaths(4))
		seen := map[*bbrQuiche]bool{}
		for i, p := range peer.m2.active {
			q, ok := p.cc.(*bbrQuiche)
			require.True(t, ok, "path %d must use bbr_quiche", i)
			require.False(t, seen[q], "each path needs its own bbr_quiche instance")
			seen[q] = true
		}
	}
	c, s := e.openPair(t)
	pair := pattern(1137 * 40)
	_, err := c.Write(pair)
	require.NoError(t, err)
	require.Equal(t, pair, e.readN(t, s, len(pair)))

}

func TestBBRQuicheMigrationKeepsCC(t *testing.T) {
	e := m2Pair(t)
	for _, peer := range []*session{e.client, e.server} {
		require.NoError(t, peer.SetCC("bbr_quiche"))
	}
	for _, peer := range []*session{e.server, e.client} {
		event := PathEvent{ID: 1, Generation: 1, Confirmed: true, Validated: true}
		e.pump(t, "migration", func() bool {
			err := peer.ApplyPath(event)
			if err == ErrBusy {
				return false
			}
			require.NoError(t, err)
			return true
		}, time.Millisecond, 2000)
		_, ok := peer.m2.current.cc.(*bbrQuiche)
		require.True(t, ok, "new route after migration must keep bbr_quiche")
		require.Equal(t, "bbr_quiche", peer.m2.ccName)
	}
}

type dropControlOnceIO struct {
	contract.PacketIO
	mu      sync.Mutex
	enabled bool
	dropped bool
}

func (d *dropControlOnceIO) enable() {
	d.mu.Lock()
	d.enabled = true
	d.mu.Unlock()
}

func (d *dropControlOnceIO) Send(ctx context.Context, pkt contract.Packet) error {
	if len(pkt.Bytes) <= 64 && len(pkt.Bytes) > 1 && pkt.Bytes[1] != byte(wire.TypeACK) {
		d.mu.Lock()
		if d.enabled && !d.dropped {
			d.dropped = true
			d.mu.Unlock()
			return nil
		}
		d.mu.Unlock()
	}
	return d.PacketIO.Send(ctx, pkt)
}

// Control-frame losses are reported as control feedback: they release
// accounting and are ignored by bandwidth sampling on the receiving CC.
type feedbackSpy struct {
	mu     sync.Mutex
	acks   []contract.Feedback
	losses []contract.Feedback
}

func (s *feedbackSpy) Allow(time.Time, int, int) (bool, time.Duration) { return true, 0 }
func (s *feedbackSpy) OnSent(contract.Sent)                            {}
func (s *feedbackSpy) OnAck(f contract.Feedback) {
	s.mu.Lock()
	s.acks = append(s.acks, f)
	s.mu.Unlock()
}
func (s *feedbackSpy) OnLoss(f contract.Feedback) {
	s.mu.Lock()
	s.losses = append(s.losses, f)
	s.mu.Unlock()
}
func (s *feedbackSpy) hasLoss(match func(contract.Feedback) bool) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, f := range s.losses {
		if match(f) {
			return true
		}
	}
	return false
}
func (s *feedbackSpy) WindowBytes() int                   { return 1 << 20 }
func (s *feedbackSpy) RateBytesPerSecond() (uint64, bool) { return 1 << 20, true }
func (s *feedbackSpy) hasAck(match func(contract.Feedback) bool) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, f := range s.acks {
		if match(f) {
			return true
		}
	}
	return false
}

func TestSessionMarksControlFrameLoss(t *testing.T) {
	clock := link.NewManualClock(testTime())
	a, b := link.NewMockPair(clock, 0)
	drop := &dropControlOnceIO{PacketIO: b}
	env := &testEnv{clock: clock, pair: a.Pair(), a: a, b: b}
	env.client = start(true, a, clock, true)
	env.server = start(false, drop, clock, true)
	t.Cleanup(func() {
		env.client.Close()
		env.server.Close()
	})
	require.NoError(t, env.client.SetFEC(0, 0))
	require.NoError(t, env.server.SetFEC(0, 0))
	spy := &feedbackSpy{}
	require.NoError(t, env.server.configure(func() error {
		env.server.m2.routes[0].cc = spy
		env.server.cc = spy
		return nil
	}))
	cs, ss := env.openPair(t)
	drop.enable()
	upload := pattern(270 * 1024)
	writeDone := make(chan error, 1)
	go func() {
		_, err := cs.Write(upload)
		writeDone <- err
	}()
	got := env.readN(t, ss, len(upload))
	require.NoError(t, env.waitErr(t, "upload write", writeDone))
	require.Equal(t, upload, got)
	env.pump(t, "MAX_DATA loss and retransmit", func() bool {
		return spy.hasLoss(func(f contract.Feedback) bool {
			return f.Control && f.Packet.Size <= 64
		}) && spy.hasAck(func(f contract.Feedback) bool {
			return f.Control && f.Packet.Size <= 66
		})
	}, 20*time.Millisecond, 400)
}

type leastUnackedSpy struct {
	bbrQuicheSender
	lost []quiccongestion.PacketNumber
}

func (s *leastUnackedSpy) OnPacketsLost(pn quiccongestion.PacketNumber) {
	s.lost = append(s.lost, pn)
	s.bbrQuicheSender.OnPacketsLost(pn)
}

func checkQuicheHeap(t *testing.T, c *bbrQuiche) {
	t.Helper()
	require.Len(t, c.heap, len(c.packets), "heap and inflight map must stay in sync")
	if len(c.packets) == 0 {
		require.Empty(t, c.heap)
		return
	}
	minSeq := uint64(0)
	for _, p := range c.packets {
		if minSeq == 0 || p.senderPN < minSeq {
			minSeq = p.senderPN
		}
	}
	require.Equal(t, minSeq, c.heap[0].senderPN, "heap root must be the least unacked sender PN")
	for i, e := range c.heap {
		p, ok := c.packets[e.pn]
		require.True(t, ok)
		require.Equal(t, i, p.heapIndex)
		require.Equal(t, p.pn, e.pn)
		require.Equal(t, p.senderPN, e.senderPN)
		if i > 0 {
			parent := (i - 1) / 2
			require.LessOrEqual(t, c.heap[parent].senderPN, e.senderPN, "heap order violated at %d", i)
		}
	}
}

func TestBBRQuicheLeastUnackedWithSparseOutOfOrderFeedback(t *testing.T) {
	c := newBBRQuiche()
	spy := &leastUnackedSpy{bbrQuicheSender: c.sender}
	c.sender = spy
	now := testTime()
	sent := func(pn uint64, control bool) contract.Sent {
		p := contract.Sent{Path: 2, PN: pn, Size: 1200, At: now, Control: control}
		c.OnSent(p)
		now = now.Add(time.Millisecond)
		return p
	}
	// Sparse PNs, as allocated by the multi-path scheduler; include a control
	// frame in the middle.
	p3 := sent(3, false)
	p11 := sent(11, false)
	p25 := sent(25, true)
	p40 := sent(40, false)
	checkQuicheHeap(t, c)
	require.Len(t, c.heap, 4)

	c.OnAck(contract.Feedback{Packet: p11, Now: now, RTT: 100 * time.Millisecond})
	checkQuicheHeap(t, c)
	// p3 is the earliest sender sequence (1); p11's dense sequence (2) is
	// removed, so the least unacked sender PN stays 1.
	require.Equal(t, []quiccongestion.PacketNumber{1}, spy.lost)

	// Duplicate and unknown feedback must not touch the heap or resample.
	before := len(spy.lost)
	c.OnAck(contract.Feedback{Packet: p11, Now: now, RTT: 100 * time.Millisecond})
	c.OnLoss(contract.Feedback{Packet: contract.Sent{PN: 99, Size: 1200}, Now: now})
	require.Equal(t, before, len(spy.lost))
	checkQuicheHeap(t, c)

	c.OnLoss(contract.Feedback{Packet: p25, Now: now})
	checkQuicheHeap(t, c)
	require.Equal(t, quiccongestion.PacketNumber(1), spy.lost[len(spy.lost)-1])

	// Acking the earliest sequence advances the least-unacked to the next
	// outstanding dense sender PN (4 for p40) without scanning sparse gaps.
	c.OnAck(contract.Feedback{Packet: p3, Now: now, RTT: 100 * time.Millisecond})
	checkQuicheHeap(t, c)
	require.Equal(t, quiccongestion.PacketNumber(4), spy.lost[len(spy.lost)-1])

	// Late ack for the lost copy is ignored; duplicate loss is ignored.
	before = len(spy.lost)
	c.OnAck(contract.Feedback{Packet: p25, Now: now, RTT: 100 * time.Millisecond})
	c.OnLoss(contract.Feedback{Packet: p40, Now: now})
	require.Equal(t, before+1, len(spy.lost))
	c.OnLoss(contract.Feedback{Packet: p40, Now: now})
	require.Equal(t, before+1, len(spy.lost))
	require.Empty(t, c.packets)
	require.Empty(t, c.heap)
	require.Zero(t, c.inflight)
	require.Equal(t, quiccongestion.PacketNumber(5), spy.lost[len(spy.lost)-1],
		"empty path must clear sampler states through maxSenderPN+1")
}

func TestBBRQuicheSparseCrossPathGapDoesNotAllocate(t *testing.T) {
	c := newBBRQuiche()
	spy := &leastUnackedSpy{bbrQuicheSender: c.sender}
	c.sender = spy
	now := testTime()
	p1 := contract.Sent{Path: 1, PN: 1, Size: 1200, At: now}
	c.OnSent(p1)
	// Ten million global PNs consumed by other paths while this path had p1
	// outstanding: its next external PN is huge, but the sender-facing
	// sequence must stay dense so sing-quic's gap-filling sampler does not
	// allocate one queue slot per skipped global PN.
	const gap = uint64(10_000_000)
	p2 := contract.Sent{Path: 1, PN: gap + 2, Size: 1200, At: now.Add(time.Millisecond)}
	start := time.Now()
	c.OnSent(p2)
	require.Less(t, time.Since(start), time.Second,
		"sparse cross-path PN gap must not allocate per-gap sender state")
	require.Equal(t, uint64(2), c.nextSenderPN)
	checkQuicheHeap(t, c)

	c.OnAck(contract.Feedback{Packet: p1, Now: now.Add(100 * time.Millisecond), RTT: 100 * time.Millisecond})
	require.Equal(t, quiccongestion.PacketNumber(2), spy.lost[len(spy.lost)-1])
	c.OnAck(contract.Feedback{Packet: p2, Now: now.Add(200 * time.Millisecond), RTT: 100 * time.Millisecond})
	require.Equal(t, quiccongestion.PacketNumber(3), spy.lost[len(spy.lost)-1])
	require.Empty(t, c.packets)
	require.Empty(t, c.heap)
}

func TestBBRQuicheHeapRandomFeedback(t *testing.T) {
	c := newBBRQuiche()
	now := testTime()
	outstanding := make(map[uint64]contract.Sent)
	settled := make([]contract.Sent, 0, 4096)
	var nextPN uint64
	randState := uint64(0x9e3779b97f4a7c15)
	nextRand := func() uint64 {
		randState ^= randState << 7
		randState ^= randState >> 9
		return randState
	}
	for step := range 8000 {
		if len(outstanding) < 512 && (len(outstanding) == 0 || nextRand()%3 != 0) {
			nextPN += 1 + nextRand()%32 // sparse across paths
			p := contract.Sent{Path: uint16(nextRand() % 4), PN: nextPN, Size: 32 + int(nextRand()%1200), At: now, Control: nextRand()%5 == 0}
			c.OnSent(p)
			outstanding[p.PN] = p
			now = now.Add(time.Microsecond)
			continue
		}
		var p contract.Sent
		if len(settled) > 0 && nextRand()%10 == 0 {
			// Duplicate/late feedback for an already settled record.
			p = settled[nextRand()%uint64(len(settled))]
		} else if len(outstanding) > 0 {
			for _, p = range outstanding {
				break
			}
			delete(outstanding, p.PN)
			if len(settled) < 4096 {
				settled = append(settled, p)
			}
		} else {
			continue
		}
		c.OnAck(contract.Feedback{Packet: p, Now: now, RTT: 100 * time.Millisecond})
		if nextRand()%2 == 0 && len(outstanding) > 0 {
			var lost contract.Sent
			for _, lost = range outstanding {
				break
			}
			delete(outstanding, lost.PN)
			if len(settled) < 4096 {
				settled = append(settled, lost)
			}
			c.OnLoss(contract.Feedback{Packet: lost, Now: now, SRTT: 100 * time.Millisecond})
		}
		now = now.Add(time.Microsecond)
		if step%97 == 0 {
			checkQuicheHeap(t, c)
		}
	}
	checkQuicheHeap(t, c)
	for _, p := range outstanding {
		c.OnLoss(contract.Feedback{Packet: p, Now: now})
	}
	require.Empty(t, c.packets)
	require.Empty(t, c.heap)
	require.Zero(t, c.inflight)
	require.Zero(t, c.dataInflight)
	require.Zero(t, c.controlInflight)
}
