//go:build with_udpx

// Package link provides the WP3 in-memory PacketIO mock pair and manual clock
// for UDPX tests. Design reference (not code reuse):
// protocol/kcpovertcp/internal/rawlink/mock.go and weaknet_test.go lossyPair;
// this mock speaks contract.Packet datagrams, not raw Ethernet frames.
package link

import (
	"cmp"
	"context"
	"net"
	"slices"
	"sync"
	"time"

	"github.com/sagernet/sing-box/protocol/udpx/internal/contract"
	E "github.com/sagernet/sing/common/exceptions"
)

// MaxDatagramSize is the M1 PacketIO plaintext budget (prototype §1).
const MaxDatagramSize = 1200

// ScriptEvent describes what the simulated network does to one sent packet.
// It is triggered by direction and per-direction send ordinal.
type ScriptEvent struct {
	// Drop loses the packet; Send still returns success.
	Drop bool
	// Duplicate delivers this many extra independent copies.
	Duplicate int
	// Delay adds delivery delay on top of the pair's base latency.
	Delay time.Duration
	// Reorder holds the packet until this many later sends of the same
	// direction have been enqueued, then delivers it after them.
	Reorder int
}

// Script selects events by direction (0 = first link -> second link,
// 1 = reverse) and send ordinal (0-based, counted at Send entry).
type Script func(dir, seq int) ScriptEvent

// FailFunc injects local write failures: a non-nil error makes Send fail
// before the packet enters the simulated network. The send ordinal is still
// consumed.
type FailFunc func(dir, seq int) error

// MockPair wires two MockLink endpoints over a deterministic network driven
// by a ManualClock. Each new connection must use a fresh pair.
type MockPair struct {
	clock   *ManualClock
	latency time.Duration
	a, b    *MockLink

	mu       sync.Mutex
	script   Script
	fail     FailFunc
	seq      [2]int
	schedSeq int
	waiting  []heldPacket
	pending  []scheduledPacket
}

type heldPacket struct {
	dir   int
	ready int // deliver once seq[dir] reaches ready
	delay time.Duration
	pkt   contract.Packet
}

type scheduledPacket struct {
	at  time.Time
	seq int // insertion order tiebreak
	dst *MockLink
	pkt contract.Packet
}

// NewMockPair returns two linked endpoints. latency is the base one-way
// delivery delay applied to every packet; 0 delivers synchronously at Send.
func NewMockPair(clock *ManualClock, latency time.Duration) (*MockLink, *MockLink) {
	p := &MockPair{clock: clock, latency: latency}
	p.a = &MockLink{pair: p, dir: 0, rx: make(chan contract.Packet, 4096), closed: make(chan struct{})}
	p.b = &MockLink{pair: p, dir: 1, rx: make(chan contract.Packet, 4096), closed: make(chan struct{})}
	return p.a, p.b
}

// Pair returns the pair controlling this link's simulated network.
func (m *MockLink) Pair() *MockPair {
	return m.pair
}

// Advance moves the manual clock forward by d and synchronously delivers
// every delayed packet whose delivery time is reached, in (deadline,
// enqueue order) order. Delivery is deterministic: no goroutines, no sleeps.
func (p *MockPair) Advance(d time.Duration) {
	p.clock.Advance(d)
	now := p.clock.Now()
	p.mu.Lock()
	var due []scheduledPacket
	p.pending = slices.DeleteFunc(p.pending, func(s scheduledPacket) bool {
		if !s.at.After(now) {
			due = append(due, s)
			return true
		}
		return false
	})
	p.mu.Unlock()
	slices.SortStableFunc(due, func(a, b scheduledPacket) int {
		if c := a.at.Compare(b.at); c != 0 {
			return c
		}
		return cmp.Compare(a.seq, b.seq)
	})
	for _, s := range due {
		s.dst.enqueue(s.pkt)
	}
}

// SetScript installs the per-direction, per-ordinal network script.
func (p *MockPair) SetScript(script Script) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.script = script
}

// SetFail installs the local write failure injector.
func (p *MockPair) SetFail(fail FailFunc) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.fail = fail
}

func (p *MockPair) peerOf(dir int) *MockLink {
	if dir == 0 {
		return p.b
	}
	return p.a
}

func (p *MockPair) schedule(dst *MockLink, pkt contract.Packet, delay time.Duration) {
	if delay <= 0 {
		dst.enqueue(pkt)
		return
	}
	p.mu.Lock()
	p.pending = append(p.pending, scheduledPacket{
		at:  p.clock.Now().Add(delay),
		seq: p.schedSeq,
		dst: dst,
		pkt: pkt,
	})
	p.schedSeq++
	p.mu.Unlock()
}

// releaseHeld delivers reordered packets whose release ordinal was reached.
func (p *MockPair) releaseHeld() {
	p.mu.Lock()
	var ready []heldPacket
	p.waiting = slices.DeleteFunc(p.waiting, func(h heldPacket) bool {
		if p.seq[h.dir] >= h.ready {
			ready = append(ready, h)
			return true
		}
		return false
	})
	p.mu.Unlock()
	for _, h := range ready {
		p.schedule(p.peerOf(h.dir), h.pkt, h.delay)
	}
}

// MockLink is one endpoint of a MockPair, implementing contract.PacketIO.
// Receive transfers exclusive buffer ownership; Send borrows the packet only
// until it returns and copies before the data enters the network. Close is
// idempotent and unblocks pending calls.
type MockLink struct {
	pair   *MockPair
	dir    int
	rx     chan contract.Packet
	closed chan struct{}

	mu         sync.Mutex
	closedFlag bool
}

var _ contract.PacketIO = (*MockLink)(nil)

func (m *MockLink) Receive(ctx context.Context) (contract.Packet, error) {
	select {
	case <-m.closed:
		return contract.Packet{}, net.ErrClosed
	default:
	}
	select {
	case pkt := <-m.rx:
		return pkt, nil
	default:
	}
	select {
	case pkt := <-m.rx:
		return pkt, nil
	case <-m.closed:
		return contract.Packet{}, net.ErrClosed
	case <-ctx.Done():
		return contract.Packet{}, context.Cause(ctx)
	}
}

func (m *MockLink) Send(ctx context.Context, pkt contract.Packet) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	select {
	case <-m.closed:
		return net.ErrClosed
	default:
	}
	if len(pkt.Bytes) > MaxDatagramSize {
		return E.New("udpx: packet exceeds ", MaxDatagramSize, " byte budget: ", len(pkt.Bytes))
	}
	p := m.pair
	p.mu.Lock()
	seq := p.seq[m.dir]
	p.seq[m.dir]++
	script, fail := p.script, p.fail
	p.mu.Unlock()
	if fail != nil {
		if err := fail(m.dir, seq); err != nil {
			return err
		}
	}
	var event ScriptEvent
	if script != nil {
		event = script(m.dir, seq)
	}
	if event.Drop {
		p.releaseHeld()
		return nil
	}
	for range 1 + max(event.Duplicate, 0) {
		// Independent copy per delivered instance: the caller may reuse its
		// buffer as soon as Send returns, and copies must not alias.
		data := make([]byte, len(pkt.Bytes))
		copy(data, pkt.Bytes)
		out := contract.Packet{Path: pkt.Path, Bytes: data}
		if event.Reorder > 0 {
			p.mu.Lock()
			p.waiting = append(p.waiting, heldPacket{
				dir:   m.dir,
				ready: p.seq[m.dir] + event.Reorder,
				delay: event.Delay,
				pkt:   out,
			})
			p.mu.Unlock()
			continue
		}
		p.schedule(p.peerOf(m.dir), out, p.latency+event.Delay)
	}
	p.releaseHeld()
	return nil
}

func (m *MockLink) Close() error {
	m.mu.Lock()
	if m.closedFlag {
		m.mu.Unlock()
		return nil
	}
	m.closedFlag = true
	m.mu.Unlock()
	close(m.closed)
	return nil
}

func (m *MockLink) enqueue(pkt contract.Packet) {
	select {
	case <-m.closed:
		return
	default:
	}
	select {
	case m.rx <- pkt:
	default: // receive queue full: drop, like a real network
	}
}
