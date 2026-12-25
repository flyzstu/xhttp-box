//go:build with_udpx

package session

import (
	"time"

	"github.com/sagernet/sing-box/protocol/udpx/internal/contract"
	"github.com/sagernet/sing-box/protocol/udpx/internal/wire"
)

// Send budget limits (prototype §3): unique STREAM data across queued,
// selected, inflight and awaiting-retransmit states.
const (
	maxConnSendBytes   = 4 * 1024 * 1024
	maxConnSendSegs    = 4096
	maxStreamSendBytes = 2 * 1024 * 1024
	maxStreamSendSegs  = 2048
)

type opKind uint8

const (
	opOpen opKind = iota
	opStream
	opMaxData
	opReset
	opPing
	opACK
	opDatagram
	opAbandon
)

// op is one logical reliable (or best-effort) operation. Any acknowledged
// copy completes a reliable op exactly once; retransmissions use fresh PNs
// but keep the same identity (stream id, offset, length, FIN). Transient
// ops (PING, ACK, DATAGRAM) are never retransmitted. STREAM ops hold send
// budget; control and datagram ops hold none.
type op struct {
	kind     opKind
	streamID uint32
	seq      uint64 // creation order, control priority tiebreak
	opsIdx   int    // index inside session.ops for O(1) removal (-1 if unindexed)
	body     wire.Body
	data     []byte // owned STREAM chunk payload
	offset   uint64
	fin      bool

	retries        int
	done           bool
	transient      bool
	superseded     bool // replaced MAX_DATA: settle on ACK, never retransmit
	released       bool
	queued         bool // selected into txQ / waiting for dispatch
	pending        *sendRecord
	lastPN         uint64
	nextRetransmit time.Time
	sentOnce       bool
	size           int       // precomputed encoded size for datagrams
	expiry         time.Time // datagram send expiry

	releaseBudget func() // called exactly once via release
	qDelivered    bool
}

func (o *op) release() {
	if o.released {
		return
	}
	o.released = true
	if o.releaseBudget != nil {
		o.releaseBudget()
	}
}

// sendRecord maps one (path, PN) transmission to its logical operation.
// Each record settles exactly once, via ACK or loss. ccTracked is false
// for ACK frames: they are neither acknowledged nor counted in the
// congestion window (prototype §3).
type sendRecord struct {
	path            uint16
	route           *route
	pn              uint64
	sendSeq         uint64 // per-path successful-send order for loss detection
	op              *op
	size            int
	at              time.Time
	writing         bool
	inflight        bool
	lost            bool
	acked           bool
	settled         bool
	ccTracked       bool
	qTracked        bool
	qSettled        bool
	qTimedOut       bool
	qLate           bool
	qEarly          bool
	retrans         bool
	fecParity       bool
}

// fixedWindowCC is the M1 baseline congestion control: a fixed 10×1200B
// window with one packet allowed per SRTT/10, no idle burst accumulation.
// WP5 replaces it with CUBIC + pacing; the contract.CongestionControl seam
// stays identical.
type fixedWindowCC struct {
	clock         contract.Clock
	windowBytes   int
	inflightBytes int
	srtt          time.Duration
	nextSendAt    time.Time
}

func newFixedWindowCC(clock contract.Clock) *fixedWindowCC {
	return &fixedWindowCC{
		clock:       clock,
		windowBytes: 10 * datagramBudget,
		srtt:        initialSRTT,
	}
}

func (c *fixedWindowCC) Allow(now time.Time, size, inflight int) (bool, time.Duration) {
	if c.inflightBytes+size > c.windowBytes || inflight >= maxInflight {
		// Window full: wait for feedback, no timer.
		return false, 0
	}
	if now.Before(c.nextSendAt) {
		return false, c.nextSendAt.Sub(now)
	}
	return true, 0
}

func (c *fixedWindowCC) OnSent(s contract.Sent) {
	c.inflightBytes += s.Size
	// No burst accumulation after idle: the schedule never runs ahead of
	// now, so at most one packet per SRTT/10 interval.
	base := c.nextSendAt
	if base.Before(s.At) {
		base = s.At
	}
	c.nextSendAt = base.Add(c.pacingInterval())
}

func (c *fixedWindowCC) pacingInterval() time.Duration {
	d := c.srtt / 10
	if d < time.Microsecond {
		d = time.Microsecond
	}
	return d
}

func (c *fixedWindowCC) OnAck(f contract.Feedback) {
	c.inflightBytes -= f.Packet.Size
	if c.inflightBytes < 0 {
		c.inflightBytes = 0
	}
	if f.RTT > 0 {
		c.srtt = f.SRTT
	}
}

func (c *fixedWindowCC) OnLoss(f contract.Feedback) {
	c.inflightBytes -= f.Packet.Size
	if c.inflightBytes < 0 {
		c.inflightBytes = 0
	}
}

func (c *fixedWindowCC) WindowBytes() int { return c.windowBytes }

func (c *fixedWindowCC) RateBytesPerSecond() (uint64, bool) {
	if c.srtt <= 0 {
		return 0, false
	}
	return uint64(c.windowBytes) * uint64(time.Second) / uint64(c.srtt), true
}

var _ contract.CongestionControl = (*fixedWindowCC)(nil)

// reserveSend charges the connection and stream send budgets for one chunk.
// It reports whether the full chunk fits; nothing is charged on refusal.
func (s *session) reserveSend(st *stream, n int) bool {
	if s.sendBudgetUsed+n > maxConnSendBytes || s.sendSegments+1 > maxConnSendSegs {
		return false
	}
	if st.sendBudgetUsed+n > maxStreamSendBytes || st.sendSegments+1 > maxStreamSendSegs {
		return false
	}
	s.sendBudgetUsed += n
	s.sendSegments++
	st.sendBudgetUsed += n
	st.sendSegments++
	return true
}

func (s *session) releaseSend(st *stream, n int) {
	if s.sendBudgetUsed >= n {
		s.sendBudgetUsed -= n
	} else {
		s.sendBudgetUsed = 0
	}
	if s.sendSegments > 0 {
		s.sendSegments--
	}
	if st.sendBudgetUsed >= n {
		st.sendBudgetUsed -= n
	} else {
		st.sendBudgetUsed = 0
	}
	if st.sendSegments > 0 {
		st.sendSegments--
	}
	st.wakeWrite()
	// Connection-level budget or segments freed: wake other streams that
	// are blocked on the shared limits, in round-robin order so none
	// starves (prototype §3).
	for _, other := range s.roundRobin {
		if other == st || other.reset || other.released {
			continue
		}
		if len(other.writeWaiters) == 0 && !other.pendingFIN {
			continue
		}
		other.wakeWrite()
	}
}

// newStreamOp creates a reserved STREAM op. The caller already charged one
// segment and len(data) bytes through reserveSend.
func (s *session) newStreamOp(st *stream, data []byte, offset uint64, fin bool) *op {
	o := &op{
		kind:     opStream,
		streamID: st.id,
		seq:      s.nextOpSeq,
		opsIdx:   -1,
		data:     data,
		offset:   offset,
		fin:      fin,
	}
	s.nextOpSeq++
	n := len(data)
	o.releaseBudget = func() { s.releaseSend(st, n) }
	s.addOp(o)
	st.sendOps = append(st.sendOps, o)
	return o
}

func (s *session) streamBody(o *op) wire.Body {
	return &wire.StreamBody{ID: o.streamID, Offset: o.offset, FIN: o.fin, Data: o.data}
}
