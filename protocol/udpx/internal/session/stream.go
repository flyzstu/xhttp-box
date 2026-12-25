//go:build with_udpx

package session

import (
	"context"
	"io"
	"math"
	"math/bits"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/protocol/udpx/internal/contract"
	"github.com/sagernet/sing-box/protocol/udpx/internal/wire"
	E "github.com/sagernet/sing/common/exceptions"
)

// stream is one logical bidirectional byte stream. All fields are owned by
// the session loop; net.Conn methods only enqueue requests and wait.
type stream struct {
	s      *session
	id     uint32
	client bool

	// Send side.
	sendLimit      uint64 // peer-advertised exclusive end
	sendOffset     uint64 // next offset to frame
	sendOps        []*op  // unacknowledged segments, in offset order
	sendBudgetUsed int
	sendSegments   int
	writeWaiters   []*request
	closeWriteReq  *request
	sentFIN        bool
	sentFINAcked   bool
	finOffset      uint64
	finQueued      bool
	pendingFIN     bool
	writeClosed    bool
	retransmitTurn bool

	// Receive side. Buffered-but-unread bytes live in fixed-size pages
	// with a per-page validity bitmap (prototype §2): overlap never
	// double-bills and no object is allocated for a single-byte gap.
	recvPages     map[uint64]*recvPage
	recvDelivered uint64
	recvBytes     int    // valid buffered bytes, ≤ maxStreamRecv
	maxRecvEnd    uint64 // highest received end: delivered + buffered + out-of-order
	recvFIN       bool
	finalSize     uint64

	consumed           uint64
	published          uint64 // last advertised exclusive limit
	recvWindow         uint64 // current receive window size (>= initialCredit)
	lastCreditConsumed uint64
	maxDataOp          *op
	readWaiters        []*request

	reset     bool
	resetCode uint16
	released  bool

	// Set by net.Conn setters from caller goroutines; read at call entry.
	readDeadline  atomic.Int64
	writeDeadline atomic.Int64
	// deadlineCh is closed and replaced on every deadline change so a
	// blocked Read/Write rebuilds its wait context and re-evaluates.
	deadlineMu sync.Mutex
	deadlineCh chan struct{}
}

// recvPageSize is the fixed reassembly page size. Pages are the only
// receive-side allocation: one page covers a 4KiB offset region and carries
// a bitmap of the bytes actually received.
const recvPageSize = 4096

type recvPage struct {
	data  [recvPageSize]byte
	valid [recvPageSize / 64]uint64
	bits  int // valid bytes stored in this page
}

func (p *recvPage) validAt(i int) bool {
	return p.valid[i>>6]&(uint64(1)<<(uint(i)&63)) != 0
}

func (p *recvPage) mark(i int) {
	w, b := i>>6, uint(i)&63
	mask := uint64(1) << b
	if p.valid[w]&mask == 0 {
		p.valid[w] |= mask
		p.bits++
	}
}

func (p *recvPage) clear(i int) {
	w, b := i>>6, uint(i)&63
	mask := uint64(1) << b
	if p.valid[w]&mask != 0 {
		p.valid[w] &^= mask
		p.bits--
	}
}

var recvPagePool = sync.Pool{
	New: func() any {
		return new(recvPage)
	},
}

func acquireRecvPage() *recvPage {
	return recvPagePool.Get().(*recvPage)
}

func releaseRecvPage(p *recvPage) {
	if p.bits != 0 {
		p.valid = [recvPageSize / 64]uint64{}
		p.bits = 0
	}
	recvPagePool.Put(p)
}

func wordRangeMask(lo, hi int) uint64 {
	if hi-lo >= 64 {
		return ^uint64(0)
	}
	return ((uint64(1) << uint(hi-lo)) - 1) << uint(lo)
}

func (p *recvPage) hasAnyValid(start, end int) bool {
	if p.bits == 0 {
		return false
	}
	for pos := start; pos < end; {
		w := pos >> 6
		lo := pos & 63
		hi := min(64, lo+(end-pos))
		if p.valid[w]&wordRangeMask(lo, hi) != 0 {
			return true
		}
		pos += hi - lo
	}
	return false
}

func (p *recvPage) markRangeFresh(start, end int) {
	for pos := start; pos < end; {
		w := pos >> 6
		lo := pos & 63
		hi := min(64, lo+(end-pos))
		p.valid[w] |= wordRangeMask(lo, hi)
		pos += hi - lo
	}
	p.bits += end - start
}

func (p *recvPage) clearRangeValid(start, end int) {
	for pos := start; pos < end; {
		w := pos >> 6
		lo := pos & 63
		hi := min(64, lo+(end-pos))
		p.valid[w] &^= wordRangeMask(lo, hi)
		pos += hi - lo
	}
	p.bits -= end - start
}

func (p *recvPage) contiguousValidLen(start, maxLen int) int {
	limit := min(recvPageSize, start+maxLen)
	pos := start
	for pos < limit {
		w := pos >> 6
		bit := pos & 63
		shifted := p.valid[w] >> uint(bit)
		run := bits.TrailingZeros64(^shifted)
		rem := min(64-bit, limit-pos)
		if run >= rem {
			pos += rem
			continue
		}
		pos += run
		break
	}
	return pos - start
}

func newStream(s *session, id uint32, client bool) *stream {
	return &stream{
		s:          s,
		id:         id,
		client:     client,
		sendLimit:  initialCredit,
		published:  initialCredit,
		recvWindow: initialCredit,
		recvPages:  make(map[uint64]*recvPage),
		deadlineCh: make(chan struct{}),
	}
}

func (st *stream) maxRecvCap() int {
	if st.s.m2 == nil {
		return maxStreamRecv
	}
	return max(maxStreamRecv, int(st.recvWindow))
}

var _ contract.Stream = (*stream)(nil)

// ---- net.Conn ----

func (st *stream) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	// req.ctx stays nil: the wait context is re-evaluated on every deadline
	// change, so SetDeadline can shorten, extend or clear it while this Read
	// is blocked. submit still uses the entry context for early rejection.
	notify := st.deadlineNotify()
	entry := st.waitContext(&st.readDeadline)
	if err := entry.ctx.Err(); err != nil {
		cause := context.Cause(entry.ctx)
		entry.cancel()
		return 0, cause
	}
	req := &request{
		kind:     reqRead,
		streamID: st.id,
		data:     p,
		reply:    make(chan any, 1),
	}
	if err := st.s.submit(entry.ctx, req); err != nil {
		entry.cancel()
		return 0, err
	}
	ctx := entry
	for {
		select {
		case v := <-req.reply:
			ctx.cancel()
			res := v.(readResult)
			return res.n, res.err
		case <-notify:
			// Deadline changed while parked: rebuild against the new
			// instant and re-evaluate.
			ctx.cancel()
			notify = st.deadlineNotify()
			ctx = st.waitContext(&st.readDeadline)
		case <-ctx.ctx.Done():
			// Prefer a result that completed together with the deadline
			// so delivered bytes are not lost (prototype §4).
			select {
			case v := <-req.reply:
				ctx.cancel()
				res := v.(readResult)
				return res.n, res.err
			default:
			}
			cause := context.Cause(ctx.ctx)
			ctx.cancel()
			st.s.cancelRequest(req.reply)
			select {
			case v := <-req.reply:
				res := v.(readResult)
				return res.n, res.err
			default:
			}
			return 0, cause
		case <-st.s.done:
			select {
			case v := <-req.reply:
				ctx.cancel()
				res := v.(readResult)
				return res.n, res.err
			default:
			}
			ctx.cancel()
			return 0, st.s.closeErr
		}
	}
}

func (st *stream) Write(p []byte) (int, error) {
	// A single admission is bounded by both stream and connection budgets.
	// Only report success once all bytes have been copied.
	total := 0
	for total < len(p) {
		n, err := st.writeSome(p[total:])
		total += n
		if err != nil {
			return total, err
		}
	}
	return total, nil
}

func (st *stream) writeSome(p []byte) (int, error) {
	// Like Read: the wait context follows SetDeadline changes live.
	notify := st.deadlineNotify()
	entry := st.waitContext(&st.writeDeadline)
	if err := entry.ctx.Err(); err != nil {
		cause := context.Cause(entry.ctx)
		entry.cancel()
		return 0, cause
	}
	req := &request{
		kind:     reqWrite,
		streamID: st.id,
		data:     p,
		reply:    make(chan any, 1),
	}
	if err := st.s.submit(entry.ctx, req); err != nil {
		entry.cancel()
		return 0, err
	}
	ctx := entry
	for {
		select {
		case v := <-req.reply:
			ctx.cancel()
			res := v.(writeResult)
			return res.n, res.err
		case <-notify:
			ctx.cancel()
			notify = st.deadlineNotify()
			ctx = st.waitContext(&st.writeDeadline)
		case <-ctx.ctx.Done():
			// Prefer a result that completed together with the deadline
			// so accepted data is not lost (prototype §4).
			select {
			case v := <-req.reply:
				ctx.cancel()
				res := v.(writeResult)
				return res.n, res.err
			default:
			}
			cause := context.Cause(ctx.ctx)
			ctx.cancel()
			st.s.cancelRequest(req.reply)
			select {
			case v := <-req.reply:
				res := v.(writeResult)
				return res.n, res.err
			default:
			}
			return 0, cause
		case <-st.s.done:
			select {
			case v := <-req.reply:
				ctx.cancel()
				res := v.(writeResult)
				return res.n, res.err
			default:
			}
			ctx.cancel()
			return 0, st.s.closeErr
		}
	}
}

type waitCtx struct {
	ctx    context.Context
	cancel context.CancelFunc
}

func (st *stream) waitContext(deadline *atomic.Int64) waitCtx {
	v := deadline.Load()
	if v == 0 {
		return waitCtx{ctx: context.Background(), cancel: func() {}}
	}
	ctx, cancel := context.WithDeadlineCause(context.Background(), time.Unix(0, v), os.ErrDeadlineExceeded)
	return waitCtx{ctx: ctx, cancel: cancel}
}

// Close cancels the stream: a RESET(1) is queued reliably; blocked callers
// fail immediately. The peer's RESET acknowledgment releases the op.
func (st *stream) Close() error {
	req := &request{kind: reqCancelStream, streamID: st.id, reply: make(chan any, 1)}
	select {
	case st.s.reqQ <- req:
	case <-st.s.done:
		return nil
	}
	select {
	case <-req.reply:
	case <-st.s.done:
	}
	return nil
}

// presetReceive seeds the receive high-water state (delivered cursor and
// published credit) through the event loop instead of writing loop-owned
// fields directly. Test-only.
func (st *stream) presetReceive(delivered, published uint64) error {
	req := &request{
		kind:            reqPresetReceive,
		streamID:        st.id,
		presetDelivered: delivered,
		presetPublished: published,
		reply:           make(chan any, 1),
	}
	if err := st.s.submit(context.Background(), req); err != nil {
		return err
	}
	select {
	case v := <-req.reply:
		if err, ok := v.(error); ok {
			return err
		}
		return nil
	case <-st.s.done:
		return nil
	}
}

// CloseWrite idempotently queues a FIN after already accepted data. Later
// writes return net.ErrClosed; the read direction stays usable.
func (st *stream) CloseWrite() error {
	req := &request{
		kind:     reqCloseWrite,
		streamID: st.id,
		reply:    make(chan any, 1),
	}
	if err := st.s.submit(context.Background(), req); err != nil {
		return err
	}
	select {
	case v := <-req.reply:
		if err, ok := v.(error); ok {
			return err
		}
		return nil
	case <-st.s.done:
		return st.s.closeErr
	}
}

func (st *stream) LocalAddr() net.Addr  { return streamAddr{client: st.client, id: st.id} }
func (st *stream) RemoteAddr() net.Addr { return streamAddr{client: !st.client, id: st.id} }

// Deadline methods only store the instant; each Read/Wait builds its own
// context. net.Conn requires goroutine-safe setters, so these are atomic.
func deadlineNanos(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.UnixNano()
}

func (st *stream) SetDeadline(t time.Time) error {
	v := deadlineNanos(t)
	st.readDeadline.Store(v)
	st.writeDeadline.Store(v)
	st.signalDeadlineChange()
	return nil
}

func (st *stream) SetReadDeadline(t time.Time) error {
	st.readDeadline.Store(deadlineNanos(t))
	st.signalDeadlineChange()
	return nil
}

func (st *stream) SetWriteDeadline(t time.Time) error {
	st.writeDeadline.Store(deadlineNanos(t))
	st.signalDeadlineChange()
	return nil
}

// signalDeadlineChange wakes blocked Read/Write calls so they re-evaluate
// against the new deadline (prototype §4).
func (st *stream) signalDeadlineChange() {
	st.deadlineMu.Lock()
	close(st.deadlineCh)
	st.deadlineCh = make(chan struct{})
	st.deadlineMu.Unlock()
}

// deadlineNotify returns the channel closed by the next deadline change. It
// must be captured before loading the deadline so a change never goes
// unnoticed.
func (st *stream) deadlineNotify() <-chan struct{} {
	st.deadlineMu.Lock()
	defer st.deadlineMu.Unlock()
	return st.deadlineCh
}

// ---- loop-side send ----

// acceptWrite copies and reserves as much of the request as fits, then
// replies with the accepted byte count. Data beyond peer credit stays
// inside the send budget but is not framed yet.
func (st *stream) acceptWrite(req *request) {
	if st.writeClosed || st.reset || st.released {
		req.respond(writeResult{err: net.ErrClosed})
		return
	}
	if req.ctx != nil && req.ctx.Err() != nil {
		req.respond(writeResult{err: context.Cause(req.ctx)})
		return
	}
	if uint64(len(req.data)) > math.MaxUint64-st.sendOffset {
		// The send offset space is exhausted: terminate the stream instead
		// of wrapping (prototype §1).
		req.respond(writeResult{err: errOffsetExhausted})
		st.s.abortStream(st, wire.ResetRetryExhausted)
		return
	}
	n := st.acceptBytes(req.data)
	if n == 0 {
		// Send budget or segment limit full: park until it frees, the
		// deadline fires, the caller cancels or the stream closes.
		st.writeWaiters = append(st.writeWaiters, req)
		return
	}
	req.respond(writeResult{n: n})
}

// acceptBytes frames up to send-budget limits from p, copying into owned
// chunks. Peer credit is checked only when a segment is selected for sending
// so accepted data beyond credit remains inside the send budget.
func (st *stream) acceptBytes(p []byte) int {
	accepted := 0
	for accepted < len(p) {
		n := min(len(p)-accepted, maxStreamChunk)
		if st.s.m2 != nil {
			n = min(n, 1137)
		}
		if !st.s.reserveSend(st, n) {
			break
		}
		data := make([]byte, n)
		copy(data, p[accepted:accepted+n])
		st.s.newStreamOp(st, data, st.sendOffset, false)
		st.sendOffset += uint64(n)
		accepted += n
	}
	return accepted
}

func (st *stream) queueFIN(req *request) {
	if st.reset || st.released {
		req.respond(net.ErrClosed)
		return
	}
	if st.writeClosed {
		// Idempotent: no second FIN is queued.
		req.respond(nil)
		return
	}
	st.writeClosed = true
	st.sentFIN = true
	st.finOffset = st.sendOffset
	st.closeWriteReq = req
	st.tryQueueFIN()
	if st.finQueued && st.closeWriteReq == req {
		st.closeWriteReq = nil
		req.respond(nil)
	}
}

func (st *stream) tryQueueFIN() {
	if st.finQueued || !st.sentFIN || st.released || st.reset {
		return
	}
	// Attach FIN to an unsent tail segment at the final offset.
	for i := len(st.sendOps) - 1; i >= 0; i-- {
		o := st.sendOps[i]
		if o.done || o.sentOnce || o.queued || o.pending != nil {
			continue
		}
		if o.offset+uint64(len(o.data)) == st.finOffset {
			o.fin = true
			st.finQueued = true
			st.pendingFIN = false
			if st.closeWriteReq != nil {
				st.closeWriteReq.respond(nil)
				st.closeWriteReq = nil
			}
			return
		}
	}
	// No unsent tail segment: bare FIN. Empty data is only valid with FIN.
	if !st.s.reserveSend(st, 0) {
		st.pendingFIN = true
		return
	}
	st.pendingFIN = false
	st.s.newStreamOp(st, nil, st.finOffset, true)
	st.finQueued = true
	if st.closeWriteReq != nil {
		st.closeWriteReq.respond(nil)
		st.closeWriteReq = nil
	}
}

func (st *stream) fitsCredit(o *op) bool {
	if o.offset > st.sendLimit {
		return false
	}
	return uint64(len(o.data)) <= st.sendLimit-o.offset
}

// pickSend chooses this stream's next chunk: lost retransmissions alternate
// with new data; among new data, offsets ascend. Data beyond peer credit is
// skipped while staying inside the send budget.
func (st *stream) pickSend(now time.Time) *sendJob {
	var retransmit, fresh *op
	for _, o := range st.sendOps {
		if o.done || o.queued {
			continue
		}
		if o.pending != nil {
			if !o.pending.lost || now.Before(o.nextRetransmit) || !st.fitsCredit(o) {
				continue
			}
			if retransmit == nil {
				retransmit = o
			}
			continue
		}
		if fresh == nil && st.fitsCredit(o) {
			fresh = o
		}
	}
	var chosen *op
	switch {
	case retransmit != nil && fresh != nil:
		if st.retransmitTurn {
			chosen = retransmit
		} else {
			chosen = fresh
		}
		st.retransmitTurn = !st.retransmitTurn
	case retransmit != nil:
		chosen = retransmit
	default:
		chosen = fresh
	}
	if chosen == nil {
		return nil
	}
	body := st.s.streamBody(chosen)
	return &sendJob{op: chosen, body: body, size: wire.EncodedSize(body)}
}

// hasSendable reports whether pickSend would find work without mutating
// retransmit state (used by timer planning).
func (st *stream) hasSendable(now time.Time) bool {
	for _, o := range st.sendOps {
		if o.done || o.queued {
			continue
		}
		if o.pending != nil {
			if o.pending.lost && !now.Before(o.nextRetransmit) && st.fitsCredit(o) {
				return true
			}
			continue
		}
		if st.fitsCredit(o) {
			return true
		}
	}
	return false
}

func (st *stream) wakeWrite() {
	if st.reset || st.released {
		failWriteWaiters(st.writeWaiters, net.ErrClosed)
		st.writeWaiters = nil
		if st.closeWriteReq != nil {
			st.closeWriteReq.respond(net.ErrClosed)
			st.closeWriteReq = nil
		}
		return
	}
	if st.writeClosed {
		// Writes are dead after CloseWrite, but the pending FIN may fit
		// now that budget or segments were released.
		if st.pendingFIN {
			st.tryQueueFIN()
		}
		failWriteWaiters(st.writeWaiters, net.ErrClosed)
		st.writeWaiters = nil
		return
	}
	if st.pendingFIN {
		st.tryQueueFIN()
	}
	if len(st.writeWaiters) == 0 {
		return
	}
	i := 0
	for _, req := range st.writeWaiters {
		if req.ctx != nil && req.ctx.Err() != nil {
			req.respond(writeResult{err: context.Cause(req.ctx)})
			continue
		}
		if i == 0 {
			n := st.acceptBytes(req.data)
			if n > 0 {
				req.respond(writeResult{n: n})
				continue
			}
			// Head waiter still blocked: keep FIFO order, no overtaking.
		}
		st.writeWaiters[i] = req
		i++
	}
	st.writeWaiters = st.writeWaiters[:i]
}

func failWriteWaiters(waiters []*request, err error) {
	for _, req := range waiters {
		req.respond(writeResult{err: err})
	}
}

// ---- loop-side receive ----

// receive buffers one fresh STREAM frame. It returns whether the PN may be
// acknowledged: only after the data is fully processed. Credit violations
// and conflicts escalate to RESET(4) and still acknowledge the PN.
func (st *stream) receive(body *wire.StreamBody, data []byte) bool {
	if st.reset || st.released {
		return true
	}
	if body.Offset > math.MaxUint64-uint64(len(data)) {
		st.s.abortStream(st, wire.ResetProtocolError)
		return true
	}
	start, end := body.Offset, body.Offset+uint64(len(data))
	if st.recvFIN && end > st.finalSize {
		st.s.abortStream(st, wire.ResetProtocolError)
		return true
	}
	if end > st.published {
		st.s.abortStream(st, wire.ResetProtocolError)
		return true
	}
	if body.FIN {
		if st.recvFIN {
			if st.finalSize != end {
				st.s.abortStream(st, wire.ResetProtocolError)
				return true
			}
		} else {
			// The first FIN fixes the final size: any data already
			// received beyond it conflicts (prototype §2).
			if end < st.maxRecvEnd {
				st.s.abortStream(st, wire.ResetProtocolError)
				return true
			}
			st.recvFIN = true
			st.finalSize = end
		}
	}
	if end > st.maxRecvEnd {
		st.maxRecvEnd = end
	}
	if end <= st.recvDelivered {
		// Fully delivered prefix (including bare FIN at recvDelivered):
		// bytes already handed to the application cannot be re-verified.
		if body.FIN {
			st.wakeRead()
			st.s.maybeReleaseStream(st)
		}
		return true
	}
	off := start
	payload := data
	if start < st.recvDelivered {
		off = st.recvDelivered
		payload = data[int(st.recvDelivered-start):]
	}
	if len(payload) > 0 {
		if !st.buffer(off, payload) {
			// Temporarily unable to buffer: do not acknowledge; the
			// sender keeps ownership and retransmits.
			return false
		}
		if st.reset || st.released {
			return true
		}
	}
	st.publishCredit(false)
	st.wakeRead()
	st.s.maybeReleaseStream(st)
	return true
}

// buffer stores payload at off (>= recvDelivered) into fixed pages under the
// per-stream and connection reorder bounds. Only newly valid bytes are
// billed to recvBytes and connRecvBytes; overlapping bytes must match and
// are never charged twice (prototype §2). A data conflict aborts with
// RESET(4) and reports handled; a bound violation stores nothing and asks
// for no ACK.
func (st *stream) buffer(off uint64, payload []byte) bool {
	newBytes := 0
	for i := 0; i < len(payload); {
		idx := (off + uint64(i)) / recvPageSize
		inPage := int((off + uint64(i)) % recvPageSize)
		n := min(len(payload)-i, recvPageSize-inPage)
		if p := st.recvPages[idx]; p != nil && p.hasAnyValid(inPage, inPage+n) {
			for j := range n {
				if p.validAt(inPage + j) {
					if p.data[inPage+j] != payload[i+j] {
						st.s.abortStream(st, wire.ResetProtocolError)
						return true
					}
				} else {
					newBytes++
				}
			}
		} else {
			newBytes += n
		}
		i += n
	}
	if st.recvBytes+newBytes > st.maxRecvCap() || st.s.connRecvBytes+newBytes > maxConnRecv {
		return false
	}
	for i := 0; i < len(payload); {
		idx := (off + uint64(i)) / recvPageSize
		inPage := int((off + uint64(i)) % recvPageSize)
		n := min(len(payload)-i, recvPageSize-inPage)
		p := st.recvPages[idx]
		if p == nil {
			p = acquireRecvPage()
			st.recvPages[idx] = p
		}
		if !p.hasAnyValid(inPage, inPage+n) {
			copy(p.data[inPage:inPage+n], payload[i:i+n])
			p.markRangeFresh(inPage, inPage+n)
		} else {
			for j := range n {
				if !p.validAt(inPage + j) {
					p.mark(inPage + j)
					p.data[inPage+j] = payload[i+j]
				}
			}
		}
		i += n
	}
	st.recvBytes += newBytes
	st.s.connRecvBytes += newBytes
	return true
}

// hasBufferedHead reports whether the next deliverable byte is buffered.
func (st *stream) hasBufferedHead() bool {
	p := st.recvPages[st.recvDelivered/recvPageSize]
	return p != nil && p.validAt(int(st.recvDelivered%recvPageSize))
}

// fill copies the contiguous run of buffered bytes starting at
// recvDelivered into dst, clearing validity as bytes are handed over, and
// returns the number of bytes copied.
func (st *stream) fill(dst []byte) int {
	off := st.recvDelivered
	n := 0
	for n < len(dst) {
		idx := off / recvPageSize
		p := st.recvPages[idx]
		if p == nil {
			break
		}
		inPage := int(off % recvPageSize)
		copied := p.contiguousValidLen(inPage, len(dst)-n)
		if copied == 0 {
			break
		}
		copy(dst[n:n+copied], p.data[inPage:inPage+copied])
		p.clearRangeValid(inPage, inPage+copied)
		n += copied
		off += uint64(copied)
		if p.bits == 0 {
			delete(st.recvPages, idx)
			releaseRecvPage(p)
		}
		if inPage+copied < recvPageSize {
			break // gap: the contiguous run ends inside this page
		}
	}
	return n
}

// targetRecvWindow computes the receive window to advertise in MAX_DATA.
// M1 keeps the fixed initialCredit window; M2 smoothly auto-tunes up to
// maxM2StreamRecv (4 MiB) for high-BDP flows while respecting connection
// memory headroom.
func (st *stream) targetRecvWindow() uint64 {
	win := st.recvWindow
	if win < initialCredit {
		win = initialCredit
	}
	if st.s.m2 == nil {
		return initialCredit
	}
	if st.s.connRecvBytes >= maxConnRecv/2 {
		return win
	}
	if st.consumed >= 2*win && win < maxM2StreamRecv {
		win = min(win*2, uint64(maxM2StreamRecv))
		st.recvWindow = win
	}
	return win
}

// publishCredit advertises consumed+targetRecvWindow when the read side has
// consumed a credit step, or when it drained the buffer with credit spent
// (read-empty case). readEmpty is set on the read-empty path.
func (st *stream) publishCredit(readEmpty bool) {
	if st.reset || st.released {
		return
	}
	if st.consumed-st.lastCreditConsumed < creditStep && !(readEmpty && st.recvBytes == 0 && st.consumed > st.lastCreditConsumed) {
		return
	}
	win := st.targetRecvWindow()
	if st.consumed > math.MaxUint64-win {
		st.s.abortStream(st, wire.ResetProtocolError)
		return
	}
	target := st.consumed + win
	if target <= st.published {
		return
	}
	if st.maxDataOp != nil && !st.maxDataOp.done {
		// One pending update per stream. Keep the previous op alive until
		// its own ACK settles it (a late old ACK must not clear the newer
		// value); only the newest op is scheduled for transmission.
		old := st.maxDataOp
		old.superseded = true
		if old.pending == nil || old.pending.lost {
			// The old update can never complete (never sent, or already
			// judged lost): settle it now so it does not linger in s.ops.
			old.done = true
			old.release()
			st.s.removeOp(old)
		}
	}
	o := &op{kind: opMaxData, streamID: st.id, seq: st.s.nextOpSeq, opsIdx: -1, body: &wire.MaxDataBody{ID: st.id, Limit: target}}
	st.s.nextOpSeq++
	st.s.addOp(o)
	st.maxDataOp = o
	st.published = target
	st.lastCreditConsumed = st.consumed
}

func (st *stream) serveRead(req *request) {
	if st.reset {
		req.respond(readResult{err: E.New("udpx: stream reset, code ", st.resetCode)})
		return
	}
	if st.hasBufferedHead() {
		st.deliver(req)
		return
	}
	if st.recvFIN && st.recvDelivered >= st.finalSize {
		req.respond(readResult{err: io.EOF})
		st.s.maybeReleaseStream(st)
		return
	}
	st.readWaiters = append(st.readWaiters, req)
}

// deliver copies buffered bytes into the reader's slice and advances the
// consumed counters. Draining the buffer with credit spent republishes
// MAX_DATA (read-empty case).
func (st *stream) deliver(req *request) {
	n := st.fill(req.data)
	st.recvBytes -= n
	st.s.connRecvBytes -= n
	st.recvDelivered += uint64(n)
	st.consumed += uint64(n)
	req.respond(readResult{n: n})
	if st.reset || st.released {
		return
	}
	st.publishCredit(st.recvBytes == 0)
	st.s.maybeReleaseStream(st)
}

func (st *stream) wakeRead() {
	if len(st.readWaiters) == 0 {
		return
	}
	remaining := st.readWaiters[:0]
	for _, req := range st.readWaiters {
		if st.hasBufferedHead() {
			st.deliver(req)
			if st.reset || st.released {
				// Remaining waiters were failed by failAll.
				return
			}
			continue
		}
		if st.recvFIN && st.recvDelivered >= st.finalSize {
			req.respond(readResult{err: io.EOF})
			continue
		}
		remaining = append(remaining, req)
	}
	st.readWaiters = remaining
	st.s.maybeReleaseStream(st)
}

func failReadWaiters(waiters []*request, err error) {
	for _, req := range waiters {
		req.respond(readResult{err: err})
	}
}

// failAll wakes every blocked caller with err and drops buffered data.
func (st *stream) failAll(err error) {
	failWriteWaiters(st.writeWaiters, err)
	st.writeWaiters = nil
	failReadWaiters(st.readWaiters, err)
	st.readWaiters = nil
	if st.closeWriteReq != nil {
		st.closeWriteReq.respond(err)
		st.closeWriteReq = nil
	}
	for _, p := range st.recvPages {
		releaseRecvPage(p)
	}
	st.recvPages = nil
	st.recvBytes = 0
	st.pendingFIN = false
}
