//go:build with_udpx

// Package session implements the UDPX v0.2 M1 session core (WP4a/WP4b):
// one event-loop goroutine owns every protocol state field, one reader
// goroutine decodes datagrams, one writer goroutine performs the single
// outstanding link write. See docs/protocol/udpx-prototype.zh.md §§1–4
// and docs/protocol/udpx-implementation-plan.zh.md WP4a/WP4b.
package session

import (
	"context"
	"errors"
	"io"
	"math"
	"net"
	"sort"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/protocol/udpx/internal/contract"
	"github.com/sagernet/sing-box/protocol/udpx/internal/wire"
	E "github.com/sagernet/sing/common/exceptions"
)

// M1 path and sizing constants (prototype §1, §3, §4).
const (
	path0          uint16 = 0
	datagramBudget        = wire.MaxDatagramSize
	maxStreamChunk        = wire.MaxStreamData

	initialCredit    uint64 = 1048576
	creditStep       uint64 = 262144
	maxStreamRecv           = 1024 * 1024     // M1 fixed per-stream recv cap
	maxM2StreamRecv         = 4 * 1024 * 1024 // M2 dynamic BDP per-stream recv cap
	maxConnRecv             = 16 * 1024 * 1024
	maxRecvPNs              = 4096
	maxInflight             = 4096
	maxSendRecords          = 16384 // current + historical per path
	maxRetries              = 8
	maxACKQueue             = 64
	maxControlStreak        = 4

	sendPipelineDepth    = 1
	maxSendBurst         = 1
	maxDirectSendBurst   = 8
	maxRecvBatch         = 16
	ackCoalesceThreshold = 2
	ackCoalesceDelay     = 3 * time.Millisecond

	maxActiveStreams = 64
	maxAcceptQueue   = 64
	maxPendingResets = 128
	maxTxQ           = 64
	maxDgramQueue    = 256
	maxFinished      = 1024

	initialSRTT   = 200 * time.Millisecond
	initialRTTVar = 100 * time.Millisecond
	minRTO        = 50 * time.Millisecond
	maxRTO        = 3 * time.Second
	pingIdle      = 20 * time.Second
	closeIdle     = 90 * time.Second
	dgramLifetime = 200 * time.Millisecond
)

var (
	errStreamRefused   = E.New("udpx: stream refused by peer")
	errNotSupported    = E.New("udpx: operation not supported in this role")
	errOpenCanceled    = E.New("udpx: open canceled")
	errOffsetExhausted = E.New("udpx: stream send offset exhausted")
	errIDExhausted     = E.New("udpx: stream id space exhausted")
	errPNExhausted     = E.New("udpx: packet number space exhausted")
)

type streamAddr struct {
	client bool
	id     uint32
}

func (a streamAddr) Network() string { return "udpx" }

func (a streamAddr) String() string {
	role := "server"
	if a.client {
		role = "client"
	}
	return role + ":" + strconv.FormatUint(uint64(a.id), 10)
}

type reqKind uint8

const (
	reqOpen reqKind = iota
	reqAccept
	reqWrite
	reqCloseWrite
	reqRead
	reqCancelStream
	reqCancel
	reqClose
	reqSendDatagram
	reqRecvDatagram
	reqStats
	reqConfigure
	reqPresetReceive // test helper: seed a stream's receive state via the loop
	reqQuality
	reqObserve    // return an ObserveSnapshot through the loop
	reqObserveSet // enable/disable observation through request.change
)

// request is one goroutine-to-loop command. The loop replies exactly once
// through reply (buffered 1), or the caller abandons it via ctx/s.done;
// replyOnce guards the abandoned case. data is borrowed for Write (copied
// before reply), Read (filled before reply) and SendDatagram (the caller
// copies before submitting), and owned by datagram admission.
type request struct {
	change       func() error
	kind         reqKind
	streamID     uint32
	assoc        uint32
	data         []byte
	deadline     time.Time
	expiry       time.Time
	ctx          context.Context
	reply        chan any
	replyOnce    sync.Once
	cancelTarget chan any // reqCancel: reply channel of the abandoned request
	// presetDelivered / presetPublished seed a stream's receive high-water
	// state for reqPresetReceive (test-only, prototype §2 offsets).
	presetDelivered uint64
	presetPublished uint64
}

func (r *request) respond(v any) {
	r.replyOnce.Do(func() { r.reply <- v })
}

type openResult struct {
	stream *stream
	err    error
}

type acceptResult struct {
	stream *stream
	err    error
}

type writeResult struct {
	n   int
	err error
}

type readResult struct {
	n   int
	err error
}

type sendJob struct {
	path  uint16
	route *route
	op    *op
	rec   *sendRecord
	body  wire.Body
	size  int
	pn    uint64 // allocated by the loop before the write
}

type sendResult struct {
	rec *sendRecord
	err error
}

var pktBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, wire.MaxDatagramSize)
		return &b
	},
}

type recvEvent struct {
	frame wire.Frame
	// data is an owned copy for STREAM bodies; other bodies borrow the
	// datagram, which stays alive while the loop handles the event.
	data []byte
}

// Stats is a snapshot of loop-owned resource counters.
type Stats struct {
	Recovered      uint64
	Paths          int
	ActivePath     uint16
	Cwnd           int
	ActiveStreams  int
	AcceptQueue    int
	PendingOpen    bool
	PendingAccept  bool
	ConnRecvBytes  int
	SendBudget     int
	SendSegments   int
	PendingOps     int
	PendingResets  int
	TxQ            int
	ACKQueue       int
	Inflight       int
	InflightBytes  int
	SendRecords    int
	DgramSendQ     int
	DgramSendBytes int
	DgramRecvQ     int
	DgramRecvBytes int

	DroppedFrames     uint64
	DuplicateFrames   uint64
	ACKsSent          uint64
	Retransmits       uint64
	PingsSent         uint64
	EarlyACKs         uint64
	DatagramsSent     uint64
	DatagramsReceived uint64
	DatagramsExpired  uint64
	DatagramsDropped  uint64
}

// session is the single-writer event loop. Every protocol field below is
// owned by run(); goroutine-shared state is limited to reqQ, recvQ, sendCh,
// sendDone, done/cancel and the atomic counters.
type ackTarget struct {
	pn   uint64
	path uint16
}

type ackPendingEntry struct {
	path  uint16
	pn    uint64
	count int
	dueAt time.Time
}

type session struct {
	version   byte
	m2        *experiment
	client    bool
	io        contract.PacketIO
	directIO  contract.DirectPacketSender
	directBuf [wire.MaxDatagramSize]byte
	clock     contract.Clock
	cc        contract.CongestionControl

	reqQ   chan *request
	recvQ  chan recvEvent
	sendCh chan sendJob
	// sendDone carries write completion results for the pipelined writer.
	sendDone chan sendResult

	ctx        context.Context
	cancel     context.CancelCauseFunc
	done       chan struct{}
	readerDone chan struct{}
	writerDone chan struct{}

	// Loop-owned protocol state.
	nextPN           uint64
	nextSendSeq      uint64
	nextOpSeq        uint64
	srtt, rttVar     time.Duration
	lastPeerProgress time.Time
	lastPingAt       time.Time

	pathCh          <-chan struct{}
	quality         *qualityTracker
	qualityExplicit bool
	observe         *observeState
	sendRecords     map[uint64]*sendRecord
	recordList      []*sendRecord // insertion order for eviction
	firstActiveRec  int           // lowest recordList index that may still be inflight/writing
	ops             []*op
	streamOpCount   int // number of opStream entries in ops (fast O(1) control-op check)
	earlyACKs       map[uint64]time.Time
	inflight        int
	inflightBytes   int

	sendBudgetUsed int
	sendSegments   int

	streams       map[uint32]*stream
	nextOpenID    uint32 // client: next odd id to allocate
	pendingOpens  map[uint32]*openState
	acceptQueue   []*stream
	pendingAccept *request
	expectedID    uint32 // server: next odd id to accept
	activeStreams int
	refusedOpen   map[uint32]struct{} // server: refused OPEN awaiting RESET ACK

	connRecvBytes int

	recvHighest uint64
	recvBitmap  [maxRecvPNs / 64]uint64

	ackQ          []ackTarget       // bounded, ACK may be dropped when full
	ackPending    []ackPendingEntry // M2 delayed ACK coalescing per path
	ackLastRecvPN map[uint16]uint64 // M2 last received PN per path for gap detection
	controlStreak int
	roundRobin    []*stream
	rrIndex       int
	preferUDP     bool // next data opportunity prefers DATAGRAM
	txQ           []sendJob

	dgramSendQ     []*op
	dgramSendBytes int
	dgramRecvQ     []dgramRecv
	dgramRecvBytes int
	dgramWaiters   []*request // blocked SendDatagram admissions
	dgramRecvWait  []*request // blocked ReceiveDatagram callers

	timer     contract.Timer
	timerKind timerKind
	timerAt   time.Time
	pacingAt  time.Time

	sending        bool // retained for test hooks; use writeBusy()/hasPendingWrites()
	inFlightWrites int
	pendingSend    *sendRecord // last dispatched record (legacy)
	closed       bool
	shutdownDone bool
	closeErr     error
	closeCode    uint16
	closeFrame   bool // send a CLOSE frame on shutdown

	// Reusable scratch slices for batched CC feedback per ACK/loss cycle.
	ackBatch  []contract.Feedback
	lossBatch []contract.Feedback

	// Observability for tests and stats; atomic, safe anywhere.
	statDroppedFrames    atomic.Uint64
	statDupFrames        atomic.Uint64
	statACKsSent         atomic.Uint64
	statRetransmits      atomic.Uint64
	statPingsSent        atomic.Uint64
	statEarlyACKs        atomic.Uint64
	statDatagramsSent    atomic.Uint64
	statDatagramsRecv    atomic.Uint64
	statDatagramsExpired atomic.Uint64
	statDatagramsDropped atomic.Uint64

	// finished tracks gracefully released stream ids so later Reads return
	// io.EOF instead of net.ErrClosed. Bounded: markFinished evicts the
	// oldest ids past maxFinished so it cannot grow without limit.
	finished      map[uint32]struct{}
	finishedOrder []uint32
}

type timerKind uint8

const (
	timerNone timerKind = iota
	timerPacing
	timerACK
	timerLoss
	timerPing
	timerClose
	timerDatagram
)

type openState struct {
	req      *request
	id       uint32
	op       *op
	stream   *stream
	finished bool
	// resetAfterAck: client canceled an already-sent OPEN; send RESET(1)
	// once the OPEN settles.
	resetAfterAck bool
}

func (po *openState) finish(st *stream, err error) {
	if po.finished {
		return
	}
	po.finished = true
	po.req.respond(openResult{stream: st, err: err})
}

// New constructs an M1 session over an established PacketIO link and starts
// its goroutines. client selects the stream-opening role.
func New(client bool, io contract.PacketIO, clock contract.Clock) contract.Transport {
	return start(client, io, clock, false)
}

func start(client bool, io contract.PacketIO, clock contract.Clock, m2 bool) *session {
	ctx, cancel := context.WithCancelCause(context.Background())
	s := &session{
		client:           client,
		io:               io,
		clock:            clock,
		cc:               newFixedWindowCC(clock),
		reqQ:             make(chan *request),
		recvQ:            make(chan recvEvent, 256),
		sendCh:           make(chan sendJob),
		sendDone:         make(chan sendResult, 1),
		ctx:              ctx,
		cancel:           cancel,
		done:             make(chan struct{}),
		readerDone:       make(chan struct{}),
		writerDone:       make(chan struct{}),
		nextPN:           1,
		nextSendSeq:      1,
		srtt:             initialSRTT,
		rttVar:           initialRTTVar,
		lastPeerProgress: clock.Now(),
		sendRecords:      make(map[uint64]*sendRecord),
		earlyACKs:        make(map[uint64]time.Time),
		streams:          make(map[uint32]*stream),
		pendingOpens:     make(map[uint32]*openState),
		nextOpenID:       1,
		expectedID:       1,
		refusedOpen:      make(map[uint32]struct{}),
		finished:         make(map[uint32]struct{}),
	}
	if d, ok := io.(contract.DirectPacketSender); ok {
		s.directIO = d
	}
	s.version = wire.Version
	if m2 {
		p := newRoute(0)
		if d, ok := io.(contract.DirectPacketSender); ok {
		s.directIO = d
	}
	s.version = wire.VersionM2
		s.cc = p.cc
		s.m2 = &experiment{current: p, routes: map[uint16]*route{0: p}, active: []*route{p}, enc: encoder{k: 8, r: 1}}
		s.m2.used[0] = 1
		if provider, ok := io.(contract.PathStatusProvider); ok {
			s.pathCh = provider.PathChanged()
		}
	}
	go s.run()
	go s.readLoop()
	go s.writeLoop()
	return s
}

func (s *session) pipelineLimit() int {
	if s.m2 == nil {
		return 1
	}
	return sendPipelineDepth
}

func (s *session) writeBusy() bool {
	return s.sending || s.inFlightWrites >= s.pipelineLimit()
}

func (s *session) hasPendingWrites() bool {
	return s.sending || s.inFlightWrites > 0
}

func (s *session) run() {
	defer close(s.done)
	if s.pathCh != nil {
		s.refreshPaths()
	}
	for {
		select {
		case <-s.ctx.Done():
			s.shutdown(context.Cause(s.ctx))
			return
		case req := <-s.reqQ:
			s.handleRequest(req)
		case <-s.pathCh:
			s.refreshPaths()
		case ev := <-s.recvQ:
			s.handleFrame(ev)
			for i := 1; i < maxRecvBatch && !s.closed; i++ {
				select {
				case ev = <-s.recvQ:
					s.handleFrame(ev)
				default:
					i = maxRecvBatch
				}
			}
		case res := <-s.sendDone:
			s.onSendResult(res)
		drainSendDone:
			for !s.closed {
				select {
				case res = <-s.sendDone:
					s.onSendResult(res)
				default:
					break drainSendDone
				}
			}
		case <-s.timerChan():
			s.onTimer()
		}
		if s.closed {
			s.shutdown(s.closeErr)
			return
		}
		s.expirePaths()
		s.schedule()
		if s.closed {
			s.shutdown(s.closeErr)
			return
		}
		s.armTimer()
	}
}

func (s *session) timerChan() <-chan time.Time {
	if s.timer == nil {
		return nil
	}
	return s.timer.C()
}

func (s *session) readLoop() {
	defer close(s.readerDone)
	for {
		pkt, err := s.io.Receive(s.ctx)
		if err != nil {
			if s.ctx.Err() == nil {
				s.cancel(E.Cause(err, "udpx: receive failed"))
			}
			return
		}
		frame, err := wire.DecodeVersion(s.version, pkt.Bytes)
		if err != nil || frame.Path != pkt.Path || s.m2 == nil && frame.Path != path0 {
			// Malformed or off-path datagrams are dropped unacked
			// (prototype §1); M1 has exactly one path, id 0.
			s.statDroppedFrames.Add(1)
			continue
		}
		ev := recvEvent{frame: frame}
		if frame.Type == wire.TypeStream {
			body := frame.Body.(*wire.StreamBody)
			if len(body.Data) > 0 {
				// pkt.Bytes is an independent buffer per Receive call; avoid
				// an extra per-packet allocation and copy on the hot path.
				ev.data = body.Data
			}
		}
		select {
		case s.recvQ <- ev:
		case <-s.ctx.Done():
			return
		}
	}
}

func (s *session) writeLoop() {
	defer close(s.writerDone)
	for {
		select {
		case <-s.ctx.Done():
			return
		case job := <-s.sendCh:
			var bp *[]byte
			var buf []byte
			if job.size <= wire.MaxDatagramSize {
				bp = pktBufPool.Get().(*[]byte)
				buf = (*bp)[:job.size]
			} else {
				buf = make([]byte, job.size)
			}
			_, err := wire.EncodeVersion(s.version, buf, job.path, job.pn, job.body)
			if err == nil {
				err = s.io.Send(s.ctx, contract.Packet{Path: job.path, Bytes: buf})
			}
			if bp != nil {
				pktBufPool.Put(bp)
			}
			select {
			case s.sendDone <- sendResult{rec: job.rec, err: err}:
			case <-s.ctx.Done():
				return
			}
		}
	}
}

// dispatchSend hands one job to the write goroutine. PN is allocated here, before the write, so an ACK that
// arrives before Send returns can be matched against the pending record.
func (s *session) dispatchSend(job sendJob) {
	if s.nextPN == math.MaxUint64 {
		// Packet number space exhausted: close before wrapping (§1).
		s.failConnection(errPNExhausted, wire.CloseResourceExhausted)
		return
	}
	pn := s.nextPN
	s.nextPN++
	job.pn = pn
	if job.route != nil {
		job.path = job.route.id
	} else if job.op.kind != opACK {
		job.path = s.activeID()
	}
	if !s.prepare(&job) {
		s.failConnection(wire.ErrMalformed, wire.CloseProtocolError)
		return
	}
	if s.m2 != nil && s.m2.enc.staged != nil {
		parity, e := s.m2.enc.Commit()
		if e != nil {
			s.failConnection(e, wire.CloseProtocolError)
			return
		}
		if len(parity) > 0 {
			s.m2.parity = append(s.m2.parity, parity...)
		}
	}
	job.op.lastPN = pn
	job.op.queued = false
	rec := &sendRecord{
		pn:        pn,
		sendSeq:   s.nextSendSeq,
		op:        job.op,
		size:      job.size,
		writing:   true,
		ccTracked: job.op.kind != opACK,
		retrans:   job.op.retries > 0,
	}
	if m, ok := job.body.(*wire.Member); ok && m.Index >= m.K {
		rec.fecParity = true
	}
	rec.path = job.path
	if s.m2 != nil {
		switch {
		case job.route != nil:
			rec.route = job.route
		case job.op.kind == opACK:
			rec.route = s.m2.routes[job.path]
		default:
			rec.route = s.m2.current
		}
	}
	s.nextSendSeq++
	s.sendRecords[pn] = rec
	s.recordList = append(s.recordList, rec)
	s.evictRecords()
	job.op.pending = rec
	job.op.sentOnce = true
	job.rec = rec
	s.inFlightWrites++
	s.pendingSend = rec
	if s.directIO != nil && !s.sending && s.inFlightWrites == 1 && job.size <= wire.MaxDatagramSize {
		buf := s.directBuf[:job.size]
		_, err := wire.EncodeVersion(s.version, buf, job.path, job.pn, job.body)
		if err == nil {
			err = s.directIO.SendDirect(contract.Packet{Path: job.path, Bytes: buf})
		}
		s.onSendResult(sendResult{rec: rec, err: err})
		return
	}
	select {
	case s.sendCh <- job:
	case <-s.ctx.Done():
		// The reader can cancel the session before the writer accepts
		// this job. Let run shut down and release all reservations.
		rec.writing = false
		s.inFlightWrites--
		s.closed = true
		s.closeErr = context.Cause(s.ctx)
	}
}

func (s *session) removeInflight(rec *sendRecord) {
	if !rec.inflight {
		return
	}
	rec.inflight = false
	if rec.route != nil {
		rec.route.outstanding--
	}
	s.inflight--
	if rec.ccTracked {
		s.inflightBytes -= rec.size
		if s.inflightBytes < 0 {
			s.inflightBytes = 0
		}
	}
}

func (s *session) evictRecords() {
	for len(s.recordList) > maxSendRecords {
		// Prefer the earliest already-lost mapping, then acked/settled;
		// late ACKs for evicted mappings are ignored.
		idx := -1
		for i, rec := range s.recordList {
			if rec != nil && !rec.writing && rec.lost {
				idx = i
				break
			}
		}
		if idx < 0 {
			for i, rec := range s.recordList {
				if rec != nil && !rec.writing && rec.acked {
					idx = i
					break
				}
			}
		}
		if idx < 0 {
			for i, rec := range s.recordList {
				if rec != nil && !rec.writing && rec.settled {
					idx = i
					break
				}
			}
		}
		if idx < 0 {
			for i, rec := range s.recordList {
				if rec != nil && !rec.writing {
					idx = i
					break
				}
			}
		}
		if idx < 0 {
			idx = 0
		}
		rec := s.recordList[idx]
		s.recordList = append(s.recordList[:idx], s.recordList[idx+1:]...)
		if idx < s.firstActiveRec {
			s.firstActiveRec--
		}
		delete(s.sendRecords, rec.pn)
		if rec.inflight {
			s.removeInflight(rec)
			if rec.ccTracked {
				rec.controller(s).OnLoss(contract.Feedback{
					Packet:  contract.Sent{Path: rec.path, PN: rec.pn, Size: rec.size, At: rec.at, InflightAfter: s.inflight, Control: rec.isControl()},
					Now:     s.clock.Now(),
					SRTT:    rec.rtt(s),
					Control: rec.isControl(),
				})
			}
			rec.settled = true
			rec.lost = true
			if s.quality != nil {
				s.quality.onEvict(rec, s.clock.Now())
			}
			if rec.op != nil && !rec.op.done && !rec.op.transient && !rec.op.superseded {
				o := rec.op
				if o.retries >= maxRetries {
					s.exhaustOp(o)
				} else {
					o.retries++
					o.nextRetransmit = s.clock.Now()
					s.statRetransmits.Add(1)
				}
			}
		}
	}
}

func (s *session) onSendResult(res sendResult) {
	if s.inFlightWrites > 0 {
		s.inFlightWrites--
	}
	rec := res.rec
	if rec == nil {
		return
	}
	rec.writing = false
	if s.pendingSend == rec {
		s.pendingSend = nil
	}
	err := res.err
	now := s.clock.Now()
	if err != nil {
		// Temporary write failure: undo only this send attempt. The op
		// keeps its data and budget; rescheduling does not re-charge or
		// consume a retry. No inflight record is created; the PN is not
		// reused.
		if rec.inflight {
			s.removeInflight(rec)
		}
		delete(s.sendRecords, rec.pn)
		delete(s.earlyACKs, rec.pn)
		s.removeRecord(rec)
		if rec.op.pending == rec {
			rec.op.pending = nil
		}
		if rec.op.transient {
			rec.op.done = true
		}
		var pathErr *contract.PathSendError
		if errors.As(err, &pathErr) {
			switch pathErr.Kind {
			case contract.SendFailureAllClosed:
				s.failConnection(E.Cause(err, "udpx: all paths closed"), wire.CloseNormal)
			case contract.SendFailurePath:
				s.pathUnavailable(rec.path, pathErr.Generation)
			case contract.SendFailureBackpressure:
				if rec.route != nil {
					rec.route.retryAt = now.Add(minRTO)
				}
			}
			return
		}
		if s.ctx.Err() != nil || E.IsClosedOrCanceled(err) {
			s.failConnection(E.Cause(err, "udpx: link failed"), wire.CloseNormal)
		}
		return
	}
	if !rec.ccTracked {
		// ACK frames are neither acknowledged nor counted in CC/records.
		rec.settled = true
		rec.acked = true
		delete(s.sendRecords, rec.pn)
		s.removeRecord(rec)
		rec.op.done = true
		return
	}
	rec.at = now
	rec.inflight = true
	if rec.route != nil {
		rec.route.outstanding++
	}
	s.inflight++
	s.inflightBytes += rec.size
	if s.quality != nil {
		s.quality.onSend(rec, now)
	}
	if s.observe != nil {
		s.observe.onSend(rec)
	}
	rec.controller(s).OnSent(contract.Sent{
		Path:          rec.path,
		PN:            rec.pn,
		Size:          rec.size,
		At:            now,
		InflightAfter: s.inflight,
		Control:       rec.isControl(),
	})
	if ackAt, ok := s.earlyACKs[rec.pn]; ok {
		// The ACK arrived before Send returned (pending early ACK).
		delete(s.earlyACKs, rec.pn)
		s.settleAck(rec, ackAt, true, nil)
	}
}

func (rec *sendRecord) isControl() bool {
	return rec.op != nil && rec.op.kind != opStream && rec.op.kind != opDatagram
}

func (s *session) removeRecord(rec *sendRecord) {
	// Fast path: recordList is sorted by PN.
	i := sort.Search(len(s.recordList), func(k int) bool {
		return s.recordList[k].pn >= rec.pn
	})
	if i < len(s.recordList) && s.recordList[i] == rec {
		s.recordList = append(s.recordList[:i], s.recordList[i+1:]...)
		if i < s.firstActiveRec {
			s.firstActiveRec--
		}
		return
	}
	for i, r := range s.recordList {
		if r == rec {
			s.recordList = append(s.recordList[:i], s.recordList[i+1:]...)
			if i < s.firstActiveRec {
				s.firstActiveRec--
			}
			return
		}
	}
}

func (s *session) advanceFirstActiveRec() {
	for s.firstActiveRec < len(s.recordList) {
		rec := s.recordList[s.firstActiveRec]
		if rec.writing || (rec.inflight && !rec.lost && !rec.settled) {
			return
		}
		s.firstActiveRec++
	}
}

// shutdown runs once, in the loop goroutine, after the loop exits.
func (s *session) shutdown(cause error) {
	if s.shutdownDone {
		return
	}
	s.shutdownDone = true
	if cause == nil {
		cause = net.ErrClosed
	}
	s.closeErr = cause
	if s.timer != nil {
		s.timer.Stop()
		s.timer = nil
	}
	s.sendCloseFrame()
	// Mark streams closed before releasing reservations: releasing wakes
	// blocked writers, which must fail rather than accept data that can
	// never be sent.
	for _, st := range s.streams {
		st.reset = true
		st.released = true
	}
	// Release every reservation exactly once and fail all blocked callers.
	for _, o := range s.ops {
		o.done = true
		o.release()
	}
	s.ops = nil
	s.streamOpCount = 0
	s.sendBudgetUsed = 0
	s.sendSegments = 0
	for _, st := range s.streams {
		st.failAll(cause)
		st.sendBudgetUsed = 0
		st.sendSegments = 0
		st.recvBytes = 0
	}
	s.streams = nil
	s.activeStreams = 0
	s.connRecvBytes = 0
	s.roundRobin = nil
	s.acceptQueue = nil
	s.txQ = nil
	for _, o := range s.dgramSendQ {
		o.done = true
	}
	s.dgramSendQ = nil
	s.dgramSendBytes = 0
	for _, req := range s.dgramWaiters {
		req.respond(cause)
	}
	s.dgramWaiters = nil
	for _, req := range s.dgramRecvWait {
		req.respond(datagramResult{err: cause})
	}
	s.dgramRecvWait = nil
	s.dgramRecvQ = nil
	s.dgramRecvBytes = 0
	for _, po := range s.pendingOpens {
		po.finish(nil, cause)
	}
	s.pendingOpens = nil
	if s.pendingAccept != nil {
		s.pendingAccept.respond(acceptResult{err: cause})
		s.pendingAccept = nil
	}
	s.ackQ = nil
	s.ackPending = nil
	s.ackLastRecvPN = nil
	s.sendRecords = nil
	s.recordList = nil
	s.firstActiveRec = 0
	s.earlyACKs = nil
	s.inflight = 0
	s.inflightBytes = 0
	s.refusedOpen = nil
	s.cancel(cause)
	s.io.Close()
}

// sendCloseFrame emits the best-effort CLOSE synchronously from the loop
// after shutdown; it is never acknowledged or retransmitted.
func (s *session) sendCloseFrame() {
	if !s.closeFrame {
		return
	}
	s.closeFrame = false
	body := &wire.CloseBody{Code: s.closeCode}
	buf := make([]byte, wire.EncodedSize(body))
	pn := s.nextPN
	s.nextPN++
	if _, err := wire.EncodeVersion(s.version, buf, s.activeID(), pn, body); err != nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	_ = s.io.Send(ctx, contract.Packet{Path: s.activeID(), Bytes: buf})
}

func (s *session) failConnection(err error, code uint16) {
	if s.closed {
		return
	}
	s.closeErr = err
	s.closeCode = code
	s.closeFrame = true
	s.closed = true
}

// ---- Transport surface ----

func (s *session) OpenStream(ctx context.Context) (contract.Stream, error) {
	if !s.client {
		return nil, errNotSupported
	}
	if ctx == nil {
		ctx = context.Background()
	}
	req := &request{kind: reqOpen, ctx: ctx, reply: make(chan any, 1)}
	if err := s.submit(ctx, req); err != nil {
		return nil, err
	}
	select {
	case v := <-req.reply:
		res := v.(openResult)
		if res.err != nil {
			return nil, res.err
		}
		return res.stream, nil
	case <-s.done:
		return nil, s.closeErr
	case <-ctx.Done():
		s.cancelRequest(req.reply)
		return nil, context.Cause(ctx)
	}
}

func (s *session) AcceptStream(ctx context.Context) (contract.Stream, error) {
	if s.client {
		return nil, errNotSupported
	}
	if ctx == nil {
		ctx = context.Background()
	}
	req := &request{kind: reqAccept, ctx: ctx, reply: make(chan any, 1)}
	if err := s.submit(ctx, req); err != nil {
		return nil, err
	}
	var v any
	select {
	case v = <-req.reply:
	case <-s.done:
		return nil, s.closeErr
	case <-ctx.Done():
		// After the loop acknowledges cancellation, an OPEN that won
		// the race already belongs to this caller. Never discard it.
		s.cancelRequest(req.reply)
		select {
		case v = <-req.reply:
		default:
			return nil, context.Cause(ctx)
		}
	}
	res := v.(acceptResult)
	if res.err != nil {
		return nil, res.err
	}
	return res.stream, nil
}

func (s *session) Close() error {
	req := &request{kind: reqClose, reply: make(chan any, 1)}
	select {
	case s.reqQ <- req:
	case <-s.done:
		<-s.readerDone
		<-s.writerDone
		return nil
	}
	select {
	case <-req.reply:
	case <-s.done:
	}
	<-s.done
	<-s.readerDone
	<-s.writerDone
	return nil
}

// submit enqueues a request unless the caller is already done.
func (s *session) submit(ctx context.Context, req *request) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return context.Cause(ctx)
	}
	select {
	case <-s.done:
		return s.closeErr
	case <-ctx.Done():
		return context.Cause(ctx)
	case s.reqQ <- req:
		return nil
	}
}

// cancelRequest notifies the loop that a caller abandoned its request,
// identified by its reply channel. Best-effort: the loop may already have
// replied; respond is guarded by replyOnce.
func (s *session) cancelRequest(reply chan any) {
	req := &request{kind: reqCancel, cancelTarget: reply, reply: make(chan any, 1)}
	select {
	case s.reqQ <- req:
	case <-s.done:
		return
	}
	select {
	case <-req.reply:
	case <-s.done:
	}
}

func (s *session) handleRequest(req *request) {
	switch req.kind {
	case reqOpen:
		s.handleOpen(req)
	case reqAccept:
		s.handleAccept(req)
	case reqWrite:
		s.handleStreamReq(req, (*stream).acceptWrite)
	case reqCloseWrite:
		s.handleStreamReq(req, (*stream).queueFIN)
	case reqRead:
		s.handleStreamReq(req, (*stream).serveRead)
	case reqCancelStream:
		if st := s.streams[req.streamID]; st != nil && !st.reset && !st.released {
			s.abortStreamErr(st, wire.ResetCancel, net.ErrClosed)
		}
		req.respond(nil)
	case reqCancel:
		s.handleCancel(req.cancelTarget)
		// Also drop any parked Read/Write with this reply channel.
		for _, st := range s.streams {
			st.writeWaiters = removeCanceled(st.writeWaiters, req.cancelTarget)
			st.readWaiters = removeCanceled(st.readWaiters, req.cancelTarget)
		}
		s.dgramWaiters = removeCanceled(s.dgramWaiters, req.cancelTarget)
		s.dgramRecvWait = removeCanceled(s.dgramRecvWait, req.cancelTarget)
		req.respond(nil)
	case reqClose:
		s.closeErr = net.ErrClosed
		s.closeCode = wire.CloseNormal
		s.closeFrame = true
		s.closed = true
		req.respond(nil)
	case reqSendDatagram:
		s.handleSendDatagram(req)
	case reqRecvDatagram:
		s.handleRecvDatagram(req)
	case reqConfigure:
		if s.m2 == nil {
			req.respond(errNotSupported)
		} else {
			req.respond(req.change())
		}
	case reqStats:
		req.respond(s.snapshotStats())
	case reqQuality:
		req.respond(s.snapshotQuality())
	case reqObserve:
		req.respond(s.composeObserve(true))
	case reqObserveSet:
		req.respond(req.change())
	case reqPresetReceive:
		s.presetReceive(req)
	}
}

// presetReceive seeds a stream's receive-side high-water state through the
// event loop. Test-only: it exercises offsets beyond 4GiB without
// transferring 4GiB of data (prototype §2 bounds).
func (s *session) presetReceive(req *request) {
	st := s.streams[req.streamID]
	if st == nil {
		req.respond(net.ErrClosed)
		return
	}
	st.recvDelivered = req.presetDelivered
	st.published = req.presetPublished
	if st.recvDelivered > st.maxRecvEnd {
		st.maxRecvEnd = st.recvDelivered
	}
	req.respond(nil)
}

// removeCanceled drops parked requests whose caller abandoned them.
func removeCanceled(waiters []*request, reply chan any) []*request {
	out := waiters[:0]
	for _, req := range waiters {
		if req.reply == reply {
			continue
		}
		out = append(out, req)
	}
	return out
}

func (s *session) handleStreamReq(req *request, fn func(*stream, *request)) {
	st := s.streams[req.streamID]
	if st == nil {
		if _, ok := s.finished[req.streamID]; ok && req.kind == reqRead {
			req.respond(readResult{err: io.EOF})
			return
		}
		switch req.kind {
		case reqWrite:
			req.respond(writeResult{err: net.ErrClosed})
		case reqRead:
			req.respond(readResult{err: net.ErrClosed})
		case reqCloseWrite:
			req.respond(net.ErrClosed)
		default:
			req.respond(net.ErrClosed)
		}
		return
	}
	fn(st, req)
}

// handleCancel processes an abandoned Open/Accept. A sent OPEN keeps its
// retransmission; after it settles, a RESET(1) follows (prototype §2).
func (s *session) handleCancel(target chan any) {
	for id, po := range s.pendingOpens {
		if po.req.reply != target {
			continue
		}
		cause := context.Canceled
		if po.req.ctx != nil && po.req.ctx.Err() != nil {
			cause = context.Cause(po.req.ctx)
			if cause == nil {
				cause = context.Canceled
			}
		}
		if po.op.done {
			// OPEN already acknowledged and the stream registered, but the
			// caller gave up: tear it down.
			if st := s.streams[po.id]; st != nil && !st.reset && !st.released {
				s.abortStreamErr(st, wire.ResetCancel, cause)
			}
			delete(s.pendingOpens, id)
			return
		}
		if !po.op.sentOnce {
			po.op.done = true
			po.op.release()
			s.removeOp(po.op)
			if st := s.streams[po.id]; st != nil {
				st.reset = true
				s.releaseStream(st)
			}
			po.finish(nil, cause)
			delete(s.pendingOpens, id)
			// Never sent and was the most recent id: reuse the id.
			if s.nextOpenID == po.id+2 {
				s.nextOpenID = po.id
			}
			return
		}
		po.resetAfterAck = true
		po.finish(nil, cause)
		return
	}
	if s.pendingAccept != nil && s.pendingAccept.reply == target {
		cause := context.Canceled
		if s.pendingAccept.ctx != nil && s.pendingAccept.ctx.Err() != nil {
			cause = context.Cause(s.pendingAccept.ctx)
			if cause == nil {
				cause = context.Canceled
			}
		}
		s.pendingAccept.respond(acceptResult{err: cause})
		s.pendingAccept = nil
	}
}

func (s *session) hasPendingOpen() bool {
	for _, po := range s.pendingOpens {
		if !po.finished {
			return true
		}
	}
	return false
}

func (s *session) handleOpen(req *request) {
	if req.ctx != nil && req.ctx.Err() != nil {
		req.respond(openResult{err: context.Cause(req.ctx)})
		return
	}
	if s.m2 == nil {
		for _, po := range s.pendingOpens {
			if !po.op.done {
				// M1 OPEN is serial: one outstanding OPEN per connection.
				req.respond(openResult{err: E.New("udpx: open already in progress")})
				return
			}
		}
	}
	if s.activeStreams >= maxActiveStreams {
		req.respond(openResult{err: E.New("udpx: stream limit reached")})
		return
	}
	if s.nextOpenID > math.MaxUint32-2 {
		// Stream id space exhausted: close before wrapping (§1).
		s.failConnection(errIDExhausted, wire.CloseResourceExhausted)
		req.respond(openResult{err: errIDExhausted})
		return
	}
	id := s.nextOpenID
	s.nextOpenID += 2
	st := newStream(s, id, true)
	// Register at OPEN time so data arriving before the OPEN ACK (possible
	// on reordering paths) is buffered rather than dropped as an old stream;
	// the stream joins the send round-robin only after the ACK.
	s.streams[id] = st
	s.activeStreams++
	o := &op{kind: opOpen, streamID: id, seq: s.nextOpSeq, opsIdx: -1, body: &wire.OpenBody{ID: id}}
	s.nextOpSeq++
	s.addOp(o)
	if s.m2 != nil && s.m2.zeroRTTOpen {
		// 0-RTT stream open: return immediately so the target header and
		// first request payload pipeline right behind the OPEN control frame.
		st.wakeWrite()
		s.roundRobin = append(s.roundRobin, st)
		req.respond(openResult{stream: st})
		return
	}
	s.pendingOpens[id] = &openState{req: req, id: id, op: o, stream: st}
}

func (s *session) handleAccept(req *request) {
	if req.ctx != nil && req.ctx.Err() != nil {
		req.respond(acceptResult{err: context.Cause(req.ctx)})
		return
	}
	if len(s.acceptQueue) > 0 {
		st := s.acceptQueue[0]
		s.acceptQueue = s.acceptQueue[1:]
		req.respond(acceptResult{stream: st})
		return
	}
	if s.pendingAccept != nil {
		req.respond(acceptResult{err: E.New("udpx: accept already in progress")})
		return
	}
	s.pendingAccept = req
}

// ---- receive ----

func (s *session) handleFrame(ev recvEvent) {
	frame := ev.frame
	if s.m2 != nil && s.m2.routes[frame.Path] == nil {
		return
	}
	now := s.clock.Now()
	if frame.Type == wire.TypeACK {
		if s.m2 != nil {
			if p := s.m2.routes[frame.Path]; p != nil {
				p.recordSeen(frame.PN)
			}
			if s.ackLastRecvPN == nil {
				s.ackLastRecvPN = make(map[uint16]uint64)
			}
			if frame.PN > s.ackLastRecvPN[frame.Path] {
				s.ackLastRecvPN[frame.Path] = frame.PN
			}
		}
		s.handleACK(frame.Body.(*wire.ACKBody), now)
		return
	}
	if frame.Type == wire.TypeClose {
		body := frame.Body.(*wire.CloseBody)
		if !s.closed {
			s.closeErr = E.New("udpx: peer closed connection")
			s.closeCode = body.Code
			s.closeFrame = false // never echo CLOSE
			s.closed = true
		}
		return
	}
	// Duplicate / too-old detection over the recent-PN bitmap. The bit is
	// set only after successful processing (prototype §2).
	if s.pnTooOld(frame.PN) {
		s.statDroppedFrames.Add(1)
		return
	}
	if s.pnReceived(frame.PN) {
		s.statDupFrames.Add(1)
		// Duplicate non-ACK: re-acknowledge immediately without reprocessing.
		s.queueACK(frame.PN, frame.Path)
		return
	}
	if s.processFrame(frame, ev.data) {
		s.markReceived(frame.PN)
		s.lastPeerProgress = now
		if s.m2 != nil && isCoalesceableFrame(frame.Body) {
			s.queueACKDelayed(frame.PN, frame.Path, now)
		} else {
			s.queueACK(frame.PN, frame.Path)
		}
	}
}

func isCoalesceableFrame(body wire.Body) bool {
	switch body.(type) {
	case *wire.StreamBody, *wire.DatagramBody, *wire.Member:
		return true
	default:
		return false
	}
}

// pnReceived reports whether the PN bit is already set, without mutating.
func (s *session) pnReceived(pn uint64) bool {
	// A future PN can alias a still-valid slot. Only advance after processing.
	if pn > s.recvHighest || s.pnTooOld(pn) {
		return false
	}
	idx := pn % maxRecvPNs
	return s.recvBitmap[idx/64]&(uint64(1)<<(idx%64)) != 0
}

// markReceived sets the PN bit; returns false if it was already set.
func (s *session) markReceived(pn uint64) bool {
	if pn > s.recvHighest {
		if pn-s.recvHighest >= maxRecvPNs {
			s.recvBitmap = [maxRecvPNs / 64]uint64{}
		} else {
			// Clear (highest, pn], including the reused destination slot.
			for p := s.recvHighest; p < pn; p++ {
				s.clearPNBit(p + 1)
			}
		}
		s.recvHighest = pn
	}
	idx := pn % maxRecvPNs
	word, bit := idx/64, uint64(1)<<(idx%64)
	if s.recvBitmap[word]&bit != 0 {
		return false
	}
	s.recvBitmap[word] |= bit
	return true
}

func (s *session) clearPNBit(pn uint64) {
	idx := pn % maxRecvPNs
	s.recvBitmap[idx/64] &^= uint64(1) << (idx % 64)
}

func (s *session) pnTooOld(pn uint64) bool {
	return s.recvHighest >= maxRecvPNs && pn <= s.recvHighest-maxRecvPNs
}

func (s *session) queueACK(pn uint64, path uint16) {
	if s.m2 != nil {
		if p := s.m2.routes[path]; p != nil {
			p.recordRecv(pn)
		}
		if s.ackLastRecvPN == nil {
			s.ackLastRecvPN = make(map[uint16]uint64)
		}
		if pn > s.ackLastRecvPN[path] {
			s.ackLastRecvPN[path] = pn
		}
		// Any delayed ACK for this path is superseded by this immediate ACK.
		for i := range s.ackPending {
			if s.ackPending[i].path == path {
				if s.ackPending[i].pn > pn {
					pn = s.ackPending[i].pn
				}
				s.ackPending = append(s.ackPending[:i], s.ackPending[i+1:]...)
				break
			}
		}
		for i := range s.ackQ {
			if s.ackQ[i].path == path {
				if pn > s.ackQ[i].pn {
					s.ackQ[i].pn = pn
				}
				return
			}
		}
	}
	if len(s.ackQ) >= maxACKQueue {
		// Bounded ACK queue: dropping an ACK is allowed; the peer's
		// retransmission recovers it.
		return
	}
	s.ackQ = append(s.ackQ, ackTarget{pn, path})
}

func (s *session) queueACKDelayed(pn uint64, path uint16, now time.Time) {
	hasGap := false
	if s.m2 != nil {
		if p := s.m2.routes[path]; p != nil {
			p.recordRecv(pn)
			hasGap = p.hasGap()
		}
	}
	if s.ackLastRecvPN == nil {
		s.ackLastRecvPN = make(map[uint16]uint64)
	}
	prev := s.ackLastRecvPN[path]
	if pn > prev {
		s.ackLastRecvPN[path] = pn
	}
	// Immediately ACK the first packet on a path or any out-of-order / gap
	// arrival so fast-loss detection and initial RTT sampling stay crisp.
	if prev == 0 || pn != prev+1 || hasGap {
		s.queueACK(pn, path)
		return
	}
	// If an ACK for this path is already queued, fold pn into it.
	for i := range s.ackQ {
		if s.ackQ[i].path == path {
			if pn > s.ackQ[i].pn {
				s.ackQ[i].pn = pn
			}
			return
		}
	}
	for i := range s.ackPending {
		if s.ackPending[i].path == path {
			if pn > s.ackPending[i].pn {
				s.ackPending[i].pn = pn
			}
			s.ackPending[i].count++
			if s.ackPending[i].count >= ackCoalesceThreshold {
				targetPN := s.ackPending[i].pn
				s.ackPending = append(s.ackPending[:i], s.ackPending[i+1:]...)
				s.enqueueACKTarget(targetPN, path)
			}
			return
		}
	}
	s.ackPending = append(s.ackPending, ackPendingEntry{
		path:  path,
		pn:    pn,
		count: 1,
		dueAt: now.Add(ackCoalesceDelay),
	})
}

func (s *session) enqueueACKTarget(pn uint64, path uint16) {
	for i := range s.ackQ {
		if s.ackQ[i].path == path {
			if pn > s.ackQ[i].pn {
				s.ackQ[i].pn = pn
			}
			return
		}
	}
	if len(s.ackQ) >= maxACKQueue {
		return
	}
	s.ackQ = append(s.ackQ, ackTarget{pn, path})
}

func (s *session) flushPendingACKs(now time.Time, force bool) {
	if len(s.ackPending) == 0 {
		return
	}
	n := 0
	for _, entry := range s.ackPending {
		if force || !now.Before(entry.dueAt) {
			s.enqueueACKTarget(entry.pn, entry.path)
			continue
		}
		s.ackPending[n] = entry
		n++
	}
	s.ackPending = s.ackPending[:n]
}

func (s *session) nextACKAt() (time.Time, bool) {
	if len(s.ackPending) == 0 {
		return time.Time{}, false
	}
	best := s.ackPending[0].dueAt
	for i := 1; i < len(s.ackPending); i++ {
		if s.ackPending[i].dueAt.Before(best) {
			best = s.ackPending[i].dueAt
		}
	}
	return best, true
}

// processFrame handles one fresh non-ACK frame. It returns whether the PN
// may be acknowledged: only after successful processing (prototype §2).
func (s *session) processFrame(frame wire.Frame, data []byte) bool {
	switch body := frame.Body.(type) {
	case *wire.Member:
		return s.member(frame.Path, body)
	case *wire.Abandon:
		for _, p := range s.m2.routes {
			_ = p.decoder.Abandon(body.Group, body.Used)
		}
		return true
	case wire.PingBody:
		return true
	case *wire.OpenBody:
		return s.processOpen(body)
	case *wire.StreamBody:
		return s.processStream(body, data)
	case *wire.MaxDataBody:
		return s.processMaxData(body)
	case *wire.ResetBody:
		return s.processReset(body)
	case *wire.DatagramBody:
		return s.processDatagram(body)
	default:
		return false
	}
}

func (s *session) processOpen(body *wire.OpenBody) bool {
	if s.client {
		// Only the client opens streams in M1.
		return false
	}
	id := body.ID
	if id == 0 || id%2 == 0 {
		s.failConnection(E.New("udpx: invalid stream id from peer"), wire.CloseProtocolError)
		return false
	}
	if id < s.expectedID {
		if _, refused := s.refusedOpen[id]; refused {
			// Refused OPEN: no ACK and no receive bit until RESET(3) is
			// acknowledged; duplicates do not reset the retry budget.
			return false
		}
		// Duplicate old OPEN: acknowledge only, never rebuild.
		return true
	}
	if id > s.expectedID {
		// Gap: drop unacked; the client retransmits.
		return false
	}
	if s.expectedID > math.MaxUint32-2 {
		// Stream id space exhausted: close before wrapping (§1).
		s.failConnection(errIDExhausted, wire.CloseResourceExhausted)
		return false
	}
	if s.activeStreams >= maxActiveStreams || len(s.acceptQueue) >= maxAcceptQueue {
		// Refused: advance the expected id, remember the refusal, and
		// reliably send RESET(3).
		s.expectedID += 2
		s.refusedOpen[id] = struct{}{}
		s.sendReset(id, wire.ResetRefused)
		return false
	}
	st := newStream(s, id, false)
	s.streams[id] = st
	s.activeStreams++
	s.expectedID += 2
	s.roundRobin = append(s.roundRobin, st)
	if s.pendingAccept != nil {
		req := s.pendingAccept
		s.pendingAccept = nil
		req.respond(acceptResult{stream: st})
	} else {
		s.acceptQueue = append(s.acceptQueue, st)
	}
	return true
}

func (s *session) processStream(body *wire.StreamBody, data []byte) bool {
	st := s.streams[body.ID]
	if st == nil {
		return s.knownOldStream(body.ID)
	}
	return st.receive(body, data)
}

// knownOldStream reports whether id names a stream that already existed
// (and terminated) locally: such frames are acknowledged only and never
// rebuild state; unknown future streams are dropped unacked (§2).
func (s *session) knownOldStream(id uint32) bool {
	return id < s.nextOpenID || id < s.expectedID
}

func (s *session) processMaxData(body *wire.MaxDataBody) bool {
	st := s.streams[body.ID]
	if st == nil {
		return s.knownOldStream(body.ID)
	}
	if body.Limit > st.sendLimit {
		if body.Limit == ^uint64(0) {
			// Offset+len checks handle MAX_UINT64 limit safely.
		}
		st.sendLimit = body.Limit
		st.wakeWrite()
	}
	return true
}

func (s *session) processReset(body *wire.ResetBody) bool {
	if po := s.pendingOpens[body.ID]; po != nil && !po.op.done {
		po.op.done = true
		po.op.release()
		s.removeOp(po.op)
		delete(s.pendingOpens, body.ID)
		err := errStreamRefused
		if body.Code != wire.ResetRefused {
			err = E.New("udpx: open reset, code ", body.Code)
		}
		if !po.finished {
			po.finish(nil, err)
		}
		if st := s.streams[body.ID]; st != nil {
			s.resetStream(st, body.Code, err)
		}
		return true
	}
	st := s.streams[body.ID]
	if st == nil {
		return s.knownOldStream(body.ID)
	}
	s.resetStream(st, body.Code, E.New("udpx: stream reset, code ", body.Code))
	return true
}

func (s *session) resetStream(st *stream, code uint16, err error) {
	if st.reset || st.released {
		return
	}
	st.reset = true
	st.resetCode = code
	s.releaseStream(st)
	st.failAll(err)
}

// abortStream sends a reliable RESET and tears the stream down locally.
func (s *session) abortStream(st *stream, code uint16) {
	s.abortStreamErr(st, code, E.New("udpx: stream reset, code ", code))
}

func (s *session) abortStreamErr(st *stream, code uint16, err error) {
	if st.reset || st.released {
		return
	}
	s.sendReset(st.id, code)
	s.resetStream(st, code, err)
}

func (s *session) releaseStream(st *stream) {
	if st.released {
		return
	}
	st.released = true
	if !st.reset && st.sentFIN && st.sentFINAcked && st.recvFIN && st.recvDelivered >= st.finalSize {
		s.markFinished(st.id)
	}
	delete(s.streams, st.id)
	// A queued stream must never be handed out by AcceptStream after it
	// was released (e.g. RESET while still queued).
	for i, x := range s.acceptQueue {
		if x == st {
			s.acceptQueue = append(s.acceptQueue[:i], s.acceptQueue[i+1:]...)
			break
		}
	}
	if s.activeStreams > 0 {
		s.activeStreams--
	}
	s.connRecvBytes -= st.recvBytes
	if s.connRecvBytes < 0 {
		s.connRecvBytes = 0
	}
	for i, x := range s.roundRobin {
		if x == st {
			s.roundRobin = append(s.roundRobin[:i], s.roundRobin[i+1:]...)
			break
		}
	}
	for _, o := range s.ops {
		if o.streamID == st.id && !o.done && o.kind != opReset {
			o.done = true
			o.release()
		}
	}
	s.ops, s.streamOpCount = removeDoneOps(s.ops)
	st.sendOps = nil
}

// markFinished records a gracefully released stream id so later Reads
// return io.EOF. The set is bounded: ids past maxFinished are evicted
// oldest-first so a long-lived connection cannot grow it without limit.
func (s *session) markFinished(id uint32) {
	if s.finished == nil {
		s.finished = make(map[uint32]struct{})
	}
	if _, ok := s.finished[id]; ok {
		return
	}
	s.finished[id] = struct{}{}
	s.finishedOrder = append(s.finishedOrder, id)
	for len(s.finishedOrder) > maxFinished {
		delete(s.finished, s.finishedOrder[0])
		s.finishedOrder = s.finishedOrder[1:]
	}
}

func removeDoneOps(ops []*op) ([]*op, int) {
	out := ops[:0]
	streamCount := 0
	for _, o := range ops {
		if !o.done {
			o.opsIdx = len(out)
			out = append(out, o)
			if o.kind == opStream {
				streamCount++
			}
		} else {
			o.opsIdx = -1
		}
	}
	return out, streamCount
}

func (s *session) addOp(o *op) {
	o.opsIdx = len(s.ops)
	s.ops = append(s.ops, o)
	if o.kind == opStream {
		s.streamOpCount++
	}
}

func (s *session) sendReset(id uint32, code uint16) {
	// At most one pending RESET per stream; replace any older one.
	for _, o := range s.ops {
		if o.kind == opReset && o.streamID == id && !o.done {
			o.done = true
			o.release()
		}
	}
	s.ops, s.streamOpCount = removeDoneOps(s.ops)
	pending := 0
	for _, o := range s.ops {
		if o.kind == opReset && !o.done {
			pending++
		}
	}
	if pending >= maxPendingResets {
		s.failConnection(E.New("udpx: too many pending resets"), wire.CloseResourceExhausted)
		return
	}
	o := &op{kind: opReset, streamID: id, seq: s.nextOpSeq, opsIdx: -1, body: &wire.ResetBody{ID: id, Code: code}}
	s.nextOpSeq++
	s.addOp(o)
}

// ---- ACK receive ----

func (s *session) handleACK(body *wire.ACKBody, now time.Time) {
	if s.m2 == nil && body.Path != path0 || s.m2 != nil && s.m2.routes[body.Path] == nil {
		return
	}
	maxPN := s.nextPN - 1
	// Validate every range first: a single out-of-range entry rejects the
	// whole frame with no partial effect (§2).
	for _, r := range body.Ranges {
		if r.Hi > maxPN {
			return
		}
	}

	var pathRoute *route
	var pathCC contract.CongestionControl = s.cc
	if s.m2 != nil {
		pathRoute = s.m2.routes[body.Path]
		if pathRoute != nil {
			pathCC = pathRoute.cc
		}
	}
	bcc, useBatch := pathCC.(batchCongestionControl)
	var ackBatchPtr *[]contract.Feedback
	var lossBatchPtr *[]contract.Feedback
	if useBatch {
		s.ackBatch = s.ackBatch[:0]
		s.lossBatch = s.lossBatch[:0]
		ackBatchPtr = &s.ackBatch
		lossBatchPtr = &s.lossBatch
	}

	// RFC 9002 §5.1: sample RTT at most once per ACK frame, using only the
	// largest newly acknowledged packet number so delayed/coalesced older
	// packets in the same ACK frame do not inflate SRTT and RTTVAR.
	var largestNewlyAckedPN uint64
	for _, r := range body.Ranges {
		startIdx := sort.Search(len(s.recordList), func(i int) bool {
			return s.recordList[i].pn >= r.Lo
		})
		for i := startIdx; i < len(s.recordList); i++ {
			rec := s.recordList[i]
			if rec.pn > r.Hi {
				break
			}
			if rec.path != body.Path {
				continue
			}
			if rec.inflight && !rec.acked && rec.pn > largestNewlyAckedPN {
				largestNewlyAckedPN = rec.pn
			}
		}
	}

	var rttSample time.Duration
	for _, r := range body.Ranges {
		// Match against local send records via binary search on sorted PN
		// (never iterate the peer's declared integer span).
		startIdx := sort.Search(len(s.recordList), func(i int) bool {
			return s.recordList[i].pn >= r.Lo
		})
		for i := startIdx; i < len(s.recordList); i++ {
			rec := s.recordList[i]
			if rec.pn > r.Hi {
				break
			}
			if rec.path != body.Path {
				continue
			}
			if !rec.inflight && !rec.settled {
				if rec.ccTracked && !rec.writing {
					// Already settled into a send? Only an in-flight write
					// may receive an ACK before its Send returns.
					continue
				}
				if rec.ccTracked && rec.writing {
					if _, exists := s.earlyACKs[rec.pn]; !exists {
						s.earlyACKs[rec.pn] = now
						s.statEarlyACKs.Add(1)
					}
					o := rec.op
					if o != nil && !o.done && !o.transient {
						s.lastPeerProgress = now
					}
				}
				continue
			}
			if rec.inflight {
				isSample := rec.pn == largestNewlyAckedPN
				if sample := s.settleAck(rec, now, isSample, ackBatchPtr); isSample && sample > 0 {
					rttSample = sample
				}
				if pathRoute != nil {
					if rec.pn > pathRoute.maxAckedPN {
						pathRoute.maxAckedPN = rec.pn
					}
					pathRoute.ptoCount = 0
				}
			} else if rec.lost && !rec.acked && rec.settled {
				// Late ACK for a lost copy: settle record/op once.
				s.settleAck(rec, now, false, nil)
				if pathRoute != nil {
					if rec.pn > pathRoute.maxAckedPN {
						pathRoute.maxAckedPN = rec.pn
					}
					pathRoute.ptoCount = 0
				}
			}
		}
	}
	s.detectLoss(now, false, pathRoute, lossBatchPtr)
	if useBatch && (len(s.ackBatch) > 0 || len(s.lossBatch) > 0) {
		srtt := s.srtt
		if pathRoute != nil {
			srtt = pathRoute.srtt
		}
		bcc.OnBatchFeedback(now, rttSample, srtt, s.ackBatch, s.lossBatch)
		s.ackBatch = s.ackBatch[:0]
		s.lossBatch = s.lossBatch[:0]
	}
}

func (s *session) settleAck(rec *sendRecord, now time.Time, sampleRTT bool, batch *[]contract.Feedback) time.Duration {
	if rec.acked {
		return 0
	}
	rec.acked = true
	wasInflight := rec.inflight
	var rtt time.Duration
	if !rec.settled {
		rec.settled = true
		if rec.inflight {
			rtt = now.Sub(rec.at)
			if rtt < 0 {
				rtt = 0
			}
			s.removeInflight(rec)
			if sampleRTT && rtt > 0 {
				if p := rec.route; p != nil {
					p.latestRTT = rtt
					diff := max(p.srtt-rtt, rtt-p.srtt)
					p.variance = (3*p.variance + diff) / 4
					p.srtt = (7*p.srtt + rtt) / 8
				} else {
					s.updateRTT(rtt)
				}
			}
		}
		if rec.ccTracked {
			control := rec.isControl()
			fbRTT := time.Duration(0)
			if sampleRTT {
				fbRTT = rtt
			}
			fb := contract.Feedback{
				Packet:  contract.Sent{Path: rec.path, PN: rec.pn, Size: rec.size, At: rec.at, InflightAfter: s.inflight, Control: control},
				Now:     now,
				RTT:     fbRTT,
				SRTT:    rec.rtt(s),
				Control: control,
			}
			if batch != nil {
				*batch = append(*batch, fb)
			} else {
				rec.controller(s).OnAck(fb)
			}
		}
	}
	if s.quality != nil {
		s.quality.onAck(rec, rtt, now)
	}
	o := rec.op
	// Only an ACK matching an inflight record or an unfinished, non-
	// transient operation counts as valid peer progress.
	if wasInflight || (o != nil && !o.done && !o.transient) {
		s.lastPeerProgress = now
	}
	if o == nil || o.done || o.transient {
		return rtt
	}
	// A late ACK for an already-lost copy still completes the operation
	// once; inflight and CC were settled at loss time.
	switch o.kind {
	case opOpen:
		s.completeOpen(o)
	case opStream:
		s.completeStreamOp(o)
	case opMaxData:
		o.done = true
		o.release()
		s.removeOp(o)
		if st := s.streams[o.streamID]; st != nil && st.maxDataOp == o {
			st.maxDataOp = nil
			st.wakeWrite()
		}
	case opAbandon:
		o.done = true
		s.removeOp(o)
	case opReset:
		o.done = true
		o.release()
		s.removeOp(o)
		delete(s.refusedOpen, o.streamID)
	}
	return rtt
}

func (s *session) snapshotQuality() QualityReport {
	if s.quality == nil {
		return QualityReport{}
	}
	now := s.clock.Now()
	s.flushQuality(now)
	rep := s.quality.report(now)
	rep.Wait = s.quality.wait
	rep.SwitchReason = s.quality.switchReason
	return rep
}

// QualityReport returns the loop-owned quality snapshot.
func (s *session) QualityReport() QualityReport {
	if s.quality == nil && s.m2 == nil {
		return QualityReport{}
	}
	req := &request{kind: reqQuality, reply: make(chan any, 1)}
	select {
	case s.reqQ <- req:
		select {
		case v := <-req.reply:
			return v.(QualityReport)
		case <-s.done:
			return s.snapshotQuality()
		}
	case <-s.done:
		return s.snapshotQuality()
	}
}

func (s *session) updateRTT(sample time.Duration) {
	if sample < 0 {
		sample = 0
	}
	diff := s.srtt - sample
	if diff < 0 {
		diff = -diff
	}
	s.rttVar = (3*s.rttVar + diff) / 4
	s.srtt = (7*s.srtt + sample) / 8
}

func (s *session) completeOpen(o *op) {
	o.done = true
	o.release()
	s.removeOp(o)
	po := s.pendingOpens[o.streamID]
	if po == nil || po.op != o {
		return
	}
	st := po.stream
	st.wakeWrite()
	s.roundRobin = append(s.roundRobin, st)
	if po.resetAfterAck {
		// Client canceled after the OPEN was sent: confirm, then RESET(1).
		s.sendReset(st.id, wire.ResetCancel)
		err := errOpenCanceled
		if po.req.ctx != nil && po.req.ctx.Err() != nil {
			err = context.Cause(po.req.ctx)
		}
		s.resetStream(st, wire.ResetCancel, err)
		po.finish(nil, err)
	} else {
		po.finish(st, nil)
	}
	// Keep the finished openState so a late cancel can still tear the
	// stream down; the next handleOpen replaces it.
}

func (s *session) completeStreamOp(o *op) {
	o.done = true
	o.release()
	s.removeOp(o)
	st := s.streams[o.streamID]
	if st == nil {
		return
	}
	for i, x := range st.sendOps {
		if x == o {
			st.sendOps = append(st.sendOps[:i], st.sendOps[i+1:]...)
			break
		}
	}
	if o.fin {
		st.sentFINAcked = true
		if st.closeWriteReq != nil {
			st.closeWriteReq.respond(nil)
			st.closeWriteReq = nil
		}
	}
	st.wakeWrite()
	s.maybeReleaseStream(st)
}

func (s *session) removeOp(o *op) {
	idx := o.opsIdx
	if idx < 0 || idx >= len(s.ops) || s.ops[idx] != o {
		idx = -1
		for i, x := range s.ops {
			if x == o {
				idx = i
				break
			}
		}
		if idx < 0 {
			return
		}
	}
	last := len(s.ops) - 1
	if idx != last {
		moved := s.ops[last]
		s.ops[idx] = moved
		moved.opsIdx = idx
	}
	s.ops[last] = nil
	s.ops = s.ops[:last]
	o.opsIdx = -1
	if o.kind == opStream && s.streamOpCount > 0 {
		s.streamOpCount--
	}
}

func (s *session) maybeReleaseStream(st *stream) {
	// A FIN ACK covers only that packet. Older chunks may still need ARQ.
	if st.released || st.reset || len(st.sendOps) != 0 {
		return
	}
	if st.sentFIN && st.sentFINAcked && st.recvFIN && st.recvDelivered >= st.finalSize && st.recvBytes == 0 && len(st.readWaiters) == 0 {
		s.releaseStream(st)
	}
}

// detectLoss marks inflight records lost by the three-later-ACKed packet
// threshold, RFC 9002 time threshold (when a newer packet on the same path was
// acknowledged), or the RTO clamp, settles them once, and schedules retransmit.
func (s *session) detectLoss(now time.Time, fromTimer bool, batchRoute *route, lossBatch *[]contract.Feedback) {
	if s.inflight == 0 {
		return
	}
	s.advanceFirstActiveRec()
	var timedOutSingle bool
	// Single-path fast path: zero heap allocations.
	if s.m2 == nil || len(s.m2.routes) <= 1 {
		newer := 0
		var r *route
		if s.m2 != nil {
			r = s.m2.current
		}
		var localBatch []contract.Feedback
		var bcc batchCongestionControl
		if lossBatch == nil && r != nil {
			if b, ok := r.cc.(batchCongestionControl); ok {
				bcc = b
				s.lossBatch = s.lossBatch[:0]
				localBatch = s.lossBatch
				lossBatch = &localBatch
				batchRoute = r
			}
		}
		for i := len(s.recordList) - 1; i >= s.firstActiveRec; i-- {
			rec := s.recordList[i]
			if rec.acked {
				newer++
				continue
			}
			if !rec.inflight || rec.lost || rec.settled {
				continue
			}
			elapsed := now.Sub(rec.at)
			rto := s.pathRTO(rec.route)
			isTimeFast := !rec.writing && rec.route != nil && rec.pn < rec.route.maxAckedPN && elapsed >= s.pathLossDelay(rec.route)
			isTimeout := !rec.writing && elapsed >= rto
			if newer >= 3 || isTimeFast || isTimeout {
				isFast := newer >= 3 || (isTimeFast && !isTimeout)
				if isTimeout && !isFast {
					timedOutSingle = true
				}
				var targetBatch *[]contract.Feedback
				if lossBatch != nil && rec.route == batchRoute {
					targetBatch = lossBatch
				}
				s.settleLoss(rec, now, isFast, targetBatch)
			}
		}
		if fromTimer && timedOutSingle && r != nil && r.ptoCount < 3 {
			r.ptoCount++
		}
		if bcc != nil && len(localBatch) > 0 {
			bcc.OnBatchFeedback(now, 0, r.srtt, nil, localBatch)
			s.lossBatch = localBatch[:0]
		}
		return
	}
	// Multi-path: count newer ACKs once per path instead of rescanning.
	newer := make(map[uint16]int, len(s.m2.routes))
	var timedOutPaths map[uint16]struct{}
	for i := len(s.recordList) - 1; i >= s.firstActiveRec; i-- {
		rec := s.recordList[i]
		if rec.acked {
			newer[rec.path]++
			continue
		}
		if !rec.inflight || rec.lost || rec.settled {
			continue
		}
		elapsed := now.Sub(rec.at)
		rto := s.pathRTO(rec.route)
		isTimeFast := !rec.writing && rec.route != nil && rec.pn < rec.route.maxAckedPN && elapsed >= s.pathLossDelay(rec.route)
		isTimeout := !rec.writing && elapsed >= rto
		if newer[rec.path] >= 3 || isTimeFast || isTimeout {
			isFast := newer[rec.path] >= 3 || (isTimeFast && !isTimeout)
			if isTimeout && !isFast && fromTimer {
				if timedOutPaths == nil {
					timedOutPaths = make(map[uint16]struct{})
				}
				timedOutPaths[rec.path] = struct{}{}
			}
			var targetBatch *[]contract.Feedback
			if lossBatch != nil && rec.route == batchRoute {
				targetBatch = lossBatch
			}
			s.settleLoss(rec, now, isFast, targetBatch)
		}
	}
	for pid := range timedOutPaths {
		if p := s.m2.routes[pid]; p != nil && p.ptoCount < 3 {
			p.ptoCount++
		}
	}
}

func (s *session) settleLoss(rec *sendRecord, now time.Time, isFast bool, batch *[]contract.Feedback) {
	rec.lost = true
	rec.settled = true
	wasInflight := rec.inflight
	s.removeInflight(rec)
	if s.quality != nil && rec.qTracked && !rec.qSettled && !isFast && now.Sub(rec.at) >= s.pathRTO(rec.route) {
		s.quality.onTimeout(rec, now)
	}
	if s.observe != nil && isFast {
		s.observe.onFastLoss(rec.path)
	}
	if rec.ccTracked {
		// FEC parity shards are redundant protection frames; losing a parity
		// shard must release inflight bytes without penalizing BBR as a
		// congestion loss on top of any lost data shards.
		lossControl := rec.isControl() || rec.fecParity
		fb := contract.Feedback{
			Packet:  contract.Sent{Path: rec.path, PN: rec.pn, Size: rec.size, At: rec.at, InflightAfter: s.inflight, Control: lossControl},
			Now:     now,
			SRTT:    rec.rtt(s),
			Control: lossControl,
		}
		if batch != nil {
			*batch = append(*batch, fb)
		} else {
			rec.controller(s).OnLoss(fb)
		}
	}
	_ = wasInflight
	o := rec.op
	if o == nil || o.done || o.transient {
		return
	}
	if o.superseded {
		o.done = true
		o.release()
		s.removeOp(o)
		if st := s.streams[o.streamID]; st != nil && st.maxDataOp == o {
			st.maxDataOp = nil
			st.wakeWrite()
		}
		return
	}
	if o.retries >= maxRetries {
		s.exhaustOp(o)
		return
	}
	o.retries++
	o.nextRetransmit = now
	s.statRetransmits.Add(1)
}

func (s *session) exhaustOp(o *op) {
	switch o.kind {
	case opStream:
		st := s.streams[o.streamID]
		if st != nil {
			s.abortStream(st, wire.ResetRetryExhausted)
		} else {
			o.done = true
			o.release()
			s.removeOp(o)
		}
	case opOpen, opMaxData, opReset, opAbandon:
		// Unreplaced reliable control exhaustion closes the connection.
		s.failConnection(E.New("udpx: control retransmission exhausted"), wire.CloseNormal)
	}
}
