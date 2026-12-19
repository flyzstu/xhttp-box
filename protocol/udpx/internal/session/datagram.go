//go:build with_udpx

package session

import (
	"context"
	"time"

	"github.com/sagernet/sing-box/protocol/udpx/internal/wire"
	E "github.com/sagernet/sing/common/exceptions"
)

const (
	maxDgramQueueBytes = 64 * 1024
)

type dgramRecv struct {
	assoc uint32
	data  []byte
	size  int
}

type datagramResult struct {
	assoc uint32
	data  []byte
	err   error
}

// SendDatagram copies the payload and enqueues it in the independent
// best-effort queue. Enqueue success returns immediately; an unsent
// datagram expires after 200ms (or the caller's earlier deadline) and is
// counted as dropped.
func (s *session) SendDatagram(ctx context.Context, assoc uint32, data []byte) error {
	if assoc == 0 {
		return E.New("udpx: association must be non-zero")
	}
	if len(data) > wire.MaxDatagramData {
		return wire.ErrTooLarge
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return context.Cause(ctx)
	}
	owned := make([]byte, len(data))
	copy(owned, data)
	req := &request{kind: reqSendDatagram, assoc: assoc, data: owned, ctx: ctx, reply: make(chan any, 1)}
	if err := s.submit(ctx, req); err != nil {
		return err
	}
	select {
	case v := <-req.reply:
		if v == nil {
			return nil
		}
		return v.(error)
	case <-ctx.Done():
		s.cancelRequest(req.reply)
		return context.Cause(ctx)
	case <-s.done:
		return s.closeErr
	}
}

// ReceiveDatagram returns one queued datagram, waits for one, or returns
// the context/close error.
func (s *session) ReceiveDatagram(ctx context.Context) (uint32, []byte, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return 0, nil, context.Cause(ctx)
	}
	req := &request{kind: reqRecvDatagram, ctx: ctx, reply: make(chan any, 1)}
	if err := s.submit(ctx, req); err != nil {
		return 0, nil, err
	}
	select {
	case v := <-req.reply:
		res := v.(datagramResult)
		return res.assoc, res.data, res.err
	case <-ctx.Done():
		s.cancelRequest(req.reply)
		return 0, nil, context.Cause(ctx)
	case <-s.done:
		return 0, nil, s.closeErr
	}
}

func (s *session) handleSendDatagram(req *request) {
	if s.closed {
		req.respond(s.closeErr)
		return
	}
	if req.ctx != nil && req.ctx.Err() != nil {
		req.respond(context.Cause(req.ctx))
		return
	}
	now := s.clock.Now()
	expiry := now.Add(dgramLifetime)
	if req.ctx != nil {
		if d, ok := req.ctx.Deadline(); ok {
			rem := time.Until(d)
			if rem <= 0 {
				req.respond(context.DeadlineExceeded)
				return
			}
			if rem < dgramLifetime {
				expiry = now.Add(rem)
			}
		}
	}
	req.expiry = expiry
	if s.tryEnqueueDatagram(req) {
		return
	}
	s.dgramWaiters = append(s.dgramWaiters, req)
}

// tryEnqueueDatagram admits one request into the bounded send queue. The
// caller's data is already owned (copied before submit).
func (s *session) tryEnqueueDatagram(req *request) bool {
	if len(s.dgramSendQ) >= maxDgramQueue {
		return false
	}
	size := wire.HeaderSize + 4 + len(req.data)
	if s.dgramSendBytes+size > maxDgramQueueBytes {
		return false
	}
	body := &wire.DatagramBody{Association: req.assoc, Data: req.data}
	o := &op{
		kind:      opDatagram,
		body:      body,
		transient: true,
		expiry:    req.expiry,
		size:      size,
	}
	s.dgramSendQ = append(s.dgramSendQ, o)
	s.dgramSendBytes += size
	req.respond(nil)
	return true
}

func (s *session) dgramSize(o *op) int {
	if o.size != 0 {
		return o.size
	}
	if b, ok := o.body.(*wire.DatagramBody); ok {
		return wire.HeaderSize + 4 + len(b.Data)
	}
	return wire.EncodedSize(o.body)
}

func (s *session) popDgramHead() sendJob {
	o := s.dgramSendQ[0]
	s.dgramSendQ = s.dgramSendQ[1:]
	size := s.dgramSize(o)
	s.dgramSendBytes -= size
	if s.dgramSendBytes < 0 {
		s.dgramSendBytes = 0
	}
	job := sendJob{op: o, body: o.body, size: size}
	s.statDatagramsSent.Add(1)
	s.wakeDgramWaiters()
	return job
}

func (s *session) wakeDgramWaiters() {
	for len(s.dgramWaiters) > 0 {
		req := s.dgramWaiters[0]
		if s.closed {
			req.respond(s.closeErr)
			s.dgramWaiters = s.dgramWaiters[1:]
			continue
		}
		if req.ctx != nil && req.ctx.Err() != nil {
			req.respond(context.Cause(req.ctx))
			s.dgramWaiters = s.dgramWaiters[1:]
			continue
		}
		if !req.expiry.After(s.clock.Now()) {
			req.respond(context.DeadlineExceeded)
			s.dgramWaiters = s.dgramWaiters[1:]
			continue
		}
		if !s.tryEnqueueDatagram(req) {
			return
		}
		s.dgramWaiters = s.dgramWaiters[1:]
	}
}

// purgeExpiredDatagrams drops unsent datagrams whose lifetime elapsed,
// expires blocked admissions, and wakes waiters if room freed.
func (s *session) purgeExpiredDatagrams(now time.Time) {
	if len(s.dgramSendQ) > 0 {
		n := 0
		for _, o := range s.dgramSendQ {
			if !o.expiry.After(now) {
				o.done = true
				s.dgramSendBytes -= s.dgramSize(o)
				s.statDatagramsExpired.Add(1)
				continue
			}
			s.dgramSendQ[n] = o
			n++
		}
		s.dgramSendQ = s.dgramSendQ[:n]
		if s.dgramSendBytes < 0 {
			s.dgramSendBytes = 0
		}
	}
	if len(s.dgramWaiters) > 0 {
		n := 0
		for _, req := range s.dgramWaiters {
			if req.ctx != nil && req.ctx.Err() != nil {
				req.respond(context.Cause(req.ctx))
				continue
			}
			if !req.expiry.After(now) {
				req.respond(context.DeadlineExceeded)
				continue
			}
			s.dgramWaiters[n] = req
			n++
		}
		s.dgramWaiters = s.dgramWaiters[:n]
	}
	s.wakeDgramWaiters()
}

func (s *session) nextDgramExpiry() (time.Time, bool) {
	var best time.Time
	found := false
	for _, o := range s.dgramSendQ {
		if !found || o.expiry.Before(best) {
			best, found = o.expiry, true
		}
	}
	for _, req := range s.dgramWaiters {
		if !found || req.expiry.Before(best) {
			best, found = req.expiry, true
		}
	}
	return best, found
}

func (s *session) handleRecvDatagram(req *request) {
	if s.closed {
		req.respond(datagramResult{err: s.closeErr})
		return
	}
	if req.ctx != nil && req.ctx.Err() != nil {
		req.respond(datagramResult{err: context.Cause(req.ctx)})
		return
	}
	if len(s.dgramRecvQ) > 0 {
		d := s.popDgramRecv()
		req.respond(datagramResult{assoc: d.assoc, data: d.data})
		return
	}
	s.dgramRecvWait = append(s.dgramRecvWait, req)
}

func (s *session) popDgramRecv() dgramRecv {
	d := s.dgramRecvQ[0]
	s.dgramRecvQ = s.dgramRecvQ[1:]
	s.dgramRecvBytes -= d.size
	if s.dgramRecvBytes < 0 {
		s.dgramRecvBytes = 0
	}
	return d
}

// processDatagram always returns true: even when the receive queue is
// full, the frame is considered processed and counted as dropped.
func (s *session) processDatagram(body *wire.DatagramBody) bool {
	size := wire.HeaderSize + 4 + len(body.Data)
	for len(s.dgramRecvWait) > 0 {
		req := s.dgramRecvWait[0]
		s.dgramRecvWait = s.dgramRecvWait[1:]
		if req.ctx != nil && req.ctx.Err() != nil {
			continue
		}
		data := make([]byte, len(body.Data))
		copy(data, body.Data)
		s.statDatagramsRecv.Add(1)
		req.respond(datagramResult{assoc: body.Association, data: data})
		return true
	}
	if len(s.dgramRecvQ) >= maxDgramQueue || s.dgramRecvBytes+size > maxDgramQueueBytes {
		s.statDatagramsDropped.Add(1)
		return true
	}
	data := make([]byte, len(body.Data))
	copy(data, body.Data)
	s.dgramRecvQ = append(s.dgramRecvQ, dgramRecv{assoc: body.Association, data: data, size: size})
	s.dgramRecvBytes += size
	s.statDatagramsRecv.Add(1)
	return true
}

func (s *session) snapshotStats() Stats {
	st := Stats{
		ActiveStreams:     s.activeStreams,
		AcceptQueue:       len(s.acceptQueue),
		PendingOpen:       s.pendingOpen != nil && !s.pendingOpen.finished,
		PendingAccept:     s.pendingAccept != nil,
		ConnRecvBytes:     s.connRecvBytes,
		SendBudget:        s.sendBudgetUsed,
		SendSegments:      s.sendSegments,
		PendingOps:        len(s.ops),
		TxQ:               len(s.txQ),
		ACKQueue:          len(s.ackQ),
		Inflight:          s.inflight,
		InflightBytes:     s.inflightBytes,
		SendRecords:       len(s.recordList),
		DgramSendQ:        len(s.dgramSendQ),
		DgramSendBytes:    s.dgramSendBytes,
		DgramRecvQ:        len(s.dgramRecvQ),
		DgramRecvBytes:    s.dgramRecvBytes,
		DroppedFrames:     s.statDroppedFrames.Load(),
		DuplicateFrames:   s.statDupFrames.Load(),
		ACKsSent:          s.statACKsSent.Load(),
		Retransmits:       s.statRetransmits.Load(),
		PingsSent:         s.statPingsSent.Load(),
		EarlyACKs:         s.statEarlyACKs.Load(),
		DatagramsSent:     s.statDatagramsSent.Load(),
		DatagramsReceived: s.statDatagramsRecv.Load(),
		DatagramsExpired:  s.statDatagramsExpired.Load(),
		DatagramsDropped:  s.statDatagramsDropped.Load(),
	}
	for _, o := range s.ops {
		if o.kind == opReset && !o.done {
			st.PendingResets++
		}
	}
	if s.m2 != nil {
		st.Recovered = s.m2.recovered
		st.Paths = len(s.m2.routes)
		st.ActivePath = s.activeID()
		st.Cwnd = s.cc.WindowBytes()
	}
	return st
}

// Stats returns a loop-owned resource snapshot; callers must not call it
// while holding the loop (tests call it from outside).
func (s *session) Stats() Stats {
	req := &request{kind: reqStats, reply: make(chan any, 1)}
	select {
	case s.reqQ <- req:
		select {
		case v := <-req.reply:
			return v.(Stats)
		case <-s.done:
			return s.snapshotStats()
		}
	case <-s.done:
		return s.snapshotStats()
	}
}
