//go:build with_udpx

package session

import (
	"time"

	"github.com/sagernet/sing-box/protocol/udpx/internal/wire"
	E "github.com/sagernet/sing/common/exceptions"
)

// ---- timers ----

func (s *session) armTimer() {
	now := s.clock.Now()
	kind, at := s.nextTimerAt(now)
	if kind == timerNone {
		if s.timer != nil {
			s.timer.Stop()
			s.timer = nil
		}
		s.timerKind = timerNone
		return
	}
	if s.timer != nil && s.timerKind == kind && at.Equal(s.timerAt) {
		return
	}
	if s.timer != nil {
		s.timer.Stop()
	}
	d := at.Sub(now)
	if d < 0 {
		d = 0
	}
	s.timer = s.clock.NewTimer(d)
	s.timerKind = kind
	s.timerAt = at
}

func (s *session) nextTimerAt(now time.Time) (timerKind, time.Time) {
	var best timerKind
	var bestAt time.Time
	consider := func(k timerKind, at time.Time) {
		if best == timerNone || at.Before(bestAt) {
			best, bestAt = k, at
		}
	}
	if s.m2 != nil {
		for _, p := range s.m2.routes {
			if !p.removeAt.IsZero() {
				consider(timerPacing, p.removeAt)
			}
			if !p.retryAt.IsZero() {
				consider(timerPacing, p.retryAt)
			}
			for _, g := range p.decoder.live {
				consider(timerPacing, g.until)
			}
		}
	}
	if !s.writeBusy() && !s.pacingAt.IsZero() {
		consider(timerPacing, s.pacingAt)
	} else if !s.writeBusy() && s.hasSendableWork(now) {
		if wait := s.pacingWaitAt(now, datagramBudget); wait > 0 {
			consider(timerPacing, now.Add(wait))
		}
	}
	if at, ok := s.nextACKAt(); ok {
		consider(timerACK, at)
	}
	if at, ok := s.nextDgramExpiry(); ok {
		consider(timerDatagram, at)
	}
	if at, ok := s.nextLossAt(); ok {
		consider(timerLoss, at)
	}
	if s.qualityNeeded() {
		at := s.decisionAt
		if at.IsZero() {
			at = now.Add(time.Second)
		}
		consider(timerQuality, at)
	}
	consider(timerPing, s.nextPingAt())
	consider(timerClose, s.lastPeerProgress.Add(closeIdle))
	return best, bestAt
}

func (s *session) nextPingAt() time.Time {
	at := s.lastPeerProgress.Add(pingIdle)
	if !s.lastPingAt.IsZero() {
		if t := s.lastPingAt.Add(pingIdle); t.After(at) {
			at = t
		}
	}
	return at
}

func (s *session) nextLossAt() (time.Time, bool) {
	if s.inflight == 0 {
		return time.Time{}, false
	}
	var best time.Time
	found := false
	s.advanceFirstActiveRec()
	for i := s.firstActiveRec; i < len(s.recordList); i++ {
		rec := s.recordList[i]
		if !rec.inflight || rec.writing || rec.lost || rec.settled {
			continue
		}
		at := rec.at.Add(s.pathRTO(rec.route))
		if !found || at.Before(best) {
			best = at
			found = true
		}
	}
	return best, found
}

func (s *session) rto() time.Duration {
	d := s.srtt + max(4*s.rttVar, rtoMinMargin)
	if d < minRTO {
		d = minRTO
	}
	if d > maxRTO {
		d = maxRTO
	}
	return d
}

func (s *session) onTimer() {
	kind := s.timerKind
	s.timer = nil
	s.timerKind = timerNone
	now := s.clock.Now()
	switch kind {
	case timerPacing:
		// schedule() below picks the send.
	case timerACK:
		s.flushPendingACKs(now, false)
	case timerDatagram:
		s.purgeExpiredDatagrams(now)
	case timerLoss:
		s.detectLoss(now)
	case timerPing:
		if !now.Before(s.nextPingAt()) {
			s.lastPingAt = now
			if !s.writeBusy() && s.inflight < maxInflight {
				if ok, route, _ := s.allowSend(now, datagramBudget, classControl); ok {
					s.statPingsSent.Add(1)
					o := &op{kind: opPing, body: wire.PingBody{}, transient: true}
					s.dispatchSend(sendJob{op: o, body: o.body, size: wire.EncodedSize(o.body), route: route})
				}
			}
		}
	case timerClose:
		if now.Sub(s.lastPeerProgress) >= closeIdle {
			s.failConnection(E.New("udpx: idle timeout"), wire.CloseTimeout)
		}
	case timerQuality:
		s.flushQuality(now)
		s.decisionTick(now)
		s.decisionAt = now.Add(time.Second)
	}
}

// qualityNeeded reports whether adaptive decisions need a periodic tick.
// Pure quality observation flushes on demand and never adds or shifts a
// protocol timer.
func (s *session) qualityNeeded() bool {
	if s.m2 == nil {
		return false
	}
	return s.m2.strategy != strategyRoundRobin || s.fecPolicy == fecPolicyAuto || s.m2.explore
}

func (s *session) decisionTick(now time.Time) {
	if s.m2 == nil {
		return
	}
	s.adaptiveTick(now)
	s.fecTick(now)
}

// ---- scheduler ----

// allowSend checks whether one active path can send size bytes now. In
// multi-path mode it walks s.m2.active round-robin and returns the first
// route whose congestion controller allows the send; otherwise it returns
// the earliest pacing wait among the active paths.
func routeAvailable(p *route, now time.Time) bool {
	if p == nil || p.retired {
		return false
	}
	if p.down {
		return false
	}
	if !p.retryAt.IsZero() && now.Before(p.retryAt) {
		return false
	}
	return true
}

func (s *session) allowSend(now time.Time, size int, class sendClass) (bool, *route, time.Duration) {
	if s.m2 != nil && s.adaptiveOn() {
		active := s.m2.active
		n := len(active)
		var minWait time.Duration
		for i := range n {
			idx := (s.m2.activeRR + i) % n
			p := active[idx]
			ok, wait := s.routeEligible(p, now, class)
			if !ok {
				if wait > 0 && (minWait == 0 || wait < minWait) {
					minWait = wait
				}
				continue
			}
			ccOK, ccWait := p.cc.Allow(now, size, s.inflight)
			if ccOK {
				s.m2.activeRR = (idx + 1) % n
				s.routeSelected(p, now, class)
				return true, p, 0
			}
			if ccWait > 0 && (minWait == 0 || ccWait < minWait) {
				minWait = ccWait
			}
		}
		return false, nil, minWait
	}
	if s.m2 != nil && len(s.m2.active) > 1 {
		active := s.m2.active
		n := len(active)
		var minWait time.Duration
		for i := range n {
			idx := (s.m2.activeRR + i) % n
			p := active[idx]
			if !routeAvailable(p, now) {
				if !p.retryAt.IsZero() {
					w := p.retryAt.Sub(now)
					if w > 0 && (minWait == 0 || w < minWait) {
						minWait = w
					}
				}
				continue
			}
			ok, wait := p.cc.Allow(now, size, s.inflight)
			if ok {
				s.m2.activeRR = (idx + 1) % n
				return true, p, 0
			}
			if wait > 0 && (minWait == 0 || wait < minWait) {
				minWait = wait
			}
		}
		return false, nil, minWait
	}
	if s.m2 != nil && len(s.m2.active) == 1 {
		p := s.m2.active[0]
		if !routeAvailable(p, now) {
			var wait time.Duration
			if !p.retryAt.IsZero() && p.retryAt.After(now) {
				wait = p.retryAt.Sub(now)
			}
			return false, nil, wait
		}
		ok, wait := p.cc.Allow(now, size, s.inflight)
		return ok, nil, wait
	}
	ok, wait := s.cc.Allow(now, size, s.inflight)
	return ok, nil, wait
}

// pacingWaitAt reports the earliest pacing wait across active paths without
// advancing the round-robin cursor or consuming probe/trial allowances. Zero
// means a path can send now or is blocked by the congestion window rather
// than pacing.
func (s *session) pacingWaitAt(now time.Time, size int) time.Duration {
	if s.m2 != nil && s.adaptiveOn() {
		var minWait time.Duration
		for _, p := range s.m2.active {
			ok, wait := s.routeEligible(p, now, classData)
			if !ok {
				if wait > 0 && (minWait == 0 || wait < minWait) {
					minWait = wait
				}
				continue
			}
			ccOK, ccWait := p.cc.Allow(now, size, s.inflight)
			if ccOK {
				return 0
			}
			if ccWait > 0 && (minWait == 0 || ccWait < minWait) {
				minWait = ccWait
			}
		}
		return minWait
	}
	if s.m2 != nil && len(s.m2.active) > 1 {
		var minWait time.Duration
		for _, p := range s.m2.active {
			if !routeAvailable(p, now) {
				if !p.retryAt.IsZero() {
					w := p.retryAt.Sub(now)
					if w > 0 && (minWait == 0 || w < minWait) {
						minWait = w
					}
				}
				continue
			}
			ok, wait := p.cc.Allow(now, size, s.inflight)
			if ok {
				return 0
			}
			if wait > 0 && (minWait == 0 || wait < minWait) {
				minWait = wait
			}
		}
		return minWait
	}
	if s.m2 != nil && len(s.m2.active) == 1 {
		p := s.m2.active[0]
		if !routeAvailable(p, now) {
			if !p.retryAt.IsZero() && p.retryAt.After(now) {
				return p.retryAt.Sub(now)
			}
			return 0
		}
		ok, wait := p.cc.Allow(now, size, s.inflight)
		if ok {
			return 0
		}
		return wait
	}
	ok, wait := s.cc.Allow(now, size, s.inflight)
	if ok {
		return 0
	}
	return wait
}

func (s *session) hasSendableWork(now time.Time) bool {
	if s.m2 != nil && len(s.m2.parity) > 0 {
		return true
	}
	for i := range s.txQ {
		if !s.jobInvalid(&s.txQ[i]) {
			return true
		}
	}
	for _, o := range s.dgramSendQ {
		if o.expiry.After(now) {
			return true
		}
	}
	if s.pickControlUnqueued(now) != nil {
		return true
	}
	for _, st := range s.roundRobin {
		if st.hasSendable(now) {
			return true
		}
	}
	return false
}

func (s *session) jobInvalid(j *sendJob) bool {
	if j.op == nil || j.op.done || j.op.superseded {
		return true
	}
	if j.op.kind == opStream {
		st := s.streams[j.op.streamID]
		if st == nil || st.reset || st.released || !st.fitsCredit(j.op) {
			return true
		}
	}
	return false
}

func (s *session) popTxQ() sendJob {
	job := s.txQ[0]
	s.txQ = s.txQ[1:]
	job.op.queued = false
	return job
}

// refillTxQ pre-selects up to maxTxQ descriptors (references only, no
// data copies). Control bursts are capped at maxControlStreak before one
// data opportunity; STREAM data is selected round-robin across streams.
func (s *session) refillTxQ(now time.Time) {
	limit := maxTxQ
	// With pacing, reserving an entire batch lets an earlier writer monopolize
	// many future slots. Keep only the next descriptor in M2.
	if s.m2 != nil {
		limit = 1
	}
	for len(s.txQ) < limit {
		job := s.pickUnqueued(now)
		if job == nil {
			return
		}
		job.op.queued = true
		s.txQ = append(s.txQ, *job)
	}
}

func (s *session) pickUnqueued(now time.Time) *sendJob {
	control := s.pickControlUnqueued(now)
	data := s.pickDataUnqueued(now)
	if control != nil && (s.controlStreak < maxControlStreak || data == nil) {
		s.controlStreak++
		return control
	}
	if data != nil {
		s.controlStreak = 0
		return data
	}
	if control != nil {
		s.controlStreak++
		return control
	}
	return nil
}

func (s *session) pickControlUnqueued(now time.Time) *sendJob {
	var best *op
	for _, o := range s.ops {
		if o.done || o.transient || o.superseded || o.queued || o.kind == opStream || o.kind == opDatagram {
			continue
		}
		if o.pending != nil {
			if !o.pending.lost || now.Before(o.nextRetransmit) {
				continue
			}
		}
		if best == nil || o.seq < best.seq {
			best = o
		}
	}
	if best == nil {
		return nil
	}
	return &sendJob{op: best, body: best.body, size: wire.EncodedSize(best.body)}
}

func (s *session) pickDataUnqueued(now time.Time) *sendJob {
	n := len(s.roundRobin)
	for range n {
		st := s.roundRobin[s.rrIndex%n]
		s.rrIndex++
		if job := st.pickSend(now); job != nil {
			return job
		}
	}
	return nil
}

// schedule dispatches up to maxSendBurst packets per loop pass without
// blocking on I/O. ACK bypasses CC via its own bounded queue; other
// frames are gated by CC. Control is preferred but yields after 4 packets;
// data opportunities alternate between DATAGRAM and STREAM.
func (s *session) schedule() {
	dispatched := false
	for range maxSendBurst {
		if !s.schedulePass() {
			break
		}
		dispatched = true
		if s.closed || s.shutdownDone || s.writeBusy() {
			break
		}
	}
	if s.observe == nil {
		return
	}
	cause := blockUnblocked
	if !dispatched {
		cause = s.blockCauseAt()
	}
	s.observe.sample(s.clock.Now(), cause)
}

// schedulePass runs one scheduler pass and reports whether it dispatched a
// packet; schedule charges the outcome to the observe state.
func (s *session) schedulePass() bool {
	s.pacingAt = time.Time{}
	if s.writeBusy() || s.closed || s.shutdownDone {
		return false
	}
	s.retryFECRollback()
	now := s.clock.Now()
	s.flushPendingACKs(now, false)
	s.purgeExpiredDatagrams(now)
	// ACK-only replies never generate ACKs and bypass CC.
	if len(s.ackQ) > 0 {
		target := s.ackQ[0]
		pn := target.pn
		s.ackQ = s.ackQ[1:]
		body := &wire.ACKBody{Path: target.path, Ranges: []wire.Range{{Lo: pn, Hi: pn}}}
		if s.m2 != nil {
			if p := s.m2.routes[target.path]; p != nil {
				body.Ranges = p.ackRanges(pn)
			}
		}
		o := &op{kind: opACK, body: body, transient: true}
		var route *route
		if s.m2 != nil {
			route = s.m2.routes[target.path]
		}
		s.statACKsSent.Add(1)
		s.dispatchSend(sendJob{op: o, body: body, size: wire.EncodedSize(body), path: target.path, route: route})
		return true
	}
	if s.m2 != nil && len(s.m2.parity) > 0 {
		if ok, route, wait := s.allowSend(now, wire.ShardSize, classControl); ok {
			sh := s.m2.parity[0]
			s.m2.parity = s.m2.parity[1:]
			b := (*wire.Member)(&sh)
			s.dispatchSend(sendJob{op: &op{kind: opDatagram, transient: true}, body: b, size: wire.ShardSize, route: route})
			return true
		} else if wait > 0 {
			// Retain the pacing deadline even if clock advances before armTimer.
			s.pacingAt = now.Add(wait)
		}
		return false
	}
	for {
		s.refillTxQ(now)
		if len(s.txQ) == 0 || !s.jobInvalid(&s.txQ[0]) {
			break
		}
		s.popTxQ()
	}
	hasTx := len(s.txQ) > 0
	hasUDP := len(s.dgramSendQ) > 0
	if !hasTx && !hasUDP {
		return false
	}
	type candidate struct {
		job   sendJob
		isUDP bool
		tx    bool
	}
	var cands [2]candidate
	n := 0
	makeTx := func() candidate {
		return candidate{job: s.txQ[0], tx: true}
	}
	makeUDP := func() candidate {
		o := s.dgramSendQ[0]
		return candidate{job: sendJob{op: o, body: o.body, size: s.dgramSize(o)}, isUDP: true}
	}
	switch {
	case hasTx && hasUDP:
		txJob := s.txQ[0]
		if txJob.op.kind == opStream && s.preferUDP {
			cands[0], n = makeUDP(), 1
			cands[1], n = makeTx(), 2
		} else if txJob.op.kind == opStream {
			cands[0], n = makeTx(), 1
			cands[1], n = makeUDP(), 2
		} else {
			// Control has priority over the data opportunity.
			cands[0], n = makeTx(), 1
			cands[1], n = makeUDP(), 2
		}
	case hasTx:
		cands[0], n = makeTx(), 1
	case hasUDP:
		cands[0], n = makeUDP(), 1
	}
	var pacingWait time.Duration
	for i := range n {
		c := cands[i]
		if s.inflight >= maxInflight {
			return false
		}
		size := c.job.size
		if s.m2 != nil && s.m2.enc.k != 0 && c.job.op.kind == opStream && !c.job.op.sentOnce {
			size = wire.ShardSize
		}
		class := classControl
		if c.job.op.kind == opStream || c.job.op.kind == opDatagram {
			class = classData
		}
		ok, route, wait := s.allowSend(now, size, class)
		if !ok {
			if wait > 0 && (pacingWait == 0 || wait < pacingWait) {
				pacingWait = wait
			}
			continue
		}
		var job sendJob
		if c.isUDP {
			job = s.popDgramHead()
			s.preferUDP = false
			s.controlStreak = 0
		} else {
			job = s.popTxQ()
			if job.op.kind == opStream {
				s.preferUDP = true
				s.controlStreak = 0
			}
		}
		job.route = route
		if class == classData && s.adaptiveOn() && route.adaptive.mode == adaptiveDegraded {
			job.probe = true
		}
		s.dispatchSend(job)
		return true
	}
	if pacingWait > 0 {
		// Retain the pacing deadline even if clock advances before armTimer.
		if s.pacingAt.IsZero() && s.quality != nil {
			s.quality.addWait(pacingWait)
		}
		s.pacingAt = now.Add(pacingWait)
	}
	return false
}
