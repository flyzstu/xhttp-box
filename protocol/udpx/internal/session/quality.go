//go:build with_udpx

package session

import (
	"slices"
	"time"
)

// Quality observation is deliberately loop-owned and fixed-size: enabling it
// never changes scheduling, packet numbers or timers. Windows are bucketed by
// wall-clock second and only contain aggregate counters, never payload bytes
// or keys.
const (
	qualityWindowSeconds = 10
	qualityBucketRTTs    = 64
	qualityMinSamples    = 64
)

type qualityBucket struct {
	sec            int64
	sent           uint64
	acked          uint64
	timedOut       uint64
	lateAcked      uint64
	deliveredBytes uint64
	retransBytes   uint64
	fecBytes       uint64
	rtts           [qualityBucketRTTs]time.Duration
	nrtt           int
}

func (b *qualityBucket) reset(sec int64) {
	*b = qualityBucket{sec: sec}
}

type pathQuality struct {
	id           uint16
	generation   uint64
	buckets      [qualityWindowSeconds]qualityBucket
	minRTT       time.Duration
	switchReason string
}

func (p *pathQuality) bucket(now time.Time) *qualityBucket {
	sec := now.Unix()
	slot := int(sec % qualityWindowSeconds)
	if slot < 0 {
		slot += qualityWindowSeconds
	}
	b := &p.buckets[slot]
	if b.sec != sec {
		b.reset(sec)
	}
	return b
}

type qualityTracker struct {
	paths        [8]*pathQuality
	wait         time.Duration
	switchReason string
	started      time.Time

	totalSamples      uint64
	totalTimeouts     uint64
	totalDelivered    uint64
	totalRetransBytes uint64
}

func newQualityTracker(now time.Time) *qualityTracker {
	return &qualityTracker{started: now}
}

func (q *qualityTracker) path(id uint16) *pathQuality {
	if int(id) >= len(q.paths) {
		return nil
	}
	p := q.paths[id]
	if p == nil {
		p = &pathQuality{id: id}
		q.paths[id] = p
	}
	return p
}

func (q *qualityTracker) onSend(rec *sendRecord, now time.Time) {
	p := q.path(rec.path)
	if p == nil {
		return
	}
	if rec.route != nil {
		p.generation = rec.route.generation
	}
	b := p.bucket(now)
	b.sent++
	if rec.retrans {
		b.retransBytes += uint64(rec.size)
		q.totalRetransBytes += uint64(rec.size)
	} else if rec.fecParity {
		b.fecBytes += uint64(rec.size)
	}
	rec.qTracked = true
}

// onAck accounts the first timely confirmation once. An ACK after loss
// detection but before the RTO is a late/reordered confirmation, and an ACK
// after timeout is counted only in the late column.
func (q *qualityTracker) onAck(rec *sendRecord, rtt time.Duration, now time.Time) {
	if !rec.qTracked {
		return
	}
	p := q.path(rec.path)
	if p == nil {
		return
	}
	if rec.qSettled {
		if rec.qTimedOut && !rec.qLate {
			rec.qLate = true
			p.bucket(now).lateAcked++
		}
		return
	}
	rec.qSettled = true
	b := p.bucket(now)
	if rec.lost {
		rec.qLate = true
		b.lateAcked++
		return
	}
	if rec.qEarly || rtt < 0 {
		rtt = 0
	}
	b.acked++
	q.totalSamples++
	if rtt > 0 {
		if p.minRTT == 0 || rtt < p.minRTT {
			p.minRTT = rtt
		}
		if b.nrtt < len(b.rtts) {
			b.rtts[b.nrtt] = rtt
			b.nrtt++
		}
	}
	if o := rec.op; o != nil && !o.qDelivered {
		o.qDelivered = true
		if o.kind == opStream {
			b.deliveredBytes += uint64(len(o.data))
			q.totalDelivered += uint64(len(o.data))
		} else {
			b.deliveredBytes += uint64(rec.size)
			q.totalDelivered += uint64(rec.size)
		}
	}
}

func (q *qualityTracker) onTimeout(rec *sendRecord, now time.Time) {
	if !rec.qTracked || rec.qSettled {
		return
	}
	p := q.path(rec.path)
	if p == nil {
		return
	}
	rec.qSettled = true
	rec.qTimedOut = true
	p.bucket(now).timedOut++
	q.totalSamples++
	q.totalTimeouts++
}

func (q *qualityTracker) onEvict(rec *sendRecord, now time.Time) {
	if rec.qTracked && !rec.qSettled && rec.lost {
		q.onTimeout(rec, now)
	}
}

func (q *qualityTracker) addWait(d time.Duration) {
	if d > 0 {
		q.wait += d
	}
}

func (q *qualityTracker) setSwitchReason(reason string) {
	if reason != "" {
		q.switchReason = reason
	}
}

func (q *qualityTracker) setPathGeneration(path uint16, gen uint64) {
	if p := q.path(path); p != nil {
		p.generation = gen
	}
}

func (q *qualityTracker) resetPath(path uint16, gen uint64) {
	if p := q.path(path); p != nil {
		*p = pathQuality{id: path, generation: gen}
	}
}

// PathQuality is one path's aggregate over the recent quality window.
type PathQuality struct {
	ID              uint16
	Generation      uint64
	Known           bool
	Sent            uint64
	Samples         uint64
	Acked           uint64
	Timeouts        uint64
	LateACKs        uint64
	TimeoutRate     float64
	RTTP50          time.Duration
	RTTP95          time.Duration
	MinRTT          time.Duration
	DeliveredBytes  uint64
	DeliveryRate    uint64
	RetransmitBytes uint64
	FECBytes        uint64
	SwitchReason    string
}

type QualityReport struct {
	Paths        []PathQuality
	Wait         time.Duration
	SwitchReason string
}

func (q *qualityTracker) snapshotPath(p *pathQuality, now time.Time) PathQuality {
	sec := now.Unix()
	out := PathQuality{ID: p.id, Generation: p.generation, MinRTT: p.minRTT, SwitchReason: p.switchReason}
	var rtts []time.Duration
	for i := range p.buckets {
		b := &p.buckets[i]
		if b.sec < sec-qualityWindowSeconds+1 || b.sec > sec {
			continue
		}
		out.Sent += b.sent
		out.Acked += b.acked
		out.Timeouts += b.timedOut
		out.LateACKs += b.lateAcked
		out.DeliveredBytes += b.deliveredBytes
		out.RetransmitBytes += b.retransBytes
		out.FECBytes += b.fecBytes
		for j := 0; j < b.nrtt; j++ {
			if b.rtts[j] > 0 {
				rtts = append(rtts, b.rtts[j])
			}
		}
	}
	out.Samples = out.Acked + out.Timeouts
	if out.Samples > 0 {
		out.TimeoutRate = float64(out.Timeouts) / float64(out.Samples)
	}
	out.Known = out.Samples >= qualityMinSamples
	if len(rtts) > 0 {
		slices.Sort(rtts)
		out.RTTP50 = rtts[len(rtts)*50/100]
		idx := len(rtts) * 95 / 100
		if idx >= len(rtts) {
			idx = len(rtts) - 1
		}
		out.RTTP95 = rtts[idx]
	}
	out.DeliveryRate = out.DeliveredBytes / qualityWindowSeconds
	return out
}

func (q *qualityTracker) pathReport(path uint16, now time.Time) (PathQuality, bool) {
	if int(path) >= len(q.paths) || q.paths[path] == nil {
		return PathQuality{}, false
	}
	return q.snapshotPath(q.paths[path], now), true
}

func (q *qualityTracker) report(now time.Time) QualityReport {
	rep := QualityReport{Wait: q.wait, SwitchReason: q.switchReason}
	for _, p := range q.paths {
		if p == nil {
			continue
		}
		rep.Paths = append(rep.Paths, q.snapshotPath(p, now))
	}
	slices.SortFunc(rep.Paths, func(a, b PathQuality) int {
		switch {
		case a.ID < b.ID:
			return -1
		case a.ID > b.ID:
			return 1
		default:
			return 0
		}
	})
	return rep
}

// flushQuality settles lost records only after their path RTO has passed so
// an in-flight packet is never reported as a timeout early.
func (s *session) flushQuality(now time.Time) {
	if s.quality == nil {
		return
	}
	for _, rec := range s.recordList {
		if !rec.qTracked || rec.qSettled || !rec.lost {
			continue
		}
		if now.Sub(rec.at) >= s.pathRTO(rec.route) {
			s.quality.onTimeout(rec, now)
		}
	}
}
