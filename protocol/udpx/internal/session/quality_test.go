//go:build with_udpx

package session

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/sing-box/protocol/udpx/internal/contract"
	"github.com/sagernet/sing-box/protocol/udpx/internal/link"
	"github.com/stretchr/testify/require"
)

func TestQualityAccountingAndWindow(t *testing.T) {
	now := testTime()
	q := newQualityTracker(now)
	route := newRoute(0)
	streamOp := &op{kind: opStream, data: make([]byte, 100)}

	rec := &sendRecord{path: 0, route: route, size: 1137, op: streamOp, at: now}
	q.onSend(rec, now)
	q.onAck(rec, 20*time.Millisecond, now.Add(10*time.Millisecond))
	rep := q.report(now.Add(10 * time.Millisecond))
	require.Len(t, rep.Paths, 1)
	require.Equal(t, uint64(1), rep.Paths[0].Samples)
	require.Equal(t, uint64(1), rep.Paths[0].Acked)
	require.Equal(t, uint64(100), rep.Paths[0].DeliveredBytes)
	require.Equal(t, 20*time.Millisecond, rep.Paths[0].RTTP50)

	// Retransmitting the same operation charges send/retransmit bytes but
	// application delivery remains counted once.
	retrans := &sendRecord{path: 0, route: route, size: 1137, op: streamOp, at: now, retrans: true}
	q.onSend(retrans, now)
	q.onAck(retrans, 25*time.Millisecond, now.Add(20*time.Millisecond))
	rep = q.report(now.Add(20 * time.Millisecond))
	require.Equal(t, uint64(2), rep.Paths[0].Acked)
	require.Equal(t, uint64(1137), rep.Paths[0].RetransmitBytes)
	require.Equal(t, uint64(100), rep.Paths[0].DeliveredBytes)

	// ACK after loss detection is a late ACK, not a timely sample.
	lostRec := &sendRecord{path: 0, route: route, size: 1137, op: &op{kind: opStream}, at: now}
	q.onSend(lostRec, now)
	lostRec.lost = true
	q.onAck(lostRec, 100*time.Millisecond, now.Add(30*time.Millisecond))
	rep = q.report(now.Add(30 * time.Millisecond))
	require.Equal(t, uint64(2), rep.Paths[0].Samples)
	require.Equal(t, uint64(1), rep.Paths[0].LateACKs)

	// Timeout is settled separately and included in the timeout rate.
	toRec := &sendRecord{path: 0, route: route, size: 1137, op: &op{kind: opStream}, at: now}
	q.onSend(toRec, now)
	q.onTimeout(toRec, now.Add(time.Second))
	rep = q.report(now.Add(time.Second))
	require.Equal(t, uint64(3), rep.Paths[0].Samples)
	require.Equal(t, uint64(1), rep.Paths[0].Timeouts)
	require.InDelta(t, 1.0/3.0, rep.Paths[0].TimeoutRate, 1e-9)

	// Ten seconds later all buckets are outside the window.
	rep = q.report(now.Add(12 * time.Second))
	for _, p := range rep.Paths {
		require.Zero(t, p.Samples)
		require.False(t, p.Known)
	}
}

func TestQualitySessionIntegrationAndFECBytes(t *testing.T) {
	e := m2Pair(t)
	require.NoError(t, e.client.SetFEC(0, 0))
	require.NoError(t, e.server.SetFEC(0, 0))
	require.NoError(t, e.client.SetQuality(true))
	c, s := e.openPair(t)
	payload := pattern(1137 * 80)
	_, err := c.Write(payload)
	require.NoError(t, err)
	require.Equal(t, payload, e.readN(t, s, len(payload)))
	e.pump(t, "quality samples", func() bool {
		rep := e.client.QualityReport()
		return len(rep.Paths) > 0 && rep.Paths[0].Known
	}, time.Millisecond, 1000)
	rep := e.client.QualityReport()
	require.GreaterOrEqual(t, rep.Paths[0].Samples, uint64(qualityMinSamples))
	require.Positive(t, rep.Paths[0].Sent)
	require.NotZero(t, rep.Paths[0].DeliveredBytes)

	// FEC parity bytes are accounted separately when FEC is enabled.
	e2 := m2Pair(t)
	require.NoError(t, e2.client.SetFEC(8, 1))
	require.NoError(t, e2.server.SetFEC(8, 1))
	require.NoError(t, e2.client.SetQuality(true))
	c2, s2 := e2.openPair(t)
	p2 := pattern(1137 * 16)
	_, err = c2.Write(p2)
	require.NoError(t, err)
	require.Equal(t, p2, e2.readN(t, s2, len(p2)))
	e2.pump(t, "fec quality", func() bool {
		rep := e2.client.QualityReport()
		for _, p := range rep.Paths {
			if p.FECBytes > 0 {
				return true
			}
		}
		return false
	}, time.Millisecond, 1000)
}

func TestQualityDoesNotAlterSends(t *testing.T) {
	// Drive the deterministic scheduler state directly: with and without quality
	// accounting the selected routes, PN state and timer plan must match.
	clock := link.NewManualClock(testTime())
	mk := func() *session {
		s := newStateSession(clock, 3, strategyRoundRobin)
		s.lastPeerProgress = clock.Now()
		s.cc = s.m2.routes[0].cc
		return s
	}
	base, qual := mk(), mk()
	qual.quality = newQualityTracker(clock.Now())
	qualRoute := qual.m2.routes[0]
	now := clock.Now()
	for i := uint16(0); i < 24; i++ {
		if i%4 == 0 {
			// Observation traffic must not change authorization or timers.
			rec := &sendRecord{path: 0, route: qualRoute, pn: uint64(i) + 1, size: 1137, op: &op{kind: opStream, data: make([]byte, 1137)}, at: now}
			qual.quality.onSend(rec, now)
			ackAt := now.Add(20 * time.Millisecond)
			qual.quality.onAck(rec, 20*time.Millisecond, ackAt)
		}
		okB, rB, wB := base.allowSend(now, datagramBudget, classData)
		okQ, rQ, wQ := qual.allowSend(now, datagramBudget, classData)
		require.Equal(t, okB, okQ)
		require.Equal(t, wB, wQ)
		if okB {
			require.Equal(t, rB.id, rQ.id)
		}
	}
	kB, tB := base.nextTimerAt(now)
	kQ, tQ := qual.nextTimerAt(now)
	require.Equal(t, kB, kQ)
	require.Equal(t, tB, tQ)
	require.Equal(t, base.nextPN, qual.nextPN)
	require.Empty(t, base.snapshotQuality().SwitchReason)
	require.Empty(t, qual.snapshotQuality().SwitchReason)
}

type seqLink struct {
	*link.MockLink
	seqMu sync.Mutex
	seq   []uint64
}

func (l *seqLink) Send(ctx context.Context, pkt contract.Packet) error {
	l.seqMu.Lock()
	h := uint64(1469598103934665603)
	for _, b := range pkt.Bytes {
		h ^= uint64(b)
		h *= 1099511628211
	}
	l.seq = append(l.seq, uint64(pkt.Path)<<32^h)
	l.seqMu.Unlock()
	return l.MockLink.Send(ctx, pkt)
}

func (l *seqLink) sequence() []uint64 {
	l.seqMu.Lock()
	defer l.seqMu.Unlock()
	return append([]uint64(nil), l.seq...)
}

func BenchmarkQualityAccountingOff(b *testing.B) {
	var sink uint64
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		rec := sendRecord{path: 0, size: 1137}
		sink += uint64(rec.size)
	}
	_ = sink
}

func BenchmarkQualityAccountingOn(b *testing.B) {
	now := testTime()
	q := newQualityTracker(now)
	route := newRoute(0)
	rec := &sendRecord{path: 0, route: route, size: 1137}
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		rec.qTracked = false
		rec.qSettled = false
		rec.qLate = false
		rec.qTimedOut = false
		rec.lost = false
		q.onSend(rec, now)
		q.onAck(rec, time.Millisecond, now)
	}
}
