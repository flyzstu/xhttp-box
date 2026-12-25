//go:build with_udpx

package session

import (
	"bytes"
	"context"
	"encoding/json"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/protocol/udpx/internal/contract"
	"github.com/sagernet/sing-box/protocol/udpx/internal/link"
	"github.com/sagernet/sing-box/protocol/udpx/internal/wire"
	"github.com/stretchr/testify/require"
)

// observeEnv builds an M2 pair with FEC 8+1, quality accounting on the
// client and observation on both ends.
func observeEnv(t *testing.T) *testEnv {
	t.Helper()
	e := m2Pair(t)
	require.NoError(t, e.client.SetFEC(8, 1))
	require.NoError(t, e.server.SetFEC(8, 1))
	require.NoError(t, e.client.SetQuality(true))
	require.NoError(t, e.client.SetObserve(true))
	require.NoError(t, e.server.SetObserve(true))
	return e
}

func blockedCause(obs ObserveSnapshot, cause string) time.Duration {
	for _, b := range obs.Blocked {
		if b.Cause == cause {
			return b.Duration
		}
	}
	return 0
}

// TestObserveSnapshotCoverage drives each checklist counter with the fake
// clock: parity sends and recovery, ARQ retransmit and fast loss, RTO
// timeout, window/inflight gauges and the no_data blocked bucket.
func TestObserveSnapshotCoverage(t *testing.T) {
	t.Run("parity_recovery", func(t *testing.T) {
		e := observeEnv(t)
		cs, ss := e.openPair(t)
		e.pair.SetScript(func(dir, seq int) link.ScriptEvent {
			return link.ScriptEvent{Drop: dir == 0 && seq > 7 && seq <= 8}
		})
		payload := pattern(1137 * 8)
		_, err := cs.Write(payload)
		require.NoError(t, err)
		e.pump(t, "inflight", func() bool {
			return e.client.Stats().Inflight > 0
		}, time.Millisecond, 1000)
		mid := e.client.Observe()
		require.Positive(t, mid.Stats.Inflight)
		require.Positive(t, mid.Stats.InflightBytes)
		require.Positive(t, mid.Stats.Cwnd)
		e.pump(t, "server buffered", func() bool {
			return e.server.Stats().ConnRecvBytes >= len(payload)
		}, time.Millisecond, 2000)
		require.Positive(t, e.server.Stats().ConnRecvBytes,
			"payload must be buffered before the app reads it")
		require.Equal(t, payload, e.readN(t, ss, len(payload)))
		require.Equal(t, 1, int(e.server.Stats().Recovered))

		obs := e.client.Observe()
		require.True(t, obs.Enabled)
		require.Positive(t, obs.Send.OriginalSends)
		require.Positive(t, obs.Send.OriginalBytes)
		require.Positive(t, obs.Send.ParitySends)
		require.Positive(t, obs.Send.ParityBytes)
		require.NotEmpty(t, obs.Paths)
		require.Equal(t, "8x1", obs.Config.FECTier)
		require.Equal(t, "fixed", obs.Config.FECPolicy)
		require.Equal(t, "round_robin", obs.Config.PathStrategy)
		require.Len(t, obs.Blocked, int(blockCauseCount))
		require.NotNil(t, obs.Quality)
		require.Positive(t, obs.QualityTotals.Samples)
		require.Positive(t, obs.QualityTotals.Delivered)
		require.Positive(t, e.server.Observe().Send.OriginalSends)

		// Idle time is charged to no_data after the transfer drains.
		var noData time.Duration
		for range 5 {
			if noData > 0 {
				break
			}
			e.pair.Advance(time.Second)
			yield(400)
			noData = blockedCause(e.client.Observe(), "no_data")
		}
		require.Positive(t, noData)
	})

	t.Run("arq_fast_loss", func(t *testing.T) {
		e := observeEnv(t)
		cs, ss := e.openPair(t)
		e.pair.SetScript(func(dir, seq int) link.ScriptEvent {
			return link.ScriptEvent{Drop: dir == 0 && seq > 6 && seq <= 8}
		})
		payload := pattern(1137 * 12)
		_, err := cs.Write(payload)
		require.NoError(t, err)
		require.Equal(t, payload, e.readN(t, ss, len(payload)))
		e.pump(t, "retransmit", func() bool {
			return e.client.Stats().Retransmits > 0 && e.client.Observe().Send.RetransSends > 0
		}, time.Millisecond, 2000)

		obs := e.client.Observe()
		require.Positive(t, obs.Send.RetransSends)
		require.Positive(t, obs.Send.RetransBytes)
		require.Positive(t, obs.Send.FastLosses)
		require.Positive(t, obs.Stats.Retransmits)
	})

	t.Run("rto_timeout", func(t *testing.T) {
		e := observeEnv(t)
		cs, _ := e.openPair(t)
		e.pair.SetScript(func(dir, seq int) link.ScriptEvent {
			return link.ScriptEvent{Drop: dir == 0 && seq > 8}
		})
		_, err := cs.Write(pattern(1137 * 80))
		require.NoError(t, err)
		e.pump(t, "rto timeout", func() bool {
			return e.client.Observe().QualityTotals.Timeouts > 0
		}, time.Millisecond, 10000)

		obs := e.client.Observe()
		require.Positive(t, obs.QualityTotals.Timeouts)
		require.NotNil(t, obs.Quality)
		var windowTimeouts uint64
		for _, p := range obs.Quality.Paths {
			windowTimeouts += p.Timeouts
		}
		require.Positive(t, windowTimeouts)
		// No later ACK can arrive for the dropped packets, so every loss
		// must have been settled by the RTO timer, never fast loss.
		require.Zero(t, obs.Send.FastLosses)
	})
}

// TestObserveOnM1 verifies the M1 gate path: observation does not route
// through configure, so it works without an M2 transport.
func TestObserveOnM1(t *testing.T) {
	e := newTestEnv(t, 0)
	require.NoError(t, e.client.SetObserve(true))
	obs := e.client.Observe()
	require.True(t, obs.Enabled)
	require.Equal(t, "off", obs.Config.FECTier)
	require.Empty(t, obs.Config.PathStrategy)
	require.Len(t, obs.Blocked, int(blockCauseCount))
	require.NoError(t, e.client.SetObserve(false))
	require.False(t, e.client.Observe().Enabled)
}

// TestObserveResetAndIdempotentFlush verifies: flush is idempotent at a
// frozen clock, disable discards the counters, a later enable starts
// clean, and a repeated enable keeps the counters.
func TestObserveResetAndIdempotentFlush(t *testing.T) {
	e := m2Pair(t)
	require.NoError(t, e.client.SetObserve(true))
	cs, ss := e.openPair(t)
	payload := pattern(1137 * 8)
	_, err := cs.Write(payload)
	require.NoError(t, err)
	require.Equal(t, payload, e.readN(t, ss, len(payload)))
	e.pump(t, "drain first batch", func() bool {
		return e.client.Stats().Inflight == 0 && e.client.Observe().Send.ParitySends > 0
	}, time.Millisecond, 1000)

	first := e.client.Observe()
	require.True(t, first.Enabled)
	require.Positive(t, first.Send.OriginalSends)
	second := e.client.Observe()
	require.Equal(t, first.Blocked, second.Blocked, "flush must not double-charge at a frozen clock")
	require.Equal(t, first.Send, second.Send)

	// Disable discards.
	require.NoError(t, e.client.SetObserve(false))
	off := e.client.Observe()
	require.False(t, off.Enabled)
	require.Zero(t, off.Send.OriginalSends)
	require.Empty(t, off.Paths)
	require.Empty(t, off.Blocked)
	require.Empty(t, off.QualityTotals)

	// Re-enable starts clean.
	require.NoError(t, e.client.SetObserve(true))
	fresh := e.client.Observe()
	require.True(t, fresh.Enabled)
	require.Zero(t, fresh.Send.OriginalSends)
	require.Empty(t, fresh.Paths)
	for _, b := range fresh.Blocked {
		require.Zero(t, b.Duration)
	}

	// Traffic after re-enable counts again, and a repeated enable keeps
	// the counters (idempotent).
	_, err = cs.Write(payload)
	require.NoError(t, err)
	require.Equal(t, payload, e.readN(t, ss, len(payload)))
	e.pump(t, "drain second batch", func() bool {
		return e.client.Stats().Inflight == 0 && e.client.Observe().Send.ParitySends > 0
	}, time.Millisecond, 1000)
	c := e.client.Observe()
	require.Positive(t, c.Send.OriginalSends)
	require.NoError(t, e.client.SetObserve(true))
	d := e.client.Observe()
	require.Equal(t, c.Send, d.Send)
}

// TestObserveDoesNotAlterSends mirrors TestQualityDoesNotAlterSends: the
// observe state samples alongside protocol decisions, and the decisions
// themselves must be byte-for-byte identical with observation on.
func newStateSession(clock *link.ManualClock, n int) *session {
	p0 := newRoute(0)
	m := &experiment{
		current: p0,
		routes:  map[uint16]*route{0: p0},
		active:  []*route{p0},
		enc:     encoder{k: 8, r: 1},
	}
	m.used[0] = 1
	for i := 1; i < n; i++ {
		r := newRoute(uint16(i))
		m.routes[uint16(i)] = r
		m.active = append(m.active, r)
		m.used[uint16(i)/64] |= uint64(1) << (uint16(i) % 64)
	}
	return &session{
		clock:   clock,
		version: wire.VersionM2,
		m2:      m,
		cc:      p0.cc,
		srtt:    initialSRTT,
		rttVar:  initialRTTVar,
	}
}

func TestObserveDoesNotAlterSends(t *testing.T) {
	clock := link.NewManualClock(testTime())
	mk := func() *session {
		s := newStateSession(clock, 3)
		s.lastPeerProgress = clock.Now()
		s.cc = s.m2.routes[0].cc
		return s
	}
	base, obs := mk(), mk()
	obs.observe = newObserveState(clock.Now(), blockUnblocked)

	now := clock.Now()
	for i := range 24 {
		at := now.Add(time.Duration(i) * time.Millisecond)
		okB, rB, wB := base.allowSend(at, datagramBudget)
		okO, rO, wO := obs.allowSend(at, datagramBudget)
		require.Equal(t, okB, okO)
		require.Equal(t, wB, wO)
		if okB {
			require.Equal(t, rB.id, rO.id)
		}
		obs.observe.sample(at, blockUnblocked)
	}
	kB, tB := base.nextTimerAt(now)
	kO, tO := obs.nextTimerAt(now)
	require.Equal(t, kB, kO)
	require.Equal(t, tB, tO)
	require.Equal(t, base.nextPN, obs.nextPN)
	require.Equal(t, base.inflight, obs.inflight)
	require.Positive(t, obs.observe.blocked[blockUnblocked])
}

// observeStubCC is a CongestionControl that refuses with a scripted wait,
// letting the cause test force the pacing and cwnd branches.
type observeStubCC struct {
	allow bool
	wait  time.Duration
}

func (c *observeStubCC) Allow(time.Time, int, int) (bool, time.Duration) { return c.allow, c.wait }
func (c *observeStubCC) OnSent(contract.Sent)                            {}
func (c *observeStubCC) OnAck(contract.Feedback)                         {}
func (c *observeStubCC) OnLoss(contract.Feedback)                        {}
func (c *observeStubCC) WindowBytes() int                                { return 0 }
func (c *observeStubCC) RateBytesPerSecond() (uint64, bool)              { return 0, false }

// TestObserveBlockCauses walks the blockCauseAt decision table on bare
// sessions (no loop, no goroutines): writer, closing, no data, no path,
// stream credit, congestion window and pacing.
func TestObserveBlockCauses(t *testing.T) {
	clock := link.NewManualClock(testTime())

	t.Run("writer", func(t *testing.T) {
		s := newStateSession(clock, 1)
		s.sending = true
		require.Equal(t, blockWriter, s.blockCauseAt())
	})

	t.Run("closed", func(t *testing.T) {
		s := newStateSession(clock, 1)
		s.closed = true
		require.Equal(t, blockUnblocked, s.blockCauseAt())
	})

	t.Run("no_data", func(t *testing.T) {
		s := newStateSession(clock, 1)
		require.Equal(t, blockNoData, s.blockCauseAt())
	})

	t.Run("no_path", func(t *testing.T) {
		s := newStateSession(clock, 1)
		s.ops = append(s.ops, &op{kind: opMaxData})
		for _, r := range s.m2.active {
			r.down = true
		}
		require.Equal(t, blockNoPath, s.blockCauseAt())
	})

	t.Run("stream_credit", func(t *testing.T) {
		s := newStateSession(clock, 1)
		st := &stream{s: s, sendLimit: 0}
		st.sendOps = []*op{{kind: opStream, offset: 10, data: []byte("x")}}
		s.roundRobin = []*stream{st}
		require.Equal(t, blockCredit, s.blockCauseAt())
	})

	t.Run("cwnd", func(t *testing.T) {
		s := newStateSession(clock, 1)
		s.ops = append(s.ops, &op{kind: opMaxData})
		stub := &observeStubCC{}
		s.m2.routes[0].cc = stub
		s.cc = stub
		require.Equal(t, blockCwnd, s.blockCauseAt())
	})

	t.Run("pacing", func(t *testing.T) {
		s := newStateSession(clock, 1)
		s.ops = append(s.ops, &op{kind: opMaxData})
		stub := &observeStubCC{wait: 50 * time.Millisecond}
		s.m2.routes[0].cc = stub
		s.cc = stub
		require.Equal(t, blockPacing, s.blockCauseAt())
	})
}

// TestObserveWriterBackpressureCause runs a real session whose writer is
// gated: while the loop parks in dispatchSend the cause must be writer,
// and after the gate opens it must stop accruing.
func TestObserveWriterBackpressureCause(t *testing.T) {
	clock := link.NewManualClock(testTime())
	a, b := link.NewMockPair(clock, 0)
	blocked := &blockSendIO{PacketIO: a, gate: make(chan struct{})}
	e := &testEnv{
		clock:  clock,
		pair:   a.Pair(),
		a:      a,
		b:      b,
		client: New(true, blocked, clock).(*session),
		server: New(false, b, clock).(*session),
	}
	t.Cleanup(func() {
		e.client.Close()
		e.server.Close()
	})
	t.Cleanup(blocked.close)

	require.NoError(t, e.client.SetObserve(true))
	require.NoError(t, e.client.SendDatagram(context.Background(), 9, []byte("blocked-datagram")))
	// popDgramHead (which bumps DatagramsSent) runs at dispatch, so an
	// empty queue is the signal that the writer owns the datagram.
	waitFor(t, "writer blocked", func() bool {
		return e.client.Stats().DgramSendQ == 0
	})

	// A second datagram wakes the loop; the pass early-returns because the
	// writer is busy, which samples the writer cause.
	require.NoError(t, e.client.SendDatagram(context.Background(), 10, []byte("second")))
	yield(400)
	// Stay under dgramLifetime (session.go:56, 200ms): datagram #2 expires
	// at creation+200ms and the post-close schedule would purge it
	// (purgeExpiredDatagrams drops `!expiry.After(now)`), leaving
	// DatagramsSent stuck at 1. The 100ms gap still charges the writer
	// cause a positive interval at the next flush.
	e.pair.Advance(100 * time.Millisecond)
	yield(400)
	writer := blockedCause(e.client.Observe(), "writer")
	require.Positive(t, writer)

	blocked.close()
	// The gate-open write error is transient: onSendResult only undoes the
	// attempt (no failConnection for plain errors), so the loop reschedules
	// and dispatches datagram #2 while it is still within its lifetime.
	waitFor(t, "datagrams sent", func() bool {
		return e.client.Stats().DatagramsSent == 2
	})
	yield(400)
	for range 3 {
		e.pair.Advance(time.Second)
		yield(400)
	}
	require.Equal(t, writer, blockedCause(e.client.Observe(), "writer"),
		"writer cause must stop accruing once the gate opens")
}

// TestObserveJSONL feeds snapshots through the test JSONL writer and
// verifies that per-interval deltas telescope to the final cumulative
// values, that config summaries ride on every record, and that no key
// outside the allowlist (stream ids, offsets, addresses, keys, payload)
// ever appears.
func TestObserveJSONL(t *testing.T) {
	e := observeEnv(t)
	cs, ss := e.openPair(t)
	e.pair.SetScript(func(dir, seq int) link.ScriptEvent {
		return link.ScriptEvent{Drop: dir == 0 && seq > 7 && seq <= 8}
	})
	payload := pattern(1137 * 16)
	_, err := cs.Write(payload)
	require.NoError(t, err)
	e.pump(t, "server buffered", func() bool {
		return e.server.Stats().ConnRecvBytes > 0
	}, time.Millisecond, 1000)

	var cbuf, sbuf bytes.Buffer
	cw := &ObserveJSONLWriter{W: &cbuf}
	sw := &ObserveJSONLWriter{W: &sbuf}
	// First write happens while the payload is still buffered:
	// ConnRecvBytes is the connection-wide unconsumed-byte gauge, so its
	// peak only exists before readN drains the stream.
	require.NoError(t, cw.Write(e.client.Observe()))
	require.NoError(t, sw.Write(e.server.Observe()))
	require.Equal(t, payload, e.readN(t, ss, len(payload)))
	for range 3 {
		require.NoError(t, cw.Write(e.client.Observe()))
		require.NoError(t, sw.Write(e.server.Observe()))
		e.pair.Advance(time.Second)
		yield(400)
	}
	finalClient := e.client.Observe()
	finalServer := e.server.Observe()

	allowed := map[string]bool{
		// record level
		"at": true, "direction": true, "path": true, "generation": true,
		"delta": true, "cumulative": true, "gauges": true, "config": true,
		// counters
		"original_sends": true, "original_bytes": true,
		"retrans_sends": true, "retrans_bytes": true,
		"parity_sends": true, "parity_bytes": true, "fast_losses": true,
		"acks_sent": true, "retransmit_ops": true, "datagrams_sent": true,
		"pings_sent": true, "early_acks": true,
		"delivered_bytes": true, "timeouts": true, "samples": true,
		"quality_retransmit_bytes": true,
		"conn_recv_bytes": true, "duplicate_frames": true,
		"dropped_frames": true, "recovered": true,
		"datagrams_received": true, "blocked": true,
		// gauges
		"cwnd": true, "inflight": true, "inflight_bytes": true,
		// config
		"path_strategy": true, "fec_policy": true, "fec_tier": true,
		// blocked causes
		"unblocked": true, "no_data": true, "no_path": true,
		"stream_credit": true, "pacing": true, "writer": true,
	}
	var checkKeys func(v any)
	checkKeys = func(v any) {
		switch tv := v.(type) {
		case map[string]any:
			for k, val := range tv {
				require.True(t, allowed[k], "unexpected JSONL key %q", k)
				checkKeys(val)
			}
		case []any:
			for _, item := range tv {
				checkKeys(item)
			}
		}
	}

	parse := func(data []byte) []ObserveJSONLRecord {
		var out []ObserveJSONLRecord
		for _, line := range bytes.Split(bytes.TrimSpace(data), []byte("\n")) {
			require.NotEmpty(t, line)
			var raw map[string]any
			require.NoError(t, json.Unmarshal(line, &raw))
			checkKeys(raw)
			var rec ObserveJSONLRecord
			require.NoError(t, json.Unmarshal(line, &rec))
			require.Contains(t, []string{"send", "recv"}, rec.Direction)
			require.Equal(t, "fixed", rec.Config.FECPolicy)
			require.Equal(t, "8x1", rec.Config.FECTier)
			require.Equal(t, "round_robin", rec.Config.PathStrategy)
			out = append(out, rec)
		}
		return out
	}
	clientRecs := parse(cbuf.Bytes())
	serverRecs := parse(sbuf.Bytes())
	require.NotEmpty(t, clientRecs)
	require.NotEmpty(t, serverRecs)

	sendDelta := map[uint16]uint64{}
	var parityDelta uint64
	var sawSessionSend, sawBlockedNoData bool
	for _, rec := range clientRecs {
		switch {
		case rec.Path != nil:
			require.NotNil(t, rec.Generation)
			if rec.Delta != nil {
				sendDelta[*rec.Path] += rec.Delta.OriginalSends
				parityDelta += rec.Delta.ParitySends
			}
		case rec.Direction == "send":
			sawSessionSend = true
			if rec.Delta != nil && rec.Delta.Blocked["no_data"] > 0 {
				sawBlockedNoData = true
			}
		}
	}
	require.True(t, sawSessionSend, "session-level send record missing")
	require.True(t, sawBlockedNoData, "idle no_data delta missing")
	require.NotZero(t, parityDelta, "parity delta missing")
	for _, p := range finalClient.Paths {
		require.Equal(t, p.OriginalSends, sendDelta[p.Path],
			"path %d send deltas must telescope to the cumulative counter", p.Path)
	}

	// ConnRecvBytes bills stream payload on receipt (m2_test pumps the
	// server to >= payload), so the receive records live on the server.
	var recvDelta, recoveredDelta uint64
	var sawServerSend bool
	for _, rec := range serverRecs {
		if rec.Path != nil {
			continue
		}
		if rec.Direction == "recv" && rec.Delta != nil {
			recvDelta += rec.Delta.ConnRecvBytes
			recoveredDelta += rec.Delta.Recovered
		}
		if rec.Direction == "send" {
			sawServerSend = true
		}
	}
	require.True(t, sawServerSend, "server session-level send record missing")
	// ConnRecvBytes is a gauge of unconsumed bytes: the pre-read snapshot
	// must have captured a positive peak. Cumulative RX counters (recovered
	// frames) still telescope exactly to the final value.
	require.Positive(t, recvDelta, "buffered receive peak missing")
	require.Equal(t, uint64(finalServer.Stats.Recovered), recoveredDelta,
		"recovered deltas must telescope to the cumulative counter")
}

// BenchmarkObserveAccountingOff measures the disabled fast path: a nil
// pointer check on the hot loop.
func BenchmarkObserveAccountingOff(b *testing.B) {
	now := testTime()
	var o *observeState
	rec := &sendRecord{path: 0, size: 1137}
	b.ReportAllocs()
	for b.Loop() {
		if o != nil {
			o.onSend(rec)
			o.sample(now, blockUnblocked)
		}
	}
}

// BenchmarkObserveAccountingOn measures onSend plus sample per packet.
func BenchmarkObserveAccountingOn(b *testing.B) {
	now := testTime()
	o := newObserveState(now, blockUnblocked)
	rec := &sendRecord{path: 0, size: 1137}
	b.ReportAllocs()
	n := 0
	for b.Loop() {
		o.onSend(rec)
		o.sample(now.Add(time.Duration(n)), blockUnblocked)
		n++
	}
}

// BenchmarkObserveTransferOff/On run a full loopback transfer through the
// fake clock with observation disabled/enabled on both sessions; the
// difference is the end-to-end overhead of the snapshot path.
func BenchmarkObserveTransferOff(b *testing.B) { benchmarkObserveTransfer(b, false) }
func BenchmarkObserveTransferOn(b *testing.B)  { benchmarkObserveTransfer(b, true) }

func benchmarkObserveTransfer(b *testing.B, observe bool) {
	clock := link.NewManualClock(testTime())
	a, peer := link.NewMockPair(clock, 0)
	e := &testEnv{
		clock:  clock,
		pair:   a.Pair(),
		a:      a,
		b:      peer,
		client: New(true, a, clock).(*session),
		server: New(false, peer, clock).(*session),
	}
	defer func() {
		e.client.Close()
		e.server.Close()
	}()
	if observe {
		require.NoError(b, e.client.SetObserve(true))
		require.NoError(b, e.server.SetObserve(true))
	}

	// Inline of testEnv.openPair for *testing.B.
	type acc struct {
		st  contract.Stream
		err error
	}
	accCh := make(chan acc, 1)
	go func() {
		st, err := e.server.AcceptStream(context.Background())
		accCh <- acc{st, err}
	}()
	cs, err := e.client.OpenStream(context.Background())
	require.NoError(b, err)
	var a2 acc
	select {
	case a2 = <-accCh:
	case <-time.After(5 * time.Second):
		b.Fatal("accept did not complete")
	}
	require.NoError(b, a2.err)
	ss := a2.st

	payload := pattern(1137 * 64)
	var rd atomic.Int64
	readDone := make(chan struct{})
	go func() {
		// Read until the stream is closed after the timed loop: b.N grows
		// across b.Loop runs, so a fixed byte budget would let the reader
		// exit early and stall the transfer on a full receive window.
		buf := make([]byte, 8192)
		var got int64
		for {
			n, err := ss.Read(buf)
			if n > 0 {
				got += int64(n)
				rd.Store(got)
			}
			if err != nil {
				break
			}
		}
		close(readDone)
	}()

	b.SetBytes(int64(len(payload)))
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		if _, err := cs.Write(payload); err != nil {
			b.Fatal(err)
		}
		for j := 0; ; j++ {
			st := e.client.Stats()
			if st.Inflight == 0 && st.TxQ == 0 && st.SendRecords == 0 {
				break
			}
			if j > 200000 {
				srv := e.server.Stats()
				b.Fatalf("transfer stalled: inflight=%d inflightBytes=%d txq=%d sendRecords=%d ackQueue=%d read=%d srvRecv=%d srvTxq=%d",
					st.Inflight, st.InflightBytes, st.TxQ, st.SendRecords, st.ACKQueue,
					rd.Load(), srv.ConnRecvBytes, srv.TxQ)
			}
			e.pair.Advance(time.Millisecond)
			yield(20)
		}
	}
	b.StopTimer()
	// Closing the server-side stream unblocks the reader's Read with an
	// error (Stream embeds net.Conn).
	require.NoError(b, ss.Close())
	select {
	case <-readDone:
	case <-time.After(10 * time.Second):
		b.Fatal("reader did not finish")
	}
}
