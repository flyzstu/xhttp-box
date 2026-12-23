//go:build with_udpx

package session

import (
	"context"
	"encoding/json"
	"io"
	"reflect"
	"time"

	"github.com/sagernet/sing-box/protocol/udpx/internal/wire"
)

// Optional loop-owned observation for the phase-1 observability checklist.
// It defaults to off, is toggled and read through the event loop like
// Stats, and never changes scheduling, packet numbers or timers: the
// scheduler only reports why a pass dispatched nothing. Snapshots carry
// aggregate counters and configuration names only — never stream ids,
// addresses, keys or payload bytes.

// blockCause is the mutually exclusive primary reason one scheduler pass
// dispatched no packet. Attribution samples at pass boundaries: the
// elapsed interval is charged to the cause that held when the interval
// started (an approximation: a cause change inside the interval is charged
// to its start cause).
type blockCause uint8

const (
	// blockUnblocked: the pass dispatched work, or the loop is closing;
	// time is not counted as blocked.
	blockUnblocked blockCause = iota
	blockNoData
	blockNoPath
	blockCredit
	blockCwnd
	blockPacing
	blockWriter
	blockCauseCount
)

var blockCauseNames = [blockCauseCount]string{
	"unblocked", "no_data", "no_path", "stream_credit", "cwnd", "pacing", "writer",
}

func (c blockCause) String() string {
	if c < blockCauseCount {
		return blockCauseNames[c]
	}
	return "unknown"
}

// ObserveSend holds cumulative send counters since observation was enabled.
type ObserveSend struct {
	OriginalSends uint64
	OriginalBytes uint64
	RetransSends  uint64
	RetransBytes  uint64
	ParitySends   uint64
	ParityBytes   uint64
	FastLosses    uint64
}

// ObservePath is one path's cumulative send counters and its current
// migration generation.
type ObservePath struct {
	Path          uint16
	Generation    uint64
	OriginalSends uint64
	OriginalBytes uint64
	RetransSends  uint64
	RetransBytes  uint64
	ParitySends   uint64
	ParityBytes   uint64
	FastLosses    uint64
}

// ObserveBlocked is one blocked-time cause and its accumulated duration.
type ObserveBlocked struct {
	Cause    string
	Duration time.Duration
}

// ObserveQualityTotals exposes the quality tracker's cumulative counters.
// All zero unless quality accounting is enabled alongside observation.
type ObserveQualityTotals struct {
	Samples         uint64
	Timeouts        uint64
	Delivered       uint64
	RetransmitBytes uint64
}

// ObserveConfig is the non-sensitive configuration summary shipped with
// every snapshot and JSONL record.
type ObserveConfig struct {
	PathStrategy string `json:"path_strategy,omitempty"`
	FECPolicy    string `json:"fec_policy"`
	FECTier      string `json:"fec_tier"`
}

// ObserveSnapshot is an immutable view of the phase-1 checklist counters:
// unique delivery and loss events (Quality/QualityTotals, when quality is
// enabled), original/retransmit/parity sends and fast losses (Send/Paths),
// window, inflight and recovery (Stats), pacing (Quality.Wait plus the
// pacing blocked bucket), FEC tier and blocked causes (Config/Blocked).
//
// Not directly measurable here: receiver-side application goodput
// (ConnRecvBytes is the connection-wide unconsumed-buffer gauge: it peaks
// while payload sits buffered and drains as the app reads, so only its
// in-interval peak is observable — neither cumulative receipt nor app
// consumption), traffic amplification (needs outer-IP captures at both
// ends), process-level CPU/RSS/goroutine/FD, and peer-side FEC repair
// benefit — those need capture or process tooling, not in-process
// counters.
type ObserveSnapshot struct {
	At            time.Time
	Enabled       bool
	Stats         Stats
	Quality       *QualityReport
	QualityTotals ObserveQualityTotals
	Send          ObserveSend
	Paths         []ObservePath
	Blocked       []ObserveBlocked
	Config        ObserveConfig
}

type observePathCount struct {
	originalSends uint64
	originalBytes uint64
	retransSends  uint64
	retransBytes  uint64
	paritySends   uint64
	parityBytes   uint64
	fastLosses    uint64
}

// observeState is loop-owned: every field is written and read only inside
// run(), so no atomics are needed. A nil *observeState means disabled.
type observeState struct {
	lastAt    time.Time
	prevCause blockCause
	blocked   [blockCauseCount]time.Duration
	send      ObserveSend
	paths     [8]observePathCount
}

func newObserveState(now time.Time, cause blockCause) *observeState {
	return &observeState{lastAt: now, prevCause: cause}
}

// sample closes the interval [lastAt, now) into prevCause and records the
// cause that holds from now on. It is called once per scheduler pass.
func (o *observeState) sample(now time.Time, cause blockCause) {
	if !o.lastAt.IsZero() && now.After(o.lastAt) {
		o.blocked[o.prevCause] += now.Sub(o.lastAt)
	}
	o.prevCause = cause
	o.lastAt = now
}

// flush charges the pending interval without changing the prevailing
// cause; it is idempotent while the clock stands still.
func (o *observeState) flush(now time.Time) { o.sample(now, o.prevCause) }

// onSend classifies one successful CC-tracked write. It mirrors
// quality.onSend but keeps cumulative per-path counters for JSONL deltas
// (the quality report only keeps a sliding window per path).
func (o *observeState) onSend(rec *sendRecord) {
	var p *observePathCount
	if int(rec.path) < len(o.paths) {
		p = &o.paths[rec.path]
	}
	switch {
	case rec.retrans:
		o.send.RetransSends++
		o.send.RetransBytes += uint64(rec.size)
		if p != nil {
			p.retransSends++
			p.retransBytes += uint64(rec.size)
		}
	case rec.fecParity:
		o.send.ParitySends++
		o.send.ParityBytes += uint64(rec.size)
		if p != nil {
			p.paritySends++
			p.parityBytes += uint64(rec.size)
		}
	default:
		o.send.OriginalSends++
		o.send.OriginalBytes += uint64(rec.size)
		if p != nil {
			p.originalSends++
			p.originalBytes += uint64(rec.size)
		}
	}
}

// onFastLoss counts a packet settled by loss detection before its path
// RTO (the three-later-ACK trigger). RTO timeouts stay in quality.Timeouts.
func (o *observeState) onFastLoss(path uint16) {
	o.send.FastLosses++
	if int(path) < len(o.paths) {
		o.paths[path].fastLosses++
	}
}

// SetObserve toggles the optional snapshot counters. It runs through the
// event loop (M1 and M2 sessions alike), defaults to off, discards the
// counters on disable so a later enable starts clean, and does not alter
// scheduling, packet numbers or timers.
func (s *session) SetObserve(enabled bool) error {
	req := &request{
		kind: reqObserveSet,
		change: func() error {
			if enabled {
				if s.observe == nil {
					s.observe = newObserveState(s.clock.Now(), s.blockCauseAt())
				}
				return nil
			}
			s.observe = nil
			return nil
		},
		reply: make(chan any, 1),
	}
	if err := s.submit(context.Background(), req); err != nil {
		return err
	}
	select {
	case <-s.done:
		return s.closeErr
	case v := <-req.reply:
		err, _ := v.(error)
		return err
	}
}

// Observe returns the snapshot; safe to call from outside the loop, like
// Stats. After the loop has exited the pending blocked-time interval is
// left unflushed so the shutdown gap is never charged to a cause.
func (s *session) Observe() ObserveSnapshot {
	req := &request{kind: reqObserve, reply: make(chan any, 1)}
	select {
	case s.reqQ <- req:
		select {
		case v := <-req.reply:
			return v.(ObserveSnapshot)
		case <-s.done:
			return s.composeObserve(false)
		}
	case <-s.done:
		return s.composeObserve(false)
	}
}

// composeObserve assembles the snapshot inside the loop (or, after loop
// exit, on dead but stable state).
func (s *session) composeObserve(doFlush bool) ObserveSnapshot {
	now := s.clock.Now()
	out := ObserveSnapshot{At: now, Config: s.observeConfig(), Stats: s.snapshotStats()}
	o := s.observe
	if o == nil {
		return out
	}
	out.Enabled = true
	if doFlush {
		o.flush(now)
	}
	out.Send = o.send
	for c := blockCause(0); c < blockCauseCount; c++ {
		out.Blocked = append(out.Blocked, ObserveBlocked{Cause: c.String(), Duration: o.blocked[c]})
	}
	for i := range o.paths {
		p := &o.paths[i]
		if p.originalSends|p.retransSends|p.paritySends|p.fastLosses|
			p.originalBytes|p.retransBytes|p.parityBytes == 0 {
			continue
		}
		op := ObservePath{
			Path:          uint16(i),
			OriginalSends: p.originalSends,
			OriginalBytes: p.originalBytes,
			RetransSends:  p.retransSends,
			RetransBytes:  p.retransBytes,
			ParitySends:   p.paritySends,
			ParityBytes:   p.parityBytes,
			FastLosses:    p.fastLosses,
		}
		if s.m2 != nil {
			if r := s.m2.routes[uint16(i)]; r != nil {
				op.Generation = r.generation
			}
		}
		out.Paths = append(out.Paths, op)
	}
	if s.quality != nil {
		rep := s.quality.report(now)
		out.Quality = &rep
		out.QualityTotals = ObserveQualityTotals{
			Samples:         s.quality.totalSamples,
			Timeouts:        s.quality.totalTimeouts,
			Delivered:       s.quality.totalDelivered,
			RetransmitBytes: s.quality.totalRetransBytes,
		}
	}
	return out
}

func (s *session) observeConfig() ObserveConfig {
	cfg := ObserveConfig{FECPolicy: "fixed", FECTier: s.fecTier().String()}
	if s.fecPolicy == fecPolicyAuto {
		cfg.FECPolicy = "auto"
	}
	if s.m2 != nil {
		if s.m2.strategy == strategyAdaptive {
			cfg.PathStrategy = "adaptive"
		} else {
			cfg.PathStrategy = "round_robin"
		}
	}
	return cfg
}

// blockCauseAt reports the mutually exclusive primary reason no packet can
// leave right now. It only reads loop-owned state; precedence is writer >
// closing > stream credit / no data > no path > pacing > congestion
// window. Probe size for the pacing check is one shard, an approximation
// of the real frame size.
func (s *session) blockCauseAt() blockCause {
	if s.closed || s.shutdownDone {
		return blockUnblocked
	}
	if s.writeBusy() {
		return blockWriter
	}
	now := s.clock.Now()
	if !s.hasSendableWork(now) {
		if s.hasCreditBlockedWork() {
			return blockCredit
		}
		return blockNoData
	}
	if s.m2 != nil && len(s.m2.active) > 0 {
		available := false
		for _, p := range s.m2.active {
			if routeAvailable(p, now) {
				available = true
				break
			}
		}
		if !available {
			return blockNoPath
		}
	}
	if s.pacingWaitAt(now, wire.ShardSize) > 0 {
		return blockPacing
	}
	return blockCwnd
}

// hasCreditBlockedWork reports whether a scheduled stream holds data the
// peer's credit does not yet allow.
func (s *session) hasCreditBlockedWork() bool {
	for _, st := range s.roundRobin {
		for _, o := range st.sendOps {
			if o.done || o.queued {
				continue
			}
			if !st.fitsCredit(o) {
				return true
			}
		}
	}
	return false
}

func (t fecTier) String() string {
	switch t {
	case fecTier8x1:
		return "8x1"
	case fecTier6x2:
		return "6x2"
	default:
		return "off"
	}
}

// ObserveJSONLCounters are the counters a JSONL record carries; zero
// fields are omitted. Session-level Stats fields are cumulative for the
// session lifetime (the first record's delta covers everything observed
// before it), while send/quality/blocked fields are cumulative since
// observation was enabled.
type ObserveJSONLCounters struct {
	OriginalSends  uint64 `json:"original_sends,omitempty"`
	OriginalBytes  uint64 `json:"original_bytes,omitempty"`
	RetransSends   uint64 `json:"retrans_sends,omitempty"`
	RetransBytes   uint64 `json:"retrans_bytes,omitempty"`
	ParitySends    uint64 `json:"parity_sends,omitempty"`
	ParityBytes    uint64 `json:"parity_bytes,omitempty"`
	FastLosses     uint64 `json:"fast_losses,omitempty"`

	ACKsSent      uint64 `json:"acks_sent,omitempty"`
	RetransmitOps uint64 `json:"retransmit_ops,omitempty"`
	DatagramsSent uint64 `json:"datagrams_sent,omitempty"`
	PingsSent     uint64 `json:"pings_sent,omitempty"`
	EarlyACKs     uint64 `json:"early_acks,omitempty"`

	DeliveredBytes         uint64 `json:"delivered_bytes,omitempty"`
	Timeouts               uint64 `json:"timeouts,omitempty"`
	Samples                uint64 `json:"samples,omitempty"`
	QualityRetransmitBytes uint64 `json:"quality_retransmit_bytes,omitempty"`

	ConnRecvBytes     uint64 `json:"conn_recv_bytes,omitempty"`
	DuplicateFrames   uint64 `json:"duplicate_frames,omitempty"`
	DroppedFrames     uint64 `json:"dropped_frames,omitempty"`
	Recovered         uint64 `json:"recovered,omitempty"`
	DatagramsReceived uint64 `json:"datagrams_received,omitempty"`

	Blocked map[string]time.Duration `json:"blocked,omitempty"`
}

func (c ObserveJSONLCounters) empty() bool {
	return reflect.DeepEqual(c, ObserveJSONLCounters{})
}

// ObserveJSONLGauges are point-in-time values; they carry no delta.
type ObserveJSONLGauges struct {
	Cwnd          int `json:"cwnd,omitempty"`
	Inflight      int `json:"inflight,omitempty"`
	InflightBytes int `json:"inflight_bytes,omitempty"`
}

// ObserveJSONLRecord is one JSONL line. Direction is "send" or "recv";
// per-path send records carry path and generation, the session-level send
// and receive records omit them.
type ObserveJSONLRecord struct {
	At         time.Time            `json:"at"`
	Direction  string               `json:"direction"`
	Path       *uint16              `json:"path,omitempty"`
	Generation *uint64              `json:"generation,omitempty"`
	Delta      *ObserveJSONLCounters `json:"delta,omitempty"`
	Cumulative ObserveJSONLCounters `json:"cumulative"`
	Gauges     *ObserveJSONLGauges  `json:"gauges,omitempty"`
	Config     ObserveConfig        `json:"config"`
}

// ObserveJSONLWriter emits one JSON line per record with a non-empty delta
// on each snapshot, computing per-interval increments against the previous
// snapshot. The first snapshot's delta covers [enable, snapshot]. It is a
// test tool: it is never wired into production configuration.
type ObserveJSONLWriter struct {
	W    io.Writer
	prev ObserveSnapshot
}

// Write emits the records for one snapshot: per-path send deltas, one
// session-level send record (gauges, quality totals, blocked-time deltas)
// and one receive record.
func (w *ObserveJSONLWriter) Write(cur ObserveSnapshot) error {
	if !cur.Enabled {
		return nil
	}
	enc := json.NewEncoder(w.W)
	for i := range cur.Paths {
		p := cur.Paths[i]
		prev := w.prevPath(p.Path)
		d := ObserveJSONLCounters{
			OriginalSends: deltaU64(prev.OriginalSends, p.OriginalSends),
			OriginalBytes: deltaU64(prev.OriginalBytes, p.OriginalBytes),
			RetransSends:  deltaU64(prev.RetransSends, p.RetransSends),
			RetransBytes:  deltaU64(prev.RetransBytes, p.RetransBytes),
			ParitySends:   deltaU64(prev.ParitySends, p.ParitySends),
			ParityBytes:   deltaU64(prev.ParityBytes, p.ParityBytes),
			FastLosses:    deltaU64(prev.FastLosses, p.FastLosses),
		}
		if d.empty() {
			continue
		}
		path, gen := p.Path, p.Generation
		if err := enc.Encode(&ObserveJSONLRecord{
			At:         cur.At,
			Direction:  "send",
			Path:       &path,
			Generation: &gen,
			Delta:      &d,
			Cumulative: pathCounters(p),
			Config:     cur.Config,
		}); err != nil {
			return err
		}
	}
	sendDelta := ObserveJSONLCounters{
		ACKsSent:                deltaU64(w.prev.Stats.ACKsSent, cur.Stats.ACKsSent),
		RetransmitOps:           deltaU64(w.prev.Stats.Retransmits, cur.Stats.Retransmits),
		DatagramsSent:           deltaU64(w.prev.Stats.DatagramsSent, cur.Stats.DatagramsSent),
		PingsSent:               deltaU64(w.prev.Stats.PingsSent, cur.Stats.PingsSent),
		EarlyACKs:               deltaU64(w.prev.Stats.EarlyACKs, cur.Stats.EarlyACKs),
		DeliveredBytes:          deltaU64(w.prev.QualityTotals.Delivered, cur.QualityTotals.Delivered),
		Timeouts:                deltaU64(w.prev.QualityTotals.Timeouts, cur.QualityTotals.Timeouts),
		Samples:                 deltaU64(w.prev.QualityTotals.Samples, cur.QualityTotals.Samples),
		QualityRetransmitBytes:  deltaU64(w.prev.QualityTotals.RetransmitBytes, cur.QualityTotals.RetransmitBytes),
		Blocked:                 blockedDelta(w.prev.Blocked, cur.Blocked),
	}
	sendCum := ObserveJSONLCounters{
		ACKsSent:                cur.Stats.ACKsSent,
		RetransmitOps:           cur.Stats.Retransmits,
		DatagramsSent:           cur.Stats.DatagramsSent,
		PingsSent:               cur.Stats.PingsSent,
		EarlyACKs:               cur.Stats.EarlyACKs,
		DeliveredBytes:          cur.QualityTotals.Delivered,
		Timeouts:                cur.QualityTotals.Timeouts,
		Samples:                 cur.QualityTotals.Samples,
		QualityRetransmitBytes:  cur.QualityTotals.RetransmitBytes,
		Blocked:                 blockedCumulative(cur.Blocked),
	}
	if !sendDelta.empty() || len(sendDelta.Blocked) > 0 {
		var delta *ObserveJSONLCounters
		if !sendDelta.empty() {
			delta = &sendDelta
		}
		if err := enc.Encode(&ObserveJSONLRecord{
			At:         cur.At,
			Direction:  "send",
			Delta:      delta,
			Cumulative: sendCum,
			Gauges: &ObserveJSONLGauges{
				Cwnd:          cur.Stats.Cwnd,
				Inflight:      cur.Stats.Inflight,
				InflightBytes: cur.Stats.InflightBytes,
			},
			Config: cur.Config,
		}); err != nil {
			return err
		}
	}
	recvDelta := ObserveJSONLCounters{
		ConnRecvBytes:     deltaU64(uint64(w.prev.Stats.ConnRecvBytes), uint64(cur.Stats.ConnRecvBytes)),
		DuplicateFrames:   deltaU64(w.prev.Stats.DuplicateFrames, cur.Stats.DuplicateFrames),
		DroppedFrames:     deltaU64(w.prev.Stats.DroppedFrames, cur.Stats.DroppedFrames),
		Recovered:         deltaU64(w.prev.Stats.Recovered, cur.Stats.Recovered),
		DatagramsReceived: deltaU64(w.prev.Stats.DatagramsReceived, cur.Stats.DatagramsReceived),
	}
	if !recvDelta.empty() {
		recvCum := ObserveJSONLCounters{
			ConnRecvBytes:     uint64(cur.Stats.ConnRecvBytes),
			DuplicateFrames:   cur.Stats.DuplicateFrames,
			DroppedFrames:     cur.Stats.DroppedFrames,
			Recovered:         cur.Stats.Recovered,
			DatagramsReceived: cur.Stats.DatagramsReceived,
		}
		if err := enc.Encode(&ObserveJSONLRecord{
			At:         cur.At,
			Direction:  "recv",
			Delta:      &recvDelta,
			Cumulative: recvCum,
			Config:     cur.Config,
		}); err != nil {
			return err
		}
	}
	w.prev = cur
	return nil
}

func (w *ObserveJSONLWriter) prevPath(id uint16) ObservePath {
	for _, p := range w.prev.Paths {
		if p.Path == id {
			return p
		}
	}
	return ObservePath{}
}

func pathCounters(p ObservePath) ObserveJSONLCounters {
	return ObserveJSONLCounters{
		OriginalSends: p.OriginalSends,
		OriginalBytes: p.OriginalBytes,
		RetransSends:  p.RetransSends,
		RetransBytes:  p.RetransBytes,
		ParitySends:   p.ParitySends,
		ParityBytes:   p.ParityBytes,
		FastLosses:    p.FastLosses,
	}
}

func deltaU64(prev, cur uint64) uint64 {
	if cur >= prev {
		return cur - prev
	}
	return cur
}

// blockedDelta charges only the growth per cause between snapshots; the
// slices are appended in blockCause order, and the name check guards
// against a future reorder.
func blockedDelta(prev, cur []ObserveBlocked) map[string]time.Duration {
	var out map[string]time.Duration
	for i, b := range cur {
		var before time.Duration
		if i < len(prev) && prev[i].Cause == b.Cause {
			before = prev[i].Duration
		}
		if d := b.Duration - before; d > 0 {
			if out == nil {
				out = make(map[string]time.Duration)
			}
			out[b.Cause] = d
		}
	}
	return out
}

func blockedCumulative(cur []ObserveBlocked) map[string]time.Duration {
	var out map[string]time.Duration
	for _, b := range cur {
		if b.Duration > 0 {
			if out == nil {
				out = make(map[string]time.Duration)
			}
			out[b.Cause] = b.Duration
		}
	}
	return out
}
