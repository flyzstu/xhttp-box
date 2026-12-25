//go:build with_udpx

package session

import (
	"time"

	quiccongestion "github.com/sagernet/quic-go/congestion"
	"github.com/sagernet/quic-go/monotime"
	"github.com/sagernet/sing-box/protocol/udpx/internal/contract"
	meta2 "github.com/sagernet/sing-quic/congestion_meta2"
)

// bbrQuicheSender is the subset of the sing-quic congestion_meta2 BBR sender
// used through the contract seam. The concrete sender type is unexported, so
// the adapter keeps it behind an interface that exposes its native controls.
type bbrQuicheSender interface {
	quiccongestion.CongestionControlEx
	PacingRate() meta2.Bandwidth
}

// quicheRTTStats adapts UDPX path RTT observations to the RTTStatsProvider
// expected by the QUICHE-derived sender.
type quicheRTTStats struct {
	minRTT, latestRTT    time.Duration
	smoothedRTT, meanDev time.Duration
	maxAckDelay          time.Duration
	initialized          bool
}

func (s *quicheRTTStats) MinRTT() time.Duration    { return s.minRTT }
func (s *quicheRTTStats) LatestRTT() time.Duration { return s.latestRTT }
func (s *quicheRTTStats) SmoothedRTT() time.Duration {
	return s.smoothedRTT
}
func (s *quicheRTTStats) MeanDeviation() time.Duration { return s.meanDev }
func (s *quicheRTTStats) MaxAckDelay() time.Duration   { return s.maxAckDelay }
func (s *quicheRTTStats) PTO(includeMaxAckDelay bool) time.Duration {
	d := s.smoothedRTT + max(4*s.meanDev, 10*time.Millisecond)
	if includeMaxAckDelay {
		d += s.maxAckDelay
	}
	return d
}
func (s *quicheRTTStats) UpdateRTT(sendDelta, _ time.Duration) {
	if sendDelta <= 0 {
		return
	}
	s.latestRTT = sendDelta
	if s.minRTT == 0 || sendDelta < s.minRTT {
		s.minRTT = sendDelta
	}
	if !s.initialized {
		s.smoothedRTT = sendDelta
		s.meanDev = sendDelta / 2
		s.initialized = true
		return
	}
	diff := s.smoothedRTT - sendDelta
	if diff < 0 {
		diff = -diff
	}
	s.meanDev = (3*s.meanDev + diff) / 4
	s.smoothedRTT = (7*s.smoothedRTT + sendDelta) / 8
}
func (s *quicheRTTStats) SetMaxAckDelay(mad time.Duration) { s.maxAckDelay = mad }
func (s *quicheRTTStats) SetInitialRTT(t time.Duration) {
	if t <= 0 {
		return
	}
	s.minRTT = t
	s.latestRTT = t
	s.smoothedRTT = t
	s.meanDev = t / 2
	s.initialized = true
}

type bbrQuichePacket struct {
	pn        uint64
	senderPN  uint64 // dense per-path sequence handed to the BBR sender
	size      int
	control   bool
	sent      monotime.Time
	heapIndex int
}

type bbrQuicheHeapEntry struct {
	senderPN uint64
	pn       uint64
}

// bbrQuiche adapts the QUICHE-derived BBR from sing-quic congestion_meta2 to
// the UDPX per-path congestion control contract. It is not the official C++
// QUICHE library; it is the existing Go port already present in go.mod.
//
// All accounting is path-local. Control frames pass through the pacer and
// congestion window but their acknowledgments are neutered in the bandwidth
// sampler so they cannot become bandwidth samples or shrink the window.
// batchCongestionControl is an optional fast path for congestion controllers
// (such as bbrQuiche) that benefit from receiving all acked and lost packets
// from a single ACK/loss processing cycle in one batched congestion event,
// matching QUIC / RFC 9002 semantics and avoiding per-packet slice allocations.
type batchCongestionControl interface {
	OnBatchFeedback(now time.Time, rttSample, srtt time.Duration, acked, lost []contract.Feedback)
}

type bbrQuiche struct {
	sender   bbrQuicheSender
	rtt      quicheRTTStats
	origin   time.Time
	epoch    monotime.Time
	lastSent monotime.Time

	inflight        int // bytes in flight on this path (data + control)
	dataInflight    int // bytes in flight reported to the BBR sender
	controlInflight int
	packets         map[uint64]bbrQuichePacket
	// heap orders the outstanding packets by dense per-path senderPN, so
	// least-unacked lookup is O(1) instead of scanning every inflight packet
	// on each ACK/Loss. Every packet lives in both structures while in flight;
	// settle removes it from both, keeping memory bounded by the window.
	// External UDPX PNs are global and sparse across paths; handing them
	// directly to the BBR sender would make its gap-filling packet queue
	// allocate one slot per skipped global PN. A dense per-path sequence
	// keeps that queue bounded while the map/feedback still use the external PN.
	// Storing entries (not pointers) avoids one allocation per sent packet; the
	// map value carries the heap index.
	heap []bbrQuicheHeapEntry

	// Reusable scratch buffers to keep OnAck/OnLoss/OnBatchFeedback zero-alloc.
	ackBuf     []quiccongestion.AckedPacketInfo
	lossBuf    []quiccongestion.LostPacketInfo
	singleAck  [1]quiccongestion.AckedPacketInfo
	singleLoss [1]quiccongestion.LostPacketInfo

	lastActivity time.Time
	idleMarked   bool
	nextSenderPN uint64
}

const bbrQuicheIdleThreshold = time.Second

func newBBRQuiche() *bbrQuiche {
	a := &bbrQuiche{
		sender:  meta2.NewBbrSenderWithProfile(datagramBudget, meta2.ProfileStandard),
		packets: make(map[uint64]bbrQuichePacket),
	}
	a.rtt.SetInitialRTT(initialSRTT)
	a.sender.SetRTTStatsProvider(&a.rtt)
	return a
}

var (
	_ contract.CongestionControl = (*bbrQuiche)(nil)
	_ batchCongestionControl     = (*bbrQuiche)(nil)
)

// mono maps a contract clock reading onto a monotonic timeline aligned with
// the sender. The origin is taken from the first observed event so manual
// clocks in tests are never mixed with the wall clock used inside sing-quic.
func (a *bbrQuiche) mono(t time.Time) monotime.Time {
	if a.origin.IsZero() {
		a.origin = t
		a.epoch = monotime.Now()
	}
	return a.epoch.Add(t.Sub(a.origin))
}

func (a *bbrQuiche) WindowBytes() int {
	return int(a.sender.GetCongestionWindow())
}

func (a *bbrQuiche) RateBytesPerSecond() (uint64, bool) {
	rate := a.sender.PacingRate()
	if rate == 0 {
		return 0, false
	}
	return uint64(rate) / uint64(meta2.BytesPerSecond), true
}

func (a *bbrQuiche) Allow(now time.Time, size, _ int) (bool, time.Duration) {
	if a.inflight == 0 && !a.lastActivity.IsZero() && now.Sub(a.lastActivity) >= bbrQuicheIdleThreshold && !a.idleMarked {
		// Mirror the QUIC app-limited signal after an idle period so the next
		// quiescence exit does not immediately collapse into PROBE_RTT.
		a.sender.OnAppLimited(quiccongestion.ByteCount(a.dataInflight))
		a.idleMarked = true
	}
	if a.inflight+size > a.WindowBytes() {
		return false, 0
	}
	nowMono := a.mono(now)
	if !a.sender.HasPacingBudget(nowMono) {
		until := a.sender.TimeUntilSend(quiccongestion.ByteCount(a.dataInflight))
		wait := until.Sub(nowMono)
		if wait <= 0 {
			// A pacing refusal must always return a positive wait, otherwise
			// the session treats it as a congestion-window stall and waits
			// for feedback that may not exist.
			wait = time.Microsecond
		}
		return false, wait
	}
	return true, 0
}

func (a *bbrQuiche) OnSent(p contract.Sent) {
	if p.PN == 0 || p.Size <= 0 {
		return
	}
	if _, duplicate := a.packets[p.PN]; duplicate {
		return
	}
	sent := a.mono(p.At)
	if sent < a.lastSent {
		sent = a.lastSent
	}
	a.lastSent = sent
	a.nextSenderPN++
	senderPN := a.nextSenderPN
	// Pass the data-only in-flight before this packet; the sender stores its
	// own state and adds this packet when it later processes feedback.
	a.sender.OnPacketSent(sent, quiccongestion.ByteCount(a.dataInflight),
		quiccongestion.PacketNumber(senderPN), quiccongestion.ByteCount(p.Size), true)
	a.inflight += p.Size
	if p.Control {
		a.controlInflight += p.Size
	} else {
		a.dataInflight += p.Size
	}
	a.packets[p.PN] = bbrQuichePacket{pn: p.PN, senderPN: senderPN, size: p.Size, control: p.Control, sent: sent, heapIndex: len(a.heap)}
	a.heapPush(bbrQuicheHeapEntry{senderPN: senderPN, pn: p.PN})
	a.lastActivity = p.At
	a.idleMarked = false
}

func (a *bbrQuiche) heapPush(e bbrQuicheHeapEntry) {
	a.heap = append(a.heap, e)
	a.heapSiftUp(len(a.heap) - 1)
}

func (a *bbrQuiche) heapSiftUp(i int) {
	for i > 0 {
		parent := (i - 1) / 2
		if a.heap[parent].senderPN <= a.heap[i].senderPN {
			return
		}
		a.heapSwap(parent, i)
		i = parent
	}
}

func (a *bbrQuiche) heapSiftDown(i int) {
	n := len(a.heap)
	for {
		left := 2*i + 1
		if left >= n {
			return
		}
		smallest := left
		if right := left + 1; right < n && a.heap[right].senderPN < a.heap[left].senderPN {
			smallest = right
		}
		if a.heap[i].senderPN <= a.heap[smallest].senderPN {
			return
		}
		a.heapSwap(i, smallest)
		i = smallest
	}
}

func (a *bbrQuiche) heapSwap(i, j int) {
	ei, ej := a.heap[i], a.heap[j]
	a.heap[i], a.heap[j] = ej, ei
	vi := a.packets[ei.pn]
	vi.heapIndex = j
	a.packets[ei.pn] = vi
	vj := a.packets[ej.pn]
	vj.heapIndex = i
	a.packets[ej.pn] = vj
}

func (a *bbrQuiche) heapRemove(pn uint64) {
	entry, ok := a.packets[pn]
	if !ok {
		return
	}
	i := entry.heapIndex
	last := len(a.heap) - 1
	if i != last {
		moved := a.heap[last]
		a.heap[i] = moved
		movedEntry := a.packets[moved.pn]
		movedEntry.heapIndex = i
		a.packets[moved.pn] = movedEntry
		if i > 0 && moved.senderPN < a.heap[(i-1)/2].senderPN {
			a.heapSiftUp(i)
		} else {
			a.heapSiftDown(i)
		}
	}
	a.heap = a.heap[:last]
	if last == 0 {
		a.heap = nil
	}
}

func (a *bbrQuiche) settle(pn uint64) (bbrQuichePacket, bool) {
	p, ok := a.packets[pn]
	if !ok {
		return bbrQuichePacket{}, false
	}
	a.heapRemove(pn)
	delete(a.packets, pn)
	a.inflight -= p.size
	if a.inflight < 0 {
		a.inflight = 0
	}
	if p.control {
		a.controlInflight -= p.size
		if a.controlInflight < 0 {
			a.controlInflight = 0
		}
	} else {
		a.dataInflight -= p.size
		if a.dataInflight < 0 {
			a.dataInflight = 0
		}
	}
	return p, true
}

// notifyLeastUnacked ends a congestion event the way quiche does, removing
// obsolete sampler states below the smallest outstanding sender packet number.
// The min-heap keeps this O(1) per feedback event; when nothing is in flight
// the historical maxSent+1 sentinel clears the sampler.
func (a *bbrQuiche) notifyLeastUnacked() {
	least := a.nextSenderPN + 1
	if len(a.heap) > 0 {
		least = a.heap[0].senderPN
	}
	if least == 0 {
		least = 1
	}
	a.sender.OnPacketsLost(quiccongestion.PacketNumber(least))
}

func (a *bbrQuiche) updateRTT(f contract.Feedback) {
	if f.RTT > 0 {
		a.rtt.UpdateRTT(f.RTT, 0)
	}
	if f.SRTT > 0 && a.rtt.smoothedRTT == 0 {
		a.rtt.smoothedRTT = f.SRTT
	}
}

func (a *bbrQuiche) OnAck(f contract.Feedback) {
	p, ok := a.settle(f.Packet.PN)
	if !ok {
		return
	}
	a.lastActivity = f.Now
	a.updateRTT(f)
	if p.control {
		// Control frames consume pacing budget and window, but must not
		// produce bandwidth samples or cut the window.
		a.sender.OnPacketNeutered(quiccongestion.PacketNumber(p.senderPN))
		a.notifyLeastUnacked()
		return
	}
	now := a.mono(f.Now)
	if now < p.sent {
		now = p.sent
	}
	prior := quiccongestion.ByteCount(a.dataInflight + p.size)
	a.singleAck[0] = quiccongestion.AckedPacketInfo{
		PacketNumber: quiccongestion.PacketNumber(p.senderPN),
		BytesAcked:   quiccongestion.ByteCount(p.size),
		ReceivedTime: now,
		SentTime:     p.sent,
	}
	a.sender.OnCongestionEventEx(prior, now, a.singleAck[:], nil)
	a.notifyLeastUnacked()
}

func (a *bbrQuiche) OnLoss(f contract.Feedback) {
	p, ok := a.settle(f.Packet.PN)
	if !ok {
		return
	}
	a.lastActivity = f.Now
	if f.SRTT > 0 && a.rtt.smoothedRTT == 0 {
		a.rtt.smoothedRTT = f.SRTT
	}
	if p.control || f.Control {
		a.sender.OnPacketNeutered(quiccongestion.PacketNumber(p.senderPN))
		a.notifyLeastUnacked()
		return
	}
	now := a.mono(f.Now)
	if now < p.sent {
		now = p.sent
	}
	prior := quiccongestion.ByteCount(a.dataInflight + p.size)
	a.singleLoss[0] = quiccongestion.LostPacketInfo{
		PacketNumber: quiccongestion.PacketNumber(p.senderPN),
		BytesLost:    quiccongestion.ByteCount(p.size),
	}
	a.sender.OnCongestionEventEx(prior, now, nil, a.singleLoss[:])
	a.notifyLeastUnacked()
}

func (a *bbrQuiche) OnBatchFeedback(now time.Time, rttSample, srtt time.Duration, acked, lost []contract.Feedback) {
	if len(acked) == 0 && len(lost) == 0 {
		return
	}
	a.lastActivity = now
	if rttSample > 0 {
		a.rtt.UpdateRTT(rttSample, 0)
	}
	if srtt > 0 && a.rtt.smoothedRTT == 0 {
		a.rtt.smoothedRTT = srtt
	}
	prior := quiccongestion.ByteCount(a.dataInflight)
	nowMono := a.mono(now)
	a.ackBuf = a.ackBuf[:0]
	a.lossBuf = a.lossBuf[:0]
	settledAny := false

	for i := range acked {
		p, ok := a.settle(acked[i].Packet.PN)
		if !ok {
			continue
		}
		settledAny = true
		if p.control {
			a.sender.OnPacketNeutered(quiccongestion.PacketNumber(p.senderPN))
			continue
		}
		eventNow := nowMono
		if eventNow < p.sent {
			eventNow = p.sent
		}
		a.ackBuf = append(a.ackBuf, quiccongestion.AckedPacketInfo{
			PacketNumber: quiccongestion.PacketNumber(p.senderPN),
			BytesAcked:   quiccongestion.ByteCount(p.size),
			ReceivedTime: eventNow,
			SentTime:     p.sent,
		})
	}
	for i := range lost {
		p, ok := a.settle(lost[i].Packet.PN)
		if !ok {
			continue
		}
		settledAny = true
		if p.control || lost[i].Control {
			a.sender.OnPacketNeutered(quiccongestion.PacketNumber(p.senderPN))
			continue
		}
		a.lossBuf = append(a.lossBuf, quiccongestion.LostPacketInfo{
			PacketNumber: quiccongestion.PacketNumber(p.senderPN),
			BytesLost:    quiccongestion.ByteCount(p.size),
		})
	}
	if !settledAny {
		return
	}
	if len(a.ackBuf) > 0 || len(a.lossBuf) > 0 {
		a.sender.OnCongestionEventEx(prior, nowMono, a.ackBuf, a.lossBuf)
	}
	a.notifyLeastUnacked()
}
