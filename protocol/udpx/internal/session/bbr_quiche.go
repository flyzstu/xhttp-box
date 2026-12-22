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
	size    int
	control bool
	sent    monotime.Time
}

// bbrQuiche adapts the QUICHE-derived BBR from sing-quic congestion_meta2 to
// the UDPX per-path congestion control contract. It is not the official C++
// QUICHE library; it is the existing Go port already present in go.mod.
//
// All accounting is path-local. Control frames pass through the pacer and
// congestion window but their acknowledgments are neutered in the bandwidth
// sampler so they cannot become bandwidth samples or shrink the window.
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

	lastActivity time.Time
	idleMarked   bool
	maxSentPN    uint64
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

var _ contract.CongestionControl = (*bbrQuiche)(nil)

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
	if p.PN > a.maxSentPN {
		a.maxSentPN = p.PN
	}
	// Pass the data-only in-flight before this packet; the sender stores its
	// own state and adds this packet when it later processes feedback.
	a.sender.OnPacketSent(sent, quiccongestion.ByteCount(a.dataInflight),
		quiccongestion.PacketNumber(p.PN), quiccongestion.ByteCount(p.Size), true)
	a.inflight += p.Size
	if p.Control {
		a.controlInflight += p.Size
	} else {
		a.dataInflight += p.Size
	}
	a.packets[p.PN] = bbrQuichePacket{size: p.Size, control: p.Control, sent: sent}
	a.lastActivity = p.At
	a.idleMarked = false
}

func (a *bbrQuiche) settle(pn uint64) (bbrQuichePacket, bool) {
	p, ok := a.packets[pn]
	if !ok {
		return bbrQuichePacket{}, false
	}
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
// obsolete sampler states below the smallest outstanding packet number.
func (a *bbrQuiche) notifyLeastUnacked() {
	least := a.maxSentPN + 1
	for pn := range a.packets {
		if pn < least {
			least = pn
		}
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
		a.sender.OnPacketNeutered(quiccongestion.PacketNumber(f.Packet.PN))
		a.notifyLeastUnacked()
		return
	}
	now := a.mono(f.Now)
	if now < p.sent {
		now = p.sent
	}
	prior := quiccongestion.ByteCount(a.dataInflight + p.size)
	a.sender.OnCongestionEventEx(prior, now, []quiccongestion.AckedPacketInfo{{
		PacketNumber: quiccongestion.PacketNumber(f.Packet.PN),
		BytesAcked:   quiccongestion.ByteCount(p.size),
		ReceivedTime: now,
		SentTime:     p.sent,
	}}, nil)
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
	if p.control {
		a.sender.OnPacketNeutered(quiccongestion.PacketNumber(f.Packet.PN))
		a.notifyLeastUnacked()
		return
	}
	now := a.mono(f.Now)
	if now < p.sent {
		now = p.sent
	}
	prior := quiccongestion.ByteCount(a.dataInflight + p.size)
	a.sender.OnCongestionEventEx(prior, now, nil, []quiccongestion.LostPacketInfo{{
		PacketNumber: quiccongestion.PacketNumber(f.Packet.PN),
		BytesLost:    quiccongestion.ByteCount(p.size),
	}})
	a.notifyLeastUnacked()
}
