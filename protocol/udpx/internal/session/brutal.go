//go:build with_udpx

package session

import (
	"math"
	"time"

	"github.com/sagernet/sing-box/protocol/udpx/internal/contract"
	"github.com/sagernet/sing-box/protocol/udpx/internal/wire"
)

const (
	brutalWindowBytes    = 2 * 1024 * 1024 // 2 MiB fixed congestion window
	brutalMaxBurstDur    = 20 * time.Millisecond
	brutalMinBurstPkts   = 4
	brutalLossSlots      = 5    // 5-second sliding window for loss estimation
	brutalMinLossSamples = 20   // minimum ack+loss samples before compensating
	brutalMinAckRate     = 0.80 // clamp compensation to at most 1.25x target rate
)

type brutalSlot struct {
	sec   int64
	acked uint64
	lost  uint64
}

// brutal is a fixed-window, loss-compensating congestion controller (analogous
// to Hysteria Brutal). When mbps > 0, it paces outbound sends to the configured
// rate compensated by recent delivery ratio (rate / ackRate, clamped to 1.25x);
// when mbps <= 0, it sends without rate pacing while still enforcing the byte
// congestion window.
type brutal struct {
	baseRateBytesPerSec uint64
	effRateBytesPerSec  uint64
	maxBurstDur         time.Duration
	nextAllowed         time.Time
	inflightBytes       int
	slots               [brutalLossSlots]brutalSlot
}

func newBrutal(mbps float64) *brutal {
	b := &brutal{}
	if mbps > 0 && !math.IsNaN(mbps) && !math.IsInf(mbps, 0) {
		rate := uint64(mbps * 1_000_000 / 8)
		if rate == 0 {
			rate = 1
		}
		b.baseRateBytesPerSec = rate
		b.effRateBytesPerSec = rate
		minBurstDur := time.Duration(uint64(brutalMinBurstPkts*wire.MaxDatagramSize) * uint64(time.Second) / rate)
		b.maxBurstDur = max(brutalMaxBurstDur, minBurstDur)
	}
	return b
}

var _ contract.CongestionControl = (*brutal)(nil)

func (b *brutal) WindowBytes() int { return brutalWindowBytes }

func (b *brutal) RateBytesPerSecond() (uint64, bool) {
	if b.effRateBytesPerSec == 0 {
		return 0, false
	}
	return b.effRateBytesPerSec, true
}

func (b *brutal) Allow(now time.Time, size, inflight int) (bool, time.Duration) {
	if b.inflightBytes+size > brutalWindowBytes || inflight+size > brutalWindowBytes {
		return false, 0
	}
	if b.effRateBytesPerSec == 0 {
		return true, 0
	}
	if b.nextAllowed.IsZero() || !b.nextAllowed.After(now) {
		return true, 0
	}
	wait := b.nextAllowed.Sub(now)
	if wait <= 0 {
		wait = time.Microsecond
	}
	return false, wait
}

func (b *brutal) OnSent(p contract.Sent) {
	if p.Size <= 0 {
		return
	}
	b.inflightBytes += p.Size
	if b.effRateBytesPerSec == 0 {
		return
	}
	earliest := p.At.Add(-b.maxBurstDur)
	if b.nextAllowed.IsZero() || b.nextAllowed.Before(earliest) {
		b.nextAllowed = earliest
	}
	dur := time.Duration(uint64(p.Size) * uint64(time.Second) / b.effRateBytesPerSec)
	if dur < time.Nanosecond {
		dur = time.Nanosecond
	}
	b.nextAllowed = b.nextAllowed.Add(dur)
}

func (b *brutal) recordFeedback(now time.Time, acked bool) {
	if b.baseRateBytesPerSec == 0 {
		return
	}
	sec := now.Unix()
	slot := &b.slots[uint64(sec)%brutalLossSlots]
	if slot.sec != sec {
		*slot = brutalSlot{sec: sec}
	}
	if acked {
		slot.acked++
	} else {
		slot.lost++
	}
	var totalAcked, totalLost uint64
	cutoff := sec - brutalLossSlots
	for i := range b.slots {
		if b.slots[i].sec > cutoff && b.slots[i].sec <= sec {
			totalAcked += b.slots[i].acked
			totalLost += b.slots[i].lost
		}
	}
	total := totalAcked + totalLost
	if total < brutalMinLossSamples {
		b.effRateBytesPerSec = b.baseRateBytesPerSec
		return
	}
	ackRate := float64(totalAcked) / float64(total)
	if ackRate < brutalMinAckRate {
		ackRate = brutalMinAckRate
	}
	if ackRate >= 1.0 {
		b.effRateBytesPerSec = b.baseRateBytesPerSec
		return
	}
	b.effRateBytesPerSec = uint64(float64(b.baseRateBytesPerSec) / ackRate)
}

func (b *brutal) OnAck(f contract.Feedback) {
	b.inflightBytes -= f.Packet.Size
	if b.inflightBytes < 0 {
		b.inflightBytes = 0
	}
	if !f.Control {
		b.recordFeedback(f.Now, true)
	}
}

func (b *brutal) OnLoss(f contract.Feedback) {
	b.inflightBytes -= f.Packet.Size
	if b.inflightBytes < 0 {
		b.inflightBytes = 0
	}
	if !f.Control {
		b.recordFeedback(f.Now, false)
	}
}

func (b *brutal) OnTimeout(contract.Feedback) {}
