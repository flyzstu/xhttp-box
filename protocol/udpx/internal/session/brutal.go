//go:build with_udpx

package session

import (
	"math"
	"time"

	"github.com/sagernet/sing-box/protocol/udpx/internal/contract"
	"github.com/sagernet/sing-box/protocol/udpx/internal/wire"
)

const (
	brutalWindowBytes  = 2 * 1024 * 1024 // 2 MiB fixed congestion window
	brutalMaxBurstDur  = 20 * time.Millisecond
	brutalMinBurstPkts = 4
)

// brutal is a fixed-window, loss-ignoring congestion controller (analogous to
// KCP's nc=1 mode). When mbps > 0, it paces outbound sends to the configured
// rate in megabits per second; when mbps <= 0, it sends without rate pacing.
type brutal struct {
	rateBytesPerSec uint64
	maxBurstDur     time.Duration
	nextAllowed     time.Time
}

func newBrutal(mbps float64) *brutal {
	b := &brutal{}
	if mbps > 0 && !math.IsNaN(mbps) && !math.IsInf(mbps, 0) {
		rate := uint64(mbps * 1_000_000 / 8)
		if rate == 0 {
			rate = 1
		}
		b.rateBytesPerSec = rate
		minBurstDur := time.Duration(uint64(brutalMinBurstPkts*wire.MaxDatagramSize) * uint64(time.Second) / b.rateBytesPerSec)
		b.maxBurstDur = max(brutalMaxBurstDur, minBurstDur)
	}
	return b
}

var _ contract.CongestionControl = (*brutal)(nil)

func (b *brutal) WindowBytes() int { return brutalWindowBytes }

func (b *brutal) RateBytesPerSecond() (uint64, bool) {
	if b.rateBytesPerSec == 0 {
		return 0, false
	}
	return b.rateBytesPerSec, true
}

func (b *brutal) Allow(now time.Time, size, inflight int) (bool, time.Duration) {
	if inflight+size > brutalWindowBytes {
		return false, 0
	}
	if b.rateBytesPerSec == 0 {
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
	if b.rateBytesPerSec == 0 || p.Size <= 0 {
		return
	}
	earliest := p.At.Add(-b.maxBurstDur)
	if b.nextAllowed.IsZero() || b.nextAllowed.Before(earliest) {
		b.nextAllowed = earliest
	}
	dur := time.Duration(uint64(p.Size) * uint64(time.Second) / b.rateBytesPerSec)
	if dur < time.Nanosecond {
		dur = time.Nanosecond
	}
	b.nextAllowed = b.nextAllowed.Add(dur)
}

func (b *brutal) OnAck(contract.Feedback)     {}
func (b *brutal) OnLoss(contract.Feedback)    {}
func (b *brutal) OnTimeout(contract.Feedback) {}
