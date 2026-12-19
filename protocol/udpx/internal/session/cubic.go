//go:build with_udpx

package session

import (
	"math"
	"time"

	"github.com/sagernet/sing-box/protocol/udpx/internal/contract"
)

// cubic tracks bytes, with the cubic polynomial expressed in MSS and seconds.
type cubic struct {
	minRTT, latest                           time.Duration
	sampled                                  time.Time
	window, threshold, peak, origin, k, reno float64
	used                                     int
	last, next, epoch                        time.Time
	highest, recovery                        uint64
	srtt                                     time.Duration
}

func newCubic() *cubic {
	return &cubic{window: 10 * datagramBudget, threshold: math.Inf(1), srtt: initialSRTT}
}
func (c *cubic) WindowBytes() int                   { return int(c.window) }
func (c *cubic) RateBytesPerSecond() (uint64, bool) { return uint64(c.window / c.srtt.Seconds()), true }
func (c *cubic) Allow(now time.Time, size, inflight int) (bool, time.Duration) {
	// Timer planning probes with a full MSS even if a smaller job fits.
	if now.Before(c.next) {
		return false, c.next.Sub(now)
	}
	if inflight >= maxInflight || c.used+size > c.WindowBytes() {
		return false, 0
	}
	return true, 0
}

func (c *cubic) OnSent(p contract.Sent) {
	if c.used == 0 && !c.last.IsZero() && p.At.Sub(c.last) > max(time.Second, 3*c.srtt) {
		c.window = min(c.window, 10*datagramBudget)
		c.epoch = time.Time{}
	}
	c.last = p.At
	c.highest = p.PN
	c.used += p.Size
	c.next = p.At.Add(time.Duration(float64(c.srtt) * float64(p.Size) / c.window))
}

func (c *cubic) settle(f contract.Feedback) bool {
	c.used -= f.Packet.Size
	if f.RTT > 0 {
		c.latest = f.RTT
		c.sampled = f.Now
		if c.minRTT == 0 || f.RTT < c.minRTT {
			c.minRTT = f.RTT
		}
	}
	if f.SRTT > 0 {
		c.srtt = f.SRTT
	}
	return f.Packet.PN > c.recovery
}

func (c *cubic) OnLoss(f contract.Feedback) {
	if !c.settle(f) {
		return
	}
	c.recovery = c.highest
	c.peak = c.window
	c.window = max(2*datagramBudget, c.window*0.7)
	// Limit repeated cuts only with fresh low-delay feedback. Timeouts and
	// growing queues retain the ordinary two-MSS minimum.
	if c.minRTT > 0 && f.Now.Sub(c.sampled) <= c.srtt && c.latest <= c.minRTT+c.minRTT/8 {
		c.window = max(c.window, min(c.peak, 8*datagramBudget))
	}
	c.threshold = c.window
	c.epoch = time.Time{}
}

func (c *cubic) OnAck(f contract.Feedback) {
	if !c.settle(f) {
		return
	}
	n := float64(f.Packet.Size)
	if c.window < c.threshold {
		c.window += n
		return
	}
	if c.epoch.IsZero() {
		c.epoch = f.Now
		c.reno = c.window
		c.origin = max(c.peak, c.window)
		c.k = math.Cbrt((c.origin - c.window) / (0.4 * datagramBudget))
	}
	x := f.Now.Sub(c.epoch).Seconds() + c.srtt.Seconds() - c.k
	target := c.origin + 0.4*datagramBudget*x*x*x
	c.reno += (3 * 0.3 / 1.7) * datagramBudget * n / c.reno
	c.window += min(n/2, max(0, max(c.reno-c.window, (target-c.window)*n/c.window)))
}
