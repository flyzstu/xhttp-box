//go:build with_udpx

package session

import (
	"time"

	"github.com/sagernet/sing-box/protocol/udpx/internal/contract"
)

type bbrMode uint8

const (
	bbrStartup bbrMode = iota
	bbrDrain
	bbrProbeBW
	bbrProbeRTT
)

const (
	bbrMinWindow      = 4 * datagramBudget
	bbrMaxWindow      = 2 * 1024 * 1024
	bbrStartupGain    = 2.885
	bbrDrainGain      = 1.0 / 2.885
	bbrProbeRTTWindow = 10 * time.Second
	bbrProbeRTTDur    = 200 * time.Millisecond
)

var bbrProbeGains = [8]float64{1.25, 0.75, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0}

// bbr is a BBRv1-style rate-based congestion controller. Unlike CUBIC, it
// estimates bottleneck bandwidth and minRTT from acknowledgments and does not
// multiplicatively cut its window on random packet loss.
type bbr struct {
	mode bbrMode

	minRTT     time.Duration
	minRTTAt   time.Time
	srtt       time.Duration
	used       int
	next, last time.Time

	delivered     uint64
	roundStart    time.Time
	roundDeliv    uint64
	roundCount    uint64
	bwSamples     [10]float64 // bytes/sec over last 10 rounds
	bwIdx         int
	maxBW         float64
	fullBW        float64
	fullBWCount   int
	cycleIdx      int
	cycleStart    time.Time
	probeRTTUntil time.Time
	pacingGain    float64
	cwndGain      float64
}

func newBBR() *bbr {
	initBW := float64(10*datagramBudget) / initialSRTT.Seconds()
	b := &bbr{
		mode:       bbrStartup,
		srtt:       initialSRTT,
		maxBW:      initBW,
		pacingGain: bbrStartupGain,
		cwndGain:   2.0,
	}
	b.bwSamples[0] = initBW
	return b
}

var _ contract.CongestionControl = (*bbr)(nil)

func (b *bbr) bdp() float64 {
	rtt := b.minRTT
	if rtt <= 0 {
		rtt = b.srtt
	}
	return b.maxBW * rtt.Seconds()
}

func (b *bbr) WindowBytes() int {
	if b.mode == bbrProbeRTT {
		return bbrMinWindow
	}
	w := int(b.bdp() * b.cwndGain)
	if w < bbrMinWindow {
		w = bbrMinWindow
	}
	if w > bbrMaxWindow {
		w = bbrMaxWindow
	}
	return w
}

func (b *bbr) pacingRate() float64 {
	r := b.maxBW * b.pacingGain
	minRate := float64(bbrMinWindow) / max(b.srtt.Seconds(), 0.01)
	if r < minRate {
		r = minRate
	}
	return r
}

func (b *bbr) RateBytesPerSecond() (uint64, bool) {
	return uint64(b.pacingRate()), true
}

func (b *bbr) Allow(now time.Time, size, inflight int) (bool, time.Duration) {
	if now.Before(b.next) {
		return false, b.next.Sub(now)
	}
	if inflight >= maxInflight || b.used+size > b.WindowBytes() {
		return false, 0
	}
	return true, 0
}

func (b *bbr) OnSent(p contract.Sent) {
	b.last = p.At
	b.used += p.Size
	interval := time.Duration(float64(p.Size) / b.pacingRate() * float64(time.Second))
	if interval < time.Microsecond {
		interval = time.Microsecond
	}
	b.next = p.At.Add(interval)
}

func (b *bbr) OnLoss(f contract.Feedback) {
	b.used -= f.Packet.Size
	if b.used < 0 {
		b.used = 0
	}
	if f.SRTT > 0 {
		b.srtt = f.SRTT
	}
}

func (b *bbr) OnAck(f contract.Feedback) {
	b.used -= f.Packet.Size
	if b.used < 0 {
		b.used = 0
	}
	if f.SRTT > 0 {
		b.srtt = f.SRTT
	}
	now := f.Now
	if f.RTT > 0 {
		if b.minRTT == 0 || f.RTT <= b.minRTT || now.Sub(b.minRTTAt) > bbrProbeRTTWindow {
			b.minRTT = f.RTT
			b.minRTTAt = now
		}
	}
	if f.Control {
		return
	}
	b.delivered += uint64(f.Packet.Size)
	if b.roundStart.IsZero() {
		b.roundStart = now
		b.roundDeliv = b.delivered
		b.cycleStart = now
		return
	}
	rtt := b.minRTT
	if rtt <= 0 {
		rtt = b.srtt
	}
	if elapsed := now.Sub(b.roundStart); elapsed >= max(rtt, 5*time.Millisecond) {
		bytes := b.delivered - b.roundDeliv
		if bytes > 0 {
			rate := float64(bytes) / elapsed.Seconds()
			b.bwIdx = (b.bwIdx + 1) % len(b.bwSamples)
			b.bwSamples[b.bwIdx] = rate
			var mx float64
			for _, s := range b.bwSamples {
				if s > mx {
					mx = s
				}
			}
			if mx > 0 {
				b.maxBW = mx
			}
		}
		b.roundStart = now
		b.roundDeliv = b.delivered
		b.roundCount++
		b.advanceMode(now, rtt)
	}
}

func (b *bbr) advanceMode(now time.Time, rtt time.Duration) {
	switch b.mode {
	case bbrStartup:
		if b.maxBW >= b.fullBW*1.25 {
			b.fullBW = b.maxBW
			b.fullBWCount = 0
		} else {
			b.fullBWCount++
			if b.fullBWCount >= 3 {
				b.mode = bbrDrain
				b.pacingGain = bbrDrainGain
				b.cwndGain = 2.0
			}
		}
	case bbrDrain:
		if float64(b.used) <= b.bdp() {
			b.mode = bbrProbeBW
			b.cycleIdx = 0
			b.cycleStart = now
			b.pacingGain = bbrProbeGains[0]
			b.cwndGain = 2.0
		}
	case bbrProbeBW:
		if now.Sub(b.minRTTAt) > bbrProbeRTTWindow {
			b.mode = bbrProbeRTT
			b.probeRTTUntil = now.Add(bbrProbeRTTDur)
			b.pacingGain = 1.0
			b.cwndGain = 1.0
			return
		}
		if now.Sub(b.cycleStart) >= rtt {
			b.cycleIdx = (b.cycleIdx + 1) % len(bbrProbeGains)
			b.cycleStart = now
			b.pacingGain = bbrProbeGains[b.cycleIdx]
		}
	case bbrProbeRTT:
		if !now.Before(b.probeRTTUntil) {
			b.minRTTAt = now
			b.mode = bbrProbeBW
			b.cycleIdx = 0
			b.cycleStart = now
			b.pacingGain = bbrProbeGains[0]
			b.cwndGain = 2.0
		}
	}
}
