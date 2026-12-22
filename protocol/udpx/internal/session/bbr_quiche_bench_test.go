//go:build with_udpx

package session

import (
	"testing"
	"time"

	"github.com/sagernet/sing-box/protocol/udpx/internal/contract"
)

// BenchmarkBBRQuicheSteadyFeedback measures one-ACK/one-send steady state with
// a large outstanding window and sparse packet numbers (as produced by the
// multi-path scheduler, which allocates globally unique PNs).
func BenchmarkBBRQuicheSteadyFeedback(b *testing.B) {
	for _, n := range []int{64, 512, 2048} {
		b.Run("outstanding="+itoa(n), func(b *testing.B) {
			benchmarkQuicheSteady(b, n, false)
		})
	}
}

func BenchmarkBBRQuicheSteadyLoss(b *testing.B) {
	for _, n := range []int{512, 2048} {
		b.Run("outstanding="+itoa(n), func(b *testing.B) {
			benchmarkQuicheSteady(b, n, true)
		})
	}
}

func benchmarkQuicheSteady(b *testing.B, n int, loss bool) {
	c := newBBRQuiche()
	now := testTime()
	outstanding := make([]contract.Sent, n)
	var pn uint64
	for i := range n {
		pn += 3 // sparse: this path sees every third global PN
		p := contract.Sent{PN: pn, Size: 1200, At: now}
		c.OnSent(p)
		outstanding[i] = p
		now = now.Add(time.Millisecond)
	}
	b.ReportAllocs()
	b.ResetTimer()
	idx := 0
	for i := 0; i < b.N; i++ {
		old := outstanding[idx]
		f := contract.Feedback{Packet: old, Now: now, RTT: 100 * time.Millisecond}
		if loss {
			c.OnLoss(f)
		} else {
			c.OnAck(f)
		}
		pn += 3
		next := contract.Sent{PN: pn, Size: 1200, At: now}
		c.OnSent(next)
		outstanding[idx] = next
		idx++
		if idx == n {
			idx = 0
		}
		now = now.Add(time.Millisecond)
	}
}

func itoa(n int) string {
	var buf [20]byte
	i := len(buf)
	if n == 0 {
		return "0"
	}
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[i:])
}
