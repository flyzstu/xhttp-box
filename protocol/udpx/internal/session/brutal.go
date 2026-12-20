//go:build with_udpx

package session

import (
	"time"

	"github.com/sagernet/sing-box/protocol/udpx/internal/contract"
)

const (
	brutalWindowBytes = 2 * 1024 * 1024 // 2 MiB fixed congestion window
)

// brutal is a fixed-window, loss-ignoring congestion controller (analogous to
// KCP's nc=1 mode). It keeps a generous in-flight window and never cuts its
// window on packet loss, maximizing throughput over lossy or shaped links.
type brutal struct{}

func newBrutal() *brutal { return &brutal{} }

var _ contract.CongestionControl = (*brutal)(nil)

func (b *brutal) WindowBytes() int { return brutalWindowBytes }

func (b *brutal) RateBytesPerSecond() (uint64, bool) { return 0, false }

func (b *brutal) Allow(_ time.Time, size, inflight int) (bool, time.Duration) {
	if inflight+size <= brutalWindowBytes {
		return true, 0
	}
	return false, 0
}

func (b *brutal) OnSent(contract.Sent)        {}
func (b *brutal) OnAck(contract.Feedback)     {}
func (b *brutal) OnLoss(contract.Feedback)    {}
func (b *brutal) OnTimeout(contract.Feedback) {}
