//go:build with_udpx

package link

import (
	"slices"
	"sync"
	"time"

	"github.com/sagernet/sing-box/protocol/udpx/internal/contract"
)

// ManualClock is a deterministic contract.Clock. Time only moves via Advance;
// timers fire in deadline order (creation order on ties) and each timer is
// one-shot. Safe for concurrent use.
type ManualClock struct {
	mu     sync.Mutex
	now    time.Time
	timers []*manualTimer
}

func NewManualClock(start time.Time) *ManualClock {
	return &ManualClock{now: start}
}

func (c *ManualClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *ManualClock) NewTimer(d time.Duration) contract.Timer {
	if d < 0 {
		d = 0
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	t := &manualTimer{
		clock:    c,
		deadline: c.now.Add(d),
		ch:       make(chan time.Time, 1),
		active:   true,
	}
	c.timers = append(c.timers, t)
	return t
}

// Advance moves time forward by d, firing every timer whose deadline is
// reached, at its own deadline instant. Non-positive durations leave time
// unchanged except that zero-duration timers fire on Advance(0).
func (c *ManualClock) Advance(d time.Duration) {
	if d < 0 {
		panic("link: negative clock advance")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	target := c.now.Add(d)
	for {
		var next *manualTimer
		for _, t := range c.timers {
			if t.active && !t.deadline.After(target) && (next == nil || t.deadline.Before(next.deadline)) {
				next = t
			}
		}
		if next == nil {
			break
		}
		c.now = next.deadline
		next.active = false
		next.ch <- next.deadline
	}
	c.now = target
	c.timers = slices.DeleteFunc(c.timers, func(t *manualTimer) bool {
		return !t.active
	})
}

type manualTimer struct {
	clock    *ManualClock
	deadline time.Time
	ch       chan time.Time
	active   bool // guarded by clock.mu
}

func (t *manualTimer) C() <-chan time.Time {
	return t.ch
}

func (t *manualTimer) Stop() bool {
	t.clock.mu.Lock()
	defer t.clock.mu.Unlock()
	if !t.active {
		return false
	}
	t.active = false
	return true
}
