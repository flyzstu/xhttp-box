//go:build with_udpx

package link

import (
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func testTime() time.Time {
	return time.Date(2026, 12, 19, 0, 0, 0, 0, time.UTC)
}

func TestManualClockNow(t *testing.T) {
	start := testTime()
	c := NewManualClock(start)
	require.Equal(t, start, c.Now())
	c.Advance(1500 * time.Millisecond)
	require.Equal(t, start.Add(1500*time.Millisecond), c.Now())
	c.Advance(0)
	require.Equal(t, start.Add(1500*time.Millisecond), c.Now())
}

func TestManualTimerFiresAtDeadlineInstant(t *testing.T) {
	start := testTime()
	c := NewManualClock(start)
	timer := c.NewTimer(100 * time.Millisecond)
	c.Advance(99 * time.Millisecond)
	select {
	case <-timer.C():
		t.Fatal("timer fired early")
	default:
	}
	c.Advance(time.Millisecond)
	select {
	case at := <-timer.C():
		require.Equal(t, start.Add(100*time.Millisecond), at)
	default:
		t.Fatal("timer did not fire at deadline")
	}
	// One-shot: no second event.
	c.Advance(time.Second)
	select {
	case <-timer.C():
		t.Fatal("timer fired twice")
	default:
	}
}

func TestManualTimerDeadlineOrderAndTies(t *testing.T) {
	c := NewManualClock(testTime())
	late := c.NewTimer(200 * time.Millisecond)
	early := c.NewTimer(100 * time.Millisecond)
	tieA := c.NewTimer(100 * time.Millisecond)
	tieB := c.NewTimer(100 * time.Millisecond)
	c.Advance(300 * time.Millisecond)
	require.Equal(t, c.Now().Add(-200*time.Millisecond), <-early.C())
	require.Len(t, tieA.C(), 1)
	require.Len(t, tieB.C(), 1)
	require.Len(t, late.C(), 1)
	// Creation order on ties is observable via firing time recorded by Advance.
	c2 := NewManualClock(testTime())
	first := c2.NewTimer(50 * time.Millisecond)
	second := c2.NewTimer(50 * time.Millisecond)
	c2.Advance(50 * time.Millisecond)
	require.Equal(t, <-first.C(), <-second.C())
}

func TestManualTimerStop(t *testing.T) {
	c := NewManualClock(testTime())
	timer := c.NewTimer(100 * time.Millisecond)
	require.True(t, timer.Stop())
	require.False(t, timer.Stop())
	c.Advance(time.Second)
	select {
	case <-timer.C():
		t.Fatal("stopped timer fired")
	default:
	}
	// Stop after firing reports false.
	fired := c.NewTimer(time.Millisecond)
	c.Advance(time.Millisecond)
	<-fired.C()
	require.False(t, fired.Stop())
}

func TestManualTimerReplacementIgnoresOldEvent(t *testing.T) {
	c := NewManualClock(testTime())
	old := c.NewTimer(100 * time.Millisecond)
	// Replacement: stop the old timer, ignore any late event from it.
	old.Stop()
	replacement := c.NewTimer(50 * time.Millisecond)
	c.Advance(200 * time.Millisecond)
	select {
	case <-old.C():
		t.Fatal("replaced timer delivered an event")
	default:
	}
	require.Len(t, replacement.C(), 1)
}

func TestManualTimerZeroAndNegativeDuration(t *testing.T) {
	c := NewManualClock(testTime())
	zero := c.NewTimer(0)
	negative := c.NewTimer(-time.Second)
	c.Advance(0)
	require.Len(t, zero.C(), 1)
	require.Len(t, negative.C(), 1)
}

func TestManualClockConcurrentUse(t *testing.T) {
	c := NewManualClock(testTime())
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 100 {
				timer := c.NewTimer(time.Millisecond)
				c.Now()
				timer.Stop()
			}
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for range 100 {
			c.Advance(time.Millisecond)
		}
	}()
	wg.Wait()
}
