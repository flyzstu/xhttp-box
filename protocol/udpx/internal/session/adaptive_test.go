//go:build with_udpx

package session

import (
	"testing"
	"time"

	"github.com/sagernet/sing-box/protocol/udpx/internal/link"
	"github.com/sagernet/sing-box/protocol/udpx/internal/wire"
	"github.com/stretchr/testify/require"
)

func newStateSession(clock *link.ManualClock, n int, strategy pathStrategy) *session {
	p0 := newRoute(0)
	m := &experiment{
		current:  p0,
		routes:   map[uint16]*route{0: p0},
		active:   []*route{p0},
		enc:      encoder{k: 8, r: 1},
		strategy: strategy,
	}
	m.used[0] = 1
	for i := 1; i < n; i++ {
		r := newRoute(uint16(i))
		m.routes[uint16(i)] = r
		m.active = append(m.active, r)
		m.used[uint16(i)/64] |= uint64(1) << (uint16(i) % 64)
	}
	s := &session{
		clock:   clock,
		version: wire.VersionM2,
		m2:      m,
		cc:      p0.cc,
		srtt:    initialSRTT,
		rttVar:  initialRTTVar,
	}
	return s
}

func newManualStateSession(clock *link.ManualClock, n int, strategy pathStrategy) *session {
	return newStateSession(clock, n, strategy)
}

// seedQuality fills one path's last-second bucket with aggregate samples. It
// deliberately bypasses real timers so multi-second scenarios are
// deterministic; the same bucket stays visible for ten seconds.
func seedQuality(s *session, now time.Time, path uint16, acked, timeouts int, rtt time.Duration) {
	if s.quality == nil {
		s.quality = newQualityTracker(now)
	}
	p := s.quality.path(path)
	b := p.bucket(now)
	b.sent += uint64(acked + timeouts)
	b.acked += uint64(acked)
	b.timedOut += uint64(timeouts)
	if rtt > 0 {
		if p.minRTT == 0 || rtt < p.minRTT {
			p.minRTT = rtt
		}
		for i := 0; i < acked && b.nrtt < len(b.rtts); i++ {
			b.rtts[b.nrtt] = rtt
			b.nrtt++
		}
	}
}

func seedRTTSpread(s *session, now time.Time, path uint16, low, high time.Duration) {
	if s.quality == nil {
		s.quality = newQualityTracker(now)
	}
	p := s.quality.path(path)
	b := p.bucket(now)
	b.sent += 64
	b.acked += 64
	p.minRTT = low
	b.rtts[0] = low
	for i := 1; i < 64; i++ {
		b.rtts[i] = high
	}
	b.nrtt = 64
}

func TestAdaptiveDegradeAndProbe(t *testing.T) {
	clock := link.NewManualClock(testTime())
	s := newManualStateSession(clock, 4, strategyAdaptive)
	now := clock.Now()
	for i := 0; i < 4; i++ {
		acked, to := 64, 0
		if i == 0 {
			acked, to = 48, 16
		}
		seedQuality(s, now, uint16(i), acked, to, 20*time.Millisecond)
	}
	for i := 0; i < 3; i++ {
		s.adaptiveTick(clock.Now())
		clock.Advance(time.Second)
	}
	p0 := s.m2.routes[0]
	require.Equal(t, adaptiveDegraded, p0.adaptive.mode)
	for i := 1; i <= 3; i++ {
		require.Equal(t, adaptiveHealthy, s.m2.routes[uint16(i)].adaptive.mode)
	}
	now = clock.Now()
	p0.adaptive.probeAt = now
	ok, wait := s.routeEligible(p0, now, classData)
	require.True(t, ok)
	require.Zero(t, wait)
	s.routeSelected(p0, now, classData)
	ok, wait = s.routeEligible(p0, now, classData)
	require.False(t, ok)
	require.Equal(t, probeInterval, wait)
	ok, _ = s.routeEligible(p0, now.Add(probeInterval), classData)
	require.True(t, ok)
	ok, _ = s.routeEligible(p0, now, classControl)
	require.True(t, ok, "control frames remain usable on a degraded path")

	// Eight timely probes promote the path into a trial.
	for i := 0; i < probeSuccessNeeded; i++ {
		s.probeResult(p0, true, 10*time.Millisecond, now)
	}
	require.Equal(t, adaptiveTrial, p0.adaptive.mode)
	require.Equal(t, 4, p0.adaptive.trialAllow)

	// The trial gradually ramps to 64 samples, and needs five good windows
	// within tolerance before recovery.
	p0.adaptive.trialSamples = adaptiveTrialSample
	for i := 0; i < adaptiveTrialGood; i++ {
		p0.adaptive.trialWinAcked++
		clock.Advance(time.Second)
		s.adaptiveTick(clock.Now())
		if i == 0 {
			require.Equal(t, adaptiveTrial, p0.adaptive.mode)
			require.Equal(t, 8, p0.adaptive.trialAllow)
		}
	}
	require.Equal(t, adaptiveHealthy, p0.adaptive.mode)
}

func TestAdaptiveBadProbeResetsStreak(t *testing.T) {
	clock := link.NewManualClock(testTime())
	s := newManualStateSession(clock, 2, strategyAdaptive)
	now := clock.Now()
	p0 := s.m2.routes[0]
	p0.adaptive.mode = adaptiveDegraded
	s.quality = newQualityTracker(now)
	for i := 0; i < probeSuccessNeeded-1; i++ {
		s.probeResult(p0, true, 10*time.Millisecond, now)
	}
	require.Equal(t, probeSuccessNeeded-1, p0.adaptive.probeStreak)
	s.probeResult(p0, false, 0, now)
	require.Equal(t, adaptiveDegraded, p0.adaptive.mode)
	require.Zero(t, p0.adaptive.probeStreak)
}

func TestAdaptiveAllBadAndControl(t *testing.T) {
	clock := link.NewManualClock(testTime())
	s := newManualStateSession(clock, 4, strategyAdaptive)
	now := clock.Now()
	for i := 0; i < 4; i++ {
		seedQuality(s, now, uint16(i), 48, 16, 30*time.Millisecond)
	}
	// Equal timeout rates are indistinguishable relative to baseline; mark
	// every path degraded to exercise the all-degraded scheduler directly.
	for _, p := range s.m2.active {
		s.degradeRoute(p, "test", now)
	}
	clock.Advance(time.Second)
	// Every degraded route gets at most one business probe per interval.
	now = clock.Now()
	picked := 0
	for i := 0; i < 4; i++ {
		ok, p, _ := s.allowSend(now, 1000, classData)
		if ok {
			picked++
			require.NotNil(t, p)
		}
	}
	require.Equal(t, 4, picked)
	ok, _, wait := s.allowSend(now, 1000, classData)
	require.False(t, ok)
	require.Positive(t, wait)
	ok, _, _ = s.allowSend(now, 1000, classControl)
	require.True(t, ok, "necessary control remains schedulable when all paths degrade")
}

func TestAdaptiveLowTrafficUnknown(t *testing.T) {
	clock := link.NewManualClock(testTime())
	s := newManualStateSession(clock, 4, strategyAdaptive)
	now := clock.Now()
	for i := 0; i < 4; i++ {
		seedQuality(s, now, uint16(i), 10, 0, 20*time.Millisecond)
	}
	for i := 0; i < 4; i++ {
		s.adaptiveTick(clock.Now())
		clock.Advance(time.Second)
	}
	for _, p := range s.m2.active {
		require.Equal(t, adaptiveHealthy, p.adaptive.mode)
	}
}

func TestAdaptiveBaselineTolerance(t *testing.T) {
	clock := link.NewManualClock(testTime())
	s := newManualStateSession(clock, 4, strategyAdaptive)
	now := clock.Now()
	// Baseline timeout rate is 1/64 (~1.56%); tolerance is 2pp, so the
	// degradation threshold is ~5.56%. 3/64 (~4.69%) must not degrade,
	// 4/64 (~6.25%) must.
	seedQuality(s, now, 0, 61, 3, 20*time.Millisecond)
	seedQuality(s, now, 1, 63, 1, 20*time.Millisecond)
	seedQuality(s, now, 2, 63, 1, 20*time.Millisecond)
	seedQuality(s, now, 3, 63, 1, 20*time.Millisecond)
	for i := 0; i < 3; i++ {
		s.adaptiveTick(clock.Now())
		clock.Advance(time.Second)
	}
	require.Equal(t, adaptiveHealthy, s.m2.routes[0].adaptive.mode)
}

func TestAdaptiveThresholdJitter(t *testing.T) {
	clock := link.NewManualClock(testTime())
	s := newManualStateSession(clock, 4, strategyAdaptive)
	now := clock.Now()
	seedQuality(s, now, 0, 60, 4, 20*time.Millisecond) // 6.25%
	seedQuality(s, now, 1, 63, 1, 20*time.Millisecond)
	seedQuality(s, now, 2, 63, 1, 20*time.Millisecond)
	seedQuality(s, now, 3, 63, 1, 20*time.Millisecond)
	for i := 0; i < 3; i++ {
		s.adaptiveTick(clock.Now())
		clock.Advance(time.Second)
	}
	require.Equal(t, adaptiveDegraded, s.m2.routes[0].adaptive.mode)
}

func TestAdaptiveRTTInflation(t *testing.T) {
	clock := link.NewManualClock(testTime())
	s := newManualStateSession(clock, 4, strategyAdaptive)
	now := clock.Now()
	seedRTTSpread(s, now, 0, 10*time.Millisecond, 100*time.Millisecond)
	for i := 1; i < 4; i++ {
		seedQuality(s, now, uint16(i), 64, 0, 20*time.Millisecond)
	}
	for i := 0; i < 3; i++ {
		s.adaptiveTick(clock.Now())
		clock.Advance(time.Second)
	}
	require.Equal(t, adaptiveDegraded, s.m2.routes[0].adaptive.mode)
	require.Contains(t, s.quality.switchReason, "rtt_inflation")
}

func TestAdaptiveExplorePromotion(t *testing.T) {
	clock := link.NewManualClock(testTime())
	s := newManualStateSession(clock, 4, strategyAdaptive)
	s.m2.explore = true
	now := clock.Now()
	s.quality = newQualityTracker(now)
	s.activateExplore()
	require.True(t, s.m2.exploreInit)
	cand := s.m2.exploreCandidate
	require.Same(t, s.m2.routes[3], cand)
	require.Equal(t, adaptiveTrial, cand.adaptive.mode)
	seedQuality(s, now, 0, 48, 16, 40*time.Millisecond)
	seedQuality(s, now, 1, 64, 0, 20*time.Millisecond)
	seedQuality(s, now, 2, 64, 0, 20*time.Millisecond)
	seedQuality(s, now, 3, 64, 0, 10*time.Millisecond)
	for i := 0; i < 3; i++ {
		s.exploreTick(clock.Now())
		clock.Advance(time.Second)
	}
	require.Same(t, s.m2.routes[0], s.m2.exploreCandidate)
	require.Equal(t, adaptiveHealthy, s.m2.routes[3].adaptive.mode)
	require.Equal(t, adaptiveTrial, s.m2.routes[0].adaptive.mode)
	require.False(t, s.m2.exploreCooldown.Before(clock.Now()))
	require.LessOrEqual(t, s.m2.exploreCooldown.Sub(clock.Now()), 30*time.Second)
	require.Greater(t, s.m2.exploreCooldown.Sub(clock.Now()), 28*time.Second)
	s.exploreTick(clock.Now().Add(time.Second))
	require.Same(t, s.m2.routes[0], s.m2.exploreCandidate)
}

func TestExploreDisabledWithTooFewPaths(t *testing.T) {
	clock := link.NewManualClock(testTime())
	s := newManualStateSession(clock, 3, strategyAdaptive)
	s.m2.explore = true
	s.activateExplore()
	require.False(t, s.m2.explore)
	require.False(t, s.m2.exploreInit)
}
