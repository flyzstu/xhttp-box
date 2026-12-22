//go:build with_udpx

package session

import (
	"testing"
	"time"

	"github.com/sagernet/sing-box/protocol/udpx/internal/contract"
	"github.com/sagernet/sing-box/protocol/udpx/internal/link"
	"github.com/sagernet/sing-box/protocol/udpx/internal/wire"
	"github.com/stretchr/testify/require"
)

func newFECStateSession(t *testing.T, tier fecTier) (*session, *link.ManualClock) {
	t.Helper()
	clock := link.NewManualClock(testTime())
	s := newStateSession(clock, 1, strategyRoundRobin)
	switch tier {
	case fecTierOff:
		s.m2.enc = encoder{}
	case fecTier8x1:
		s.m2.enc = encoder{k: 8, r: 1}
	case fecTier6x2:
		s.m2.enc = encoder{k: 6, r: 2}
	}
	s.quality = newQualityTracker(clock.Now())
	s.fecPolicy = fecPolicyAuto
	s.fecAuto = newFECAutoState(clock.Now())
	return s, clock
}

func feedFECWindow(s *session, clock *link.ManualClock, samples int, timeouts int, retrans uint64, delivered uint64) {
	clock.Advance(fecDecisionInterval)
	s.quality.totalSamples += uint64(samples)
	s.quality.totalTimeouts += uint64(timeouts)
	s.statRetransmits.Add(retrans)
	s.quality.totalDelivered += delivered
	s.fecTick(clock.Now())
}

func TestFECAutoUpgradeAndDowngrade(t *testing.T) {
	// off -> 8+1 requires two bad windows with retransmissions.
	s, clock := newFECStateSession(t, fecTierOff)
	feedFECWindow(s, clock, 256, 6, 2, 1000)
	require.Zero(t, s.m2.enc.k)
	feedFECWindow(s, clock, 256, 6, 2, 1000)
	require.EqualValues(t, 8, s.m2.enc.k)
	require.EqualValues(t, 1, s.m2.enc.r)
	require.Equal(t, fecTier8x1, s.fecAuto.tier)

	// 8+1 -> 6+2 requires two windows above 4% with retransmissions.
	s, clock = newFECStateSession(t, fecTier8x1)
	feedFECWindow(s, clock, 256, 13, 2, 1000)
	require.EqualValues(t, 8, s.m2.enc.k)
	feedFECWindow(s, clock, 256, 13, 2, 1000)
	require.EqualValues(t, 6, s.m2.enc.k)
	require.EqualValues(t, 2, s.m2.enc.r)

	// 6+2 -> 8+1 -> off requires four low-loss windows per step.
	s, clock = newFECStateSession(t, fecTier6x2)
	for range fecDowngradeWindows {
		feedFECWindow(s, clock, 256, 2, 0, 1000)
	}
	require.EqualValues(t, 8, s.m2.enc.k)
	require.EqualValues(t, 1, s.m2.enc.r)
	for range fecDowngradeWindows {
		feedFECWindow(s, clock, 256, 0, 0, 1000)
	}
	require.Zero(t, s.m2.enc.k)
}

func TestFECAutoRequiresMatureSamples(t *testing.T) {
	s, clock := newFECStateSession(t, fecTierOff)
	clock.Advance(fecDecisionInterval)
	s.quality.totalSamples += 255
	s.quality.totalTimeouts += 20
	s.statRetransmits.Add(5)
	s.fecTick(clock.Now())
	require.Zero(t, s.m2.enc.k)
	require.Zero(t, s.fecAuto.lastSamples)
	// The next decision accumulates past 256 and may count the first bad window.
	feedFECWindow(s, clock, 1, 0, 1, 0)
	require.Equal(t, 1, s.fecAuto.bad8)
}

func TestFECAutoRTTGateAndRollback(t *testing.T) {
	s, clock := newFECStateSession(t, fecTierOff)
	now := clock.Now()
	feed := func(rttSeed func(time.Time)) {
		clock.Advance(fecDecisionInterval)
		t0 := clock.Now()
		if rttSeed != nil {
			rttSeed(t0)
		}
		s.quality.totalSamples += 256
		s.quality.totalTimeouts += 6
		s.statRetransmits.Add(2)
		s.quality.totalDelivered += 1000
		s.fecTick(clock.Now())
	}
	_ = now
	feed(func(t0 time.Time) { seedRTTSpread(s, t0, 0, 10*time.Millisecond, 100*time.Millisecond) })
	require.Zero(t, s.m2.enc.k)
	require.Equal(t, 1, s.fecAuto.rttHigh)
	// Second window has sustained RTT inflation: upgrade is blocked.
	feed(func(t0 time.Time) { seedRTTSpread(s, t0, 0, 10*time.Millisecond, 100*time.Millisecond) })
	require.Zero(t, s.m2.enc.k)
	require.Equal(t, 2, s.fecAuto.rttHigh)
	// RTT recovers; the held bad-window counter allows the upgrade.
	feed(func(t0 time.Time) {
		s.quality.resetPath(0, 0)
		seedQuality(s, t0, 0, 64, 0, 10*time.Millisecond)
	})
	require.EqualValues(t, 8, s.m2.enc.k)
	require.True(t, s.fecAuto.trialActive)

	// Trial rollback: retransmission rate did not fall and throughput fell.
	clock.Advance(fecDecisionInterval)
	s.quality.totalSamples += 256
	s.statRetransmits.Add(2)
	s.quality.totalDelivered += 100
	s.fecTick(clock.Now())
	require.Zero(t, s.m2.enc.k, "failed trial must roll back")
	require.Equal(t, fecTierOff, s.fecAuto.tier)
}

func TestFECSwitchRespectsBusyAndStaged(t *testing.T) {
	s, _ := newFECStateSession(t, fecTierOff)
	s.sending = true
	require.False(t, s.switchFECTierInternal(fecTier8x1))
	s.sending = false
	s.m2.parity = []contract.Shard{{}}
	require.False(t, s.switchFECTierInternal(fecTier8x1))
	s.m2.parity = nil
	s.m2.enc.staged = &contract.Shard{}
	require.False(t, s.switchFECTierInternal(fecTier8x1))
	s.m2.enc.staged = nil
	require.True(t, s.switchFECTierInternal(fecTier8x1))
	require.EqualValues(t, 8, s.m2.enc.k)
}

func TestFECSwitchHalfGroupAndOldGroup(t *testing.T) {
	// A partial 8+1 group is abandoned when switching to 6+2; the old
	// group's late shards must not corrupt the new group.
	enc8 := encoder{k: 8, r: 1}
	var members8 []contract.Shard
	for i := byte(0); i < 3; i++ {
		m, err := enc8.Prepare(1, wire.StreamBytes(&wire.StreamBody{ID: 1, Data: []byte{i}}))
		require.NoError(t, err)
		members8 = append(members8, m)
		_, err = enc8.Commit()
		require.NoError(t, err)
	}
	g, used, ok := enc8.Abandon()
	require.True(t, ok)
	require.EqualValues(t, 1, g)
	require.EqualValues(t, 3, used)

	var d decoder
	now := testTime()
	for i := 0; i < 3; i++ {
		_, err := d.Add(now, initialSRTT, members8[i])
		require.NoError(t, err)
	}
	require.NoError(t, d.Abandon(g, used))
	require.Nil(t, d.live[1])

	// New tier sends a full 6+2 group; old group late member is ignored.
	enc6 := encoder{k: 6, r: 2}
	var members6 []contract.Shard
	for i := byte(0); i < 6; i++ {
		m, err := enc6.Prepare(2, wire.StreamBytes(&wire.StreamBody{ID: 1, Data: []byte{10 + i}}))
		require.NoError(t, err)
		members6 = append(members6, m)
		parity, err := enc6.Commit()
		require.NoError(t, err)
		if i == 5 {
			members6 = append(members6, parity...)
		}
	}
	var recovered [][]byte
	for i, m := range members6[2:] {
		out, err := d.Add(now, initialSRTT, contract.Shard(m))
		require.NoError(t, err)
		if i == len(members6[2:])-1 {
			recovered = out
		}
	}
	require.Len(t, recovered, 2)
	_, err := d.Add(now, initialSRTT, members8[0])
	require.NoError(t, err)
	require.Nil(t, d.live[1], "abandoned old group must stay finished")
}

func TestFECRollbackAfterBusyWriter(t *testing.T) {
	s, clock := newFECStateSession(t, fecTierOff)
	for range 2 {
		feedFECWindow(s, clock, 256, 6, 2, 1000)
	}
	require.Equal(t, fecTier8x1, s.fecTier())
	s.sending = true
	feedFECWindow(s, clock, 256, 6, 2, 100)
	require.Equal(t, fecTier8x1, s.fecTier())
	s.sending = false
	s.schedule()
	require.Equal(t, fecTierOff, s.fecTier())
	require.False(t, s.fecAuto.trialActive)
}
