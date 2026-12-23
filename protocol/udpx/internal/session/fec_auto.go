//go:build with_udpx

package session

import (
	"time"
)

// Adaptive FEC tier decisions are driven by mature window samples and only
// switch tiers while no write is active, no parity shard is queued and no
// shard is staged. The first release only moves between off, 8+1 and 6+2.
type fecTier uint8

const (
	fecTierOff fecTier = iota
	fecTier8x1
	fecTier6x2
)

const (
	fecDecisionInterval = 5 * time.Second
	fecDecisionSamples  = 256
	fecUpgrade8Rate     = 0.01
	fecUpgrade6Rate     = 0.04
	fecUpgradeWindows   = 2
	fecDowngradeWindows = 4
)

type fecAutoState struct {
	nextAt           time.Time
	lastAt           time.Time
	tier             fecTier
	tierSynced       bool
	lastSamples      uint64
	lastTimeouts     uint64
	lastRetransmits  uint64
	lastDelivered    uint64
	baselineRTT      time.Duration
	rttHigh          int
	bad8             int
	bad6             int
	goodDown         int
	trialActive      bool
	rollbackPending  bool
	trialPrevTier    fecTier
	trialRetransRate float64
	trialThroughput  float64
}

func newFECAutoState(now time.Time) *fecAutoState {
	return &fecAutoState{nextAt: now.Add(fecDecisionInterval), lastAt: now}
}

func (s *session) fecTier() fecTier {
	if s.m2 == nil || s.m2.enc.k == 0 {
		return fecTierOff
	}
	if s.m2.enc.k == 6 {
		return fecTier6x2
	}
	return fecTier8x1
}

// switchFECTierInternal mirrors SetFEC's seal rules inside the event loop.
// It refuses while a write/parity/staged shard is live so a tier switch never
// corrupts an in-progress group.
func (s *session) switchFECTierInternal(tier fecTier) bool {
	m := s.m2
	if m == nil {
		return false
	}
	if s.hasPendingWrites() || len(m.parity) > 0 || m.enc.staged != nil {
		return false
	}
	if s.fecTier() == tier {
		return true
	}
	if err := s.seal(); err != nil {
		return false
	}
	switch tier {
	case fecTierOff:
		m.enc = encoder{}
	case fecTier8x1:
		m.enc = encoder{k: 8, r: 1}
	case fecTier6x2:
		m.enc = encoder{k: 6, r: 2}
	default:
		return false
	}
	return true
}

// A failed trial remains pending until the writer and parity queue drain.
func (s *session) retryFECRollback() {
	st := s.fecAuto
	if st == nil || !st.rollbackPending || !s.switchFECTierInternal(st.trialPrevTier) {
		return
	}
	st.rollbackPending = false
	st.tier = st.trialPrevTier
	st.bad8, st.bad6, st.goodDown, st.rttHigh = 0, 0, 0, 0
	s.quality.setSwitchReason("fec:rollback")
}

func (s *session) fecTick(now time.Time) {
	if s.fecPolicy != fecPolicyAuto || s.fecAuto == nil || s.m2 == nil || s.quality == nil {
		return
	}
	st := s.fecAuto
	if st.rollbackPending {
		s.retryFECRollback()
		return
	}
	if !st.tierSynced {
		st.tier = s.fecTier()
		st.tierSynced = true
	}
	if now.Before(st.nextAt) {
		return
	}
	st.nextAt = now.Add(fecDecisionInterval)
	q := s.quality
	samples := q.totalSamples - st.lastSamples
	if samples < fecDecisionSamples {
		// Keep accumulating until a mature 256-sample window exists.
		return
	}
	timeouts := q.totalTimeouts - st.lastTimeouts
	dretrans := uint64(s.statRetransmits.Load()) - st.lastRetransmits
	delivered := q.totalDelivered - st.lastDelivered
	elapsed := now.Sub(st.lastAt)
	if elapsed <= 0 {
		elapsed = fecDecisionInterval
	}
	st.lastSamples = q.totalSamples
	st.lastTimeouts = q.totalTimeouts
	st.lastRetransmits = uint64(s.statRetransmits.Load())
	st.lastDelivered = q.totalDelivered
	st.lastAt = now

	rate := float64(timeouts) / float64(samples)
	retransRate := float64(dretrans) / float64(samples)
	throughput := float64(delivered) / elapsed.Seconds()
	retrans := dretrans > 0

	// Track the lowest observed path RTT and whether every active path is
	// sustained above 1.5x that baseline.
	var minRTT, maxP50 time.Duration
	for _, p := range s.m2.active {
		if p == nil || p.down {
			continue
		}
		rep, ok := q.pathReport(p.id, now)
		if !ok || !rep.Known {
			continue
		}
		if rep.MinRTT > 0 && (minRTT == 0 || rep.MinRTT < minRTT) {
			minRTT = rep.MinRTT
		}
		if rep.RTTP50 > maxP50 {
			maxP50 = rep.RTTP50
		}
	}
	if st.baselineRTT == 0 && minRTT > 0 {
		st.baselineRTT = minRTT
	}
	rttInflated := st.baselineRTT > 0 && maxP50 > st.baselineRTT*3/2
	if rttInflated {
		st.rttHigh++
	} else {
		st.rttHigh = 0
	}
	upgradeBlocked := st.rttHigh >= 2

	// Roll back an upgrade if retransmissions did not fall and effective
	// throughput worsened after the trial window.
	if st.trialActive {
		st.trialActive = false
		if retransRate >= st.trialRetransRate && throughput < st.trialThroughput {
			st.rollbackPending = true
			s.retryFECRollback()
			return
		}
	}

	switch st.tier {
	case fecTierOff:
		if rate > fecUpgrade8Rate && retrans {
			st.bad8++
		} else {
			st.bad8 = 0
		}
		st.bad6 = 0
		st.goodDown = 0
		if st.bad8 >= fecUpgradeWindows && !upgradeBlocked {
			if s.upgradeFEC(fecTier8x1, retransRate, throughput) {
				return
			}
		}
	case fecTier8x1:
		if rate > fecUpgrade6Rate && retrans {
			st.bad6++
		} else {
			st.bad6 = 0
		}
		st.bad8 = 0
		if rate < fecUpgrade8Rate/2 {
			st.goodDown++
		} else {
			st.goodDown = 0
		}
		if st.bad6 >= fecUpgradeWindows && !upgradeBlocked {
			if s.upgradeFEC(fecTier6x2, retransRate, throughput) {
				return
			}
		}
		if st.goodDown >= fecDowngradeWindows {
			if s.switchFECTierInternal(fecTierOff) {
				st.tier = fecTierOff
				st.bad8, st.bad6, st.goodDown, st.rttHigh = 0, 0, 0, 0
				s.quality.setSwitchReason("fec:downgrade")
			}
		}
	case fecTier6x2:
		st.bad8, st.bad6 = 0, 0
		if rate < fecUpgrade6Rate/2 {
			st.goodDown++
		} else {
			st.goodDown = 0
		}
		if st.goodDown >= fecDowngradeWindows {
			if s.switchFECTierInternal(fecTier8x1) {
				st.tier = fecTier8x1
				st.bad8, st.bad6, st.goodDown, st.rttHigh = 0, 0, 0, 0
				s.quality.setSwitchReason("fec:downgrade")
			}
		}
	}
}

func (s *session) upgradeFEC(tier fecTier, retransRate, throughput float64) bool {
	st := s.fecAuto
	if !s.switchFECTierInternal(tier) {
		// Busy: keep counters so the next decision retries the upgrade.
		return false
	}
	st.trialPrevTier = st.tier
	st.tier = tier
	st.trialActive = true
	st.trialRetransRate = retransRate
	st.trialThroughput = throughput
	st.bad8, st.bad6, st.goodDown, st.rttHigh = 0, 0, 0, 0
	s.quality.setSwitchReason("fec:upgrade")
	return true
}
