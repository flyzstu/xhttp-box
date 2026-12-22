//go:build with_udpx

package session

import (
	"time"
)

const (
	probeInterval       = 2 * time.Second
	probeSuccessNeeded  = 8
	adaptiveWindowBad   = 3
	adaptiveRTTBad      = 3
	adaptiveTrialSample = 64
	adaptiveTrialGood   = 5
	adaptiveMinTol      = 0.02
)

type adaptiveMode uint8

const (
	adaptiveHealthy adaptiveMode = iota
	adaptiveDegraded
	adaptiveTrial
)

type routeAdaptive struct {
	mode            adaptiveMode
	probeAt         time.Time
	probeStreak     int
	probeSamples    int
	probeWindow     [probeSuccessNeeded]bool
	trialWindowSec  int64
	trialAllow      int
	trialWindowSent int
	trialSamples    int
	trialAcked      int
	trialTimeouts   int
	trialWinAcked   int
	trialWinTimeout int
	goodWindows     int
	badWindows      int
	rttBadWindows   int
}

type sendClass uint8

const (
	classControl sendClass = iota
	classData
)

func (s *session) adaptiveOn() bool {
	return s.m2 != nil && s.m2.strategy == strategyAdaptive && len(s.m2.active) > 1
}

// activateAdaptive wires quality accounting and the one-second decision timer
// when adaptive scheduling becomes active. It refuses silently on a single
// path so the old round-robin behavior is preserved.
func (s *session) activateAdaptive() {
	if s.m2 == nil {
		return
	}
	if s.adaptiveOn() || s.m2.explore || s.fecPolicy == fecPolicyAuto {
		if s.quality == nil {
			s.quality = newQualityTracker(s.clock.Now())
		}
		if s.decisionAt.IsZero() {
			s.decisionAt = s.clock.Now().Add(time.Second)
		}
		s.activateExplore()
		return
	}
	if !s.qualityExplicit && s.quality != nil && s.fecPolicy != fecPolicyAuto {
		s.quality = nil
		s.decisionAt = time.Time{}
	}
}

// adaptive eligibility is read-only so pacingWaitAt never advances the
// round-robin cursor or consumes a probe/trial allowance.
func (s *session) routeEligible(p *route, now time.Time, class sendClass) (bool, time.Duration) {
	if !routeAvailable(p, now) {
		if p != nil && !p.retryAt.IsZero() && p.retryAt.After(now) {
			return false, p.retryAt.Sub(now)
		}
		return false, 0
	}
	if !s.adaptiveOn() || class == classControl {
		return true, 0
	}
	switch p.adaptive.mode {
	case adaptiveDegraded:
		if now.Before(p.adaptive.probeAt) {
			return false, p.adaptive.probeAt.Sub(now)
		}
		return true, 0
	case adaptiveTrial:
		sec := now.Unix()
		allow := p.adaptive.trialAllow
		if allow <= 0 {
			allow = 4
		}
		sent := p.adaptive.trialWindowSent
		if p.adaptive.trialWindowSec != sec {
			sent = 0
		}
		if sent >= allow {
			next := time.Unix(sec+1, 0)
			wait := next.Sub(now)
			if wait <= 0 {
				wait = time.Second
			}
			return false, wait
		}
		return true, 0
	default:
		return true, 0
	}
}

func (s *session) routeSelected(p *route, now time.Time, class sendClass) bool {
	if !s.adaptiveOn() || class != classData {
		return false
	}
	switch p.adaptive.mode {
	case adaptiveDegraded:
		p.adaptive.probeAt = now.Add(probeInterval)
		return true
	case adaptiveTrial:
		sec := now.Unix()
		if p.adaptive.trialWindowSec != sec {
			p.adaptive.trialWindowSec = sec
			p.adaptive.trialWindowSent = 0
		}
		p.adaptive.trialWindowSent++
		if p.adaptive.trialAllow <= 0 {
			p.adaptive.trialAllow = 4
		}
		return false
	}
	return false
}

func (s *session) adaptiveTick(now time.Time) {
	if s.m2 == nil || s.m2.strategy != strategyAdaptive || len(s.m2.active) <= 1 {
		return
	}
	if s.quality == nil {
		return
	}
	if s.m2.explore {
		s.exploreTick(now)
	}
	samples := make([]adaptiveSample, 0, len(s.m2.active))
	baseline := 1.0
	anyKnown := false
	for _, p := range s.m2.active {
		if p == nil || p.down || p.retired {
			continue
		}
		rep, ok := s.quality.pathReport(p.id, now)
		if !ok {
			rep = PathQuality{ID: p.id}
		}
		samples = append(samples, adaptiveSample{p: p, report: rep, known: ok && rep.Known})
		if !rep.Known {
			continue
		}
		if !anyKnown || rep.TimeoutRate < baseline {
			baseline = rep.TimeoutRate
		}
		anyKnown = true
	}
	if !anyKnown {
		// No route has enough mature samples yet: keep the current state and
		// do not manufacture traffic for the window.
		return
	}
	tol := adaptiveMinTol
	if 0.25*baseline > tol {
		tol = 0.25 * baseline
	}
	for i := range samples {
		p := samples[i].p
		rep := samples[i].report
		if s.m2.explore && p == s.m2.exploreCandidate {
			continue
		}
		switch p.adaptive.mode {
		case adaptiveHealthy:
			if !samples[i].known {
				continue
			}
			if rep.TimeoutRate > baseline+2*tol {
				p.adaptive.badWindows++
			} else {
				p.adaptive.badWindows = 0
			}
			inflated := rep.MinRTT > 0 && rep.RTTP50 > rep.MinRTT*3/2
			if inflated && hasHealthyAlternative(samples, p) {
				p.adaptive.rttBadWindows++
			} else {
				p.adaptive.rttBadWindows = 0
			}
			if p.adaptive.badWindows >= adaptiveWindowBad || p.adaptive.rttBadWindows >= adaptiveRTTBad {
				reason := "timeout"
				if p.adaptive.rttBadWindows >= adaptiveRTTBad {
					reason = "rtt_inflation"
				}
				s.degradeRoute(p, reason, now)
			}
		case adaptiveTrial:
			s.evaluateTrial(p, now, rep, baseline, tol)
		}
	}
}

type adaptiveSample struct {
	p      *route
	report PathQuality
	known  bool
}

func hasHealthyAlternative(samples []adaptiveSample, self *route) bool {
	for _, s := range samples {
		if s.p == self {
			continue
		}
		if s.p.adaptive.mode == adaptiveHealthy && s.known {
			return true
		}
	}
	return false
}

func (s *session) degradeRoute(p *route, reason string, now time.Time) {
	a := &p.adaptive
	a.mode = adaptiveDegraded
	a.probeStreak = 0
	a.probeSamples = 0
	a.probeAt = now
	a.badWindows = 0
	a.rttBadWindows = 0
	a.trialSamples = 0
	a.goodWindows = 0
	a.trialAllow = 0
	a.trialWinAcked = 0
	a.trialWinTimeout = 0
	if s.quality != nil {
		s.quality.setSwitchReason("degrade:" + reason)
	}
}

func (s *session) evaluateTrial(p *route, now time.Time, rep PathQuality, baseline, tol float64) {
	a := &p.adaptive
	sec := now.Unix()
	if a.trialWindowSec != sec {
		if a.trialWindowSec != 0 && a.trialWinAcked+a.trialWinTimeout > 0 {
			samples := a.trialWinAcked + a.trialWinTimeout
			rate := float64(a.trialWinTimeout) / float64(samples)
			inflated := rep.MinRTT > 0 && rep.RTTP95 > rep.MinRTT*3/2
			if rate <= baseline+tol && !inflated {
				a.goodWindows++
			} else {
				a.goodWindows = 0
			}
			if rate > baseline+2*tol && samples >= 8 {
				s.degradeRoute(p, "trial_failed", now)
				if s.quality != nil {
					s.quality.resetPath(p.id, p.generation)
				}
				return
			}
			if a.trialAllow <= 0 {
				a.trialAllow = 4
			} else if a.trialAllow < adaptiveTrialSample {
				a.trialAllow *= 2
				if a.trialAllow > adaptiveTrialSample {
					a.trialAllow = adaptiveTrialSample
				}
			}
		}
		a.trialWindowSec = sec
		a.trialWindowSent = 0
		a.trialWinAcked = 0
		a.trialWinTimeout = 0
	}
	if a.trialSamples >= adaptiveTrialSample && a.goodWindows >= adaptiveTrialGood {
		a.mode = adaptiveHealthy
		a.badWindows = 0
		a.rttBadWindows = 0
		a.goodWindows = 0
		a.probeStreak = 0
		a.trialSamples = 0
		a.trialAllow = 0
		if s.quality != nil {
			s.quality.setSwitchReason("recover:trial")
			s.quality.resetPath(p.id, p.generation)
		}
	}
}

func (s *session) routeForPath(path uint16) *route {
	if s.m2 == nil {
		return nil
	}
	return s.m2.routes[path]
}

// adaptiveAck feeds a first timely confirmation to probe/trial state.
func (s *session) adaptiveAck(rec *sendRecord, rtt time.Duration, now time.Time) {
	if s.m2 == nil || rec.route == nil || rec.lost || rec.adaptiveSettled {
		return
	}
	rec.adaptiveSettled = true
	p := rec.route
	if rec.probe {
		rec.probeSettled = true
		s.probeResult(p, true, rtt, now)
		return
	}
	if p.adaptive.mode == adaptiveTrial && !rec.qLate {
		p.adaptive.trialSamples++
		p.adaptive.trialAcked++
		p.adaptive.trialWinAcked++
	}
}

// adaptiveLoss feeds a loss settlement to probe/trial state. It is called
// once per record.
func (s *session) adaptiveLoss(rec *sendRecord, now time.Time) {
	if s.m2 == nil || rec.route == nil || rec.adaptiveSettled {
		return
	}
	rec.adaptiveSettled = true
	p := rec.route
	if rec.probe {
		rec.probeSettled = true
		s.probeResult(p, false, 0, now)
		return
	}
	if p.adaptive.mode == adaptiveTrial {
		p.adaptive.trialSamples++
		p.adaptive.trialTimeouts++
		p.adaptive.trialWinTimeout++
	}
}

func (s *session) probeResult(p *route, timely bool, rtt time.Duration, now time.Time) {
	a := &p.adaptive
	switch a.mode {
	case adaptiveDegraded:
		if timely {
			threshold := 2 * minRTO
			if s.quality != nil {
				if rep, ok := s.quality.pathReport(p.id, now); ok && rep.MinRTT > 0 {
					threshold = max(threshold, 2*rep.MinRTT)
				}
			} else if p.srtt > 0 {
				threshold = max(threshold, 2*p.srtt)
			}
			if rtt > threshold {
				timely = false
			}
		}
		if !timely {
			a.probeStreak = 0
			a.probeSamples = 0
			return
		}
		a.probeStreak++
		if a.probeStreak >= probeSuccessNeeded {
			a.mode = adaptiveTrial
			a.probeStreak = 0
			a.probeSamples = 0
			a.trialWindowSec = now.Unix()
			a.trialAllow = 4
			a.trialWindowSent = 0
			a.trialSamples = 0
			a.trialAcked = 0
			a.trialTimeouts = 0
			a.trialWinAcked = 0
			a.trialWinTimeout = 0
			a.goodWindows = 0
			if s.quality != nil {
				s.quality.resetPath(p.id, p.generation)
				s.quality.setSwitchReason("trial")
			}
		}
	case adaptiveTrial:
		if !timely {
			s.degradeRoute(p, "probe_failed", now)
		}
	}
}

// activateExplore initializes the local 4-stripe experiment when configured
// and enough established stripes exist. No wire extension is used: the
// candidate is one of the negotiated stripes.
func (s *session) activateExplore() {
	if s.m2 == nil || !s.m2.explore || s.m2.exploreInit {
		return
	}
	if len(s.m2.active) < 4 {
		s.m2.explore = false
		s.clearExplore()
		return
	}
	s.m2.exploreInit = true
	cand := s.m2.active[len(s.m2.active)-1]
	s.m2.exploreCandidate = cand
	now := s.clock.Now()
	cand.adaptive.mode = adaptiveTrial
	cand.adaptive.trialAllow = 16
	cand.adaptive.trialWindowSec = now.Unix()
	cand.adaptive.goodWindows = 0
}

func (s *session) clearExplore() {
	if s.m2 == nil {
		return
	}
	if c := s.m2.exploreCandidate; c != nil {
		c.adaptive = routeAdaptive{}
	}
	s.m2.exploreCandidate = nil
	s.m2.exploreInit = false
}

// exploreTick implements the independent candidate experiment: one candidate
// is test-loaded with limited trial quota; after three mature windows strictly
// better than the worst business path it replaces that path, with a 30s
// cooldown and generation-scoped quality reset on every switch.
func (s *session) exploreTick(now time.Time) {
	if s.m2 == nil || !s.m2.explore || s.quality == nil {
		return
	}
	if !s.m2.exploreInit {
		s.activateExplore()
		if !s.m2.exploreInit {
			return
		}
	}
	cand := s.m2.exploreCandidate
	if cand == nil {
		return
	}
	if now.Before(s.m2.exploreCooldown) {
		return
	}
	if s.quality == nil || cand.down {
		return
	}
	rep, ok := s.quality.pathReport(cand.id, now)
	if !ok || !rep.Known {
		return
	}
	var worst *route
	var worstRate float64
	for _, p := range s.m2.active {
		if p == cand || p.down || p.retired {
			continue
		}
		r, ok := s.quality.pathReport(p.id, now)
		if !ok || !r.Known {
			continue
		}
		if worst == nil || r.TimeoutRate > worstRate {
			worst = p
			worstRate = r.TimeoutRate
		}
	}
	if worst == nil {
		return
	}
	if rep.TimeoutRate+0.02 < worstRate {
		cand.adaptive.goodWindows++
	} else {
		cand.adaptive.goodWindows = 0
	}
	if cand.adaptive.goodWindows < 3 {
		return
	}
	// Promote the candidate and demote the worst business path into the
	// candidate slot, resetting samples by a new generation.
	cand.adaptive = routeAdaptive{}
	s.quality.resetPath(cand.id, cand.generation)
	worst.adaptive = routeAdaptive{mode: adaptiveTrial, trialAllow: 16, trialWindowSec: now.Unix()}
	s.quality.resetPath(worst.id, worst.generation)
	s.m2.exploreCandidate = worst
	s.m2.exploreCooldown = now.Add(30 * time.Second)
	s.quality.setSwitchReason("explore:promote")
}
