//go:build linux && (with_kcp_over_tcp || with_udpx)

// Adapted from filefox/kcp-over-tcp v1.0.0 (AGPL-3.0), 2026-12-16. Local imports and build constraints.
package crypto

// ReplayWindow implements a 128-bit sliding anti-replay window for monotonically
// increasing 64-bit packet counters starting from 1.
// Check is read-only so unauthenticated packets cannot poison window state.
type ReplayWindow struct {
	maxSeq uint64
	lo     uint64 // offsets [0..63] behind maxSeq
	hi     uint64 // offsets [64..127] behind maxSeq
}

func (w *ReplayWindow) Check(counter uint64) bool {
	if counter == 0 {
		return false
	}
	if w.maxSeq == 0 || counter > w.maxSeq {
		return true
	}
	diff := w.maxSeq - counter
	if diff >= 128 {
		return false
	}
	if diff < 64 {
		return (w.lo & (uint64(1) << diff)) == 0
	}
	return (w.hi & (uint64(1) << (diff - 64))) == 0
}

func (w *ReplayWindow) Accept(counter uint64) {
	if counter == 0 {
		return
	}
	if w.maxSeq == 0 {
		w.maxSeq = counter
		w.lo = 1
		w.hi = 0
		return
	}
	if counter > w.maxSeq {
		shift := counter - w.maxSeq
		switch {
		case shift >= 128:
			w.lo = 1
			w.hi = 0
		case shift >= 64:
			w.hi = w.lo << (shift - 64)
			w.lo = 1
		default:
			w.hi = (w.hi << shift) | (w.lo >> (64 - shift))
			w.lo = (w.lo << shift) | 1
		}
		w.maxSeq = counter
		return
	}
	diff := w.maxSeq - counter
	if diff >= 128 {
		return
	}
	if diff < 64 {
		w.lo |= uint64(1) << diff
	} else {
		w.hi |= uint64(1) << (diff - 64)
	}
}
