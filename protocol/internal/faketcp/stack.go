//go:build linux && (with_kcp_over_tcp || with_udpx)

// Adapted from filefox/kcp-over-tcp v1.4.1 (AGPL-3.0), 2026-12-20. Local imports and build constraints.
package faketcp

import (
	"strings"
	"sync/atomic"

	"github.com/sagernet/sing-box/protocol/internal/packet"
)

// tcpStackProfile captures OS-realistic L3/L4 TCP stack parameters used during
// the Fake-TCP handshake and data transfer (TTL, Window Scale, SYN window,
// receive-buffer auto-tuning bounds, and SYN option ordering).
type tcpStackProfile struct {
	ttl       uint8
	wscale    uint8
	synWinV4  uint16
	synWinV6  uint16
	initWinV4 uint32
	initWinV6 uint32
	maxWin    uint32
}

var (
	// Windows desktop profile matching Chrome/Firefox desktop TLS ClientHello fingerprints.
	// Initial post-handshake window is sized for high-BDP Brutal bursts (8 MiB per pipe,
	// auto-tuning to ~16 MiB) so strict stateful nf_conntrack / cloud firewalls never drop
	// initial full-rate flights as out-of-window.
	clientProfileWindows = tcpStackProfile{
		ttl:       128,
		wscale:    8,
		synWinV4:  packet.LinuxSYNWindowV4, // 64240
		synWinV6:  packet.LinuxSYNWindowV6, // 64800
		initWinV4: 8 << 20,                 // 8 MiB (scaled 32768)
		initWinV6: 8 << 20,                 // 8 MiB (scaled 32768)
		maxWin:    65535 << 8,              // ~16 MiB
	}
	// macOS desktop profile matching Safari TLS ClientHello fingerprints.
	clientProfileDarwin = tcpStackProfile{
		ttl:       64,
		wscale:    6,
		synWinV4:  65535,
		synWinV6:  65535,
		initWinV4: 2 << 20,    // 2 MiB (scaled 32768)
		initWinV6: 2 << 20,    // 2 MiB (scaled 32768)
		maxWin:    65535 << 6, // ~4 MiB
	}
	// Linux server profile (WScale=7, SYN-ACK IP ID=0, 4 MiB -> 8 MiB high-BDP auto-tuning).
	serverProfileLinux = tcpStackProfile{
		ttl:       64,
		wscale:    7,
		synWinV4:  packet.LinuxSYNWindowV4, // 64240
		synWinV6:  packet.LinuxSYNWindowV6, // 64800
		initWinV4: 4 << 20,                 // 4 MiB (scaled 32768)
		initWinV6: 4 << 20,                 // 4 MiB (scaled 32768)
		maxWin:    65535 << 7,              // ~8 MiB
	}
)

func clientStackProfile(fingerprint string) tcpStackProfile {
	if strings.EqualFold(strings.TrimSpace(fingerprint), "safari") {
		return clientProfileDarwin
	}
	return clientProfileWindows
}

func (p tcpStackProfile) synWindow(isV6 bool) uint16 {
	if isV6 {
		return p.synWinV6
	}
	return p.synWinV4
}

func (p tcpStackProfile) initWindow(isV6 bool) uint32 {
	if isV6 {
		return p.initWinV6
	}
	return p.initWinV4
}

func mssForFamily(isV6 bool) uint16 {
	if isV6 {
		return packet.MaxTCPPayloadV6 // 1440
	}
	return packet.MaxTCPPayload // 1460
}

// buildClientSYNOptions returns 12-byte 4-byte-aligned TCP SYN options matching
// the client's OS stack fingerprint (MSS, NOP, WScale, NOP, NOP, SACKPerm).
func buildClientSYNOptions(p tcpStackProfile, isV6 bool) [12]byte {
	mss := mssForFamily(isV6)
	return [12]byte{
		0x02, 0x04, byte(mss >> 8), byte(mss), // MSS
		0x01,                 // NOP
		0x03, 0x03, p.wscale, // Window Scale
		0x01, 0x01, // NOP, NOP
		0x04, 0x02, // SACK Permitted
	}
}

// buildServerSYNACKOptions writes Linux-ordered TCP SYN-ACK options into dst,
// echoing only the options offered by the client's SYN (RFC 7323 / RFC 2018):
// MSS -> [NOP, NOP, SACKPerm] -> [NOP, WScale(7)].
// Always returns a 4-byte-aligned slice of dst (length 4, 8, or 12).
func buildServerSYNACKOptions(dst []byte, peer packet.TCPOffer, isV6 bool) []byte {
	mss := mssForFamily(isV6)
	out := dst[:0]
	out = append(out, 0x02, 0x04, byte(mss>>8), byte(mss))
	if peer.SACK {
		out = append(out, 0x01, 0x01, 0x04, 0x02)
	}
	if peer.Scale >= 0 {
		out = append(out, 0x01, 0x03, 0x03, serverProfileLinux.wscale)
	}
	return out
}

func dynamicTCPWindow(rxLen, rxCap int, seq uint32) uint16 {
	// Vary window naturally like a real OS socket receive buffer (never frozen at 65535).
	base := uint32(packet.DefaultWindow)
	if rxCap > 0 && rxLen > 0 {
		used := (uint32(rxLen) * 16384) / uint32(rxCap)
		if used < base-8192 {
			base -= used
		}
	}
	// Add gentle low-order jitter (~0..2048) tied to sequence progression.
	jitter := ((seq >> 4) ^ (seq >> 12)) & 0x07FF
	if base > 4096+jitter {
		base -= jitter
	}
	return uint16(base)
}

// tcpWindowTracker models an OS TCP receive buffer with lock-free auto-tuning
// (doubling up to maxWin as data arrives, subtracting recent unread bytes when
// emitting segments, and shifting by the RFC 7323 negotiated Window Scale).
// All hot-path operations are lock-free and zero-allocation.
type tcpWindowTracker struct {
	scale  atomic.Uint32 // negotiated shift [0..14]
	win    atomic.Uint32 // current unscaled receive buffer size in bytes
	maxWin atomic.Uint32 // maximum auto-tuned receive buffer size in bytes
	unread atomic.Uint32 // bytes received since last advertised TX
	tuned  atomic.Uint32 // bytes received since last auto-tune step
}

func (w *tcpWindowTracker) init(initWin, maxWin uint32, scale uint8) {
	if scale == 0 {
		if initWin > 0xFFFF {
			initWin = 0xFFFF
		}
		if maxWin > 0xFFFF {
			maxWin = 0xFFFF
		}
	}
	w.scale.Store(uint32(scale))
	w.win.Store(initWin)
	w.maxWin.Store(maxWin)
	w.unread.Store(0)
	w.tuned.Store(0)
}

// setNegotiatedScale finalizes the effective Window Scale after seeing the peer's SYN/SYN-ACK.
// Per RFC 7323, if the peer did not offer Window Scale (peerScale < 0), scaling is disabled.
func (w *tcpWindowTracker) setNegotiatedScale(localScale uint8, peerScale int8) {
	eff := localScale
	if peerScale < 0 {
		eff = 0
	}
	w.scale.Store(uint32(eff))
	if eff == 0 {
		if cur := w.win.Load(); cur > 0xFFFF {
			w.win.Store(0xFFFF)
		}
		if cur := w.maxWin.Load(); cur > 0xFFFF {
			w.maxWin.Store(0xFFFF)
		}
	}
}

// onRecv records n received payload bytes and grows the receive buffer smoothly
// up to maxWin once half the current window has been received (OS auto-tuning).
func (w *tcpWindowTracker) onRecv(n uint32) {
	if n == 0 {
		return
	}
	w.unread.Add(n)
	curWin := w.win.Load()
	maxWin := w.maxWin.Load()
	if curWin == 0 || curWin >= maxWin {
		return
	}
	if w.tuned.Add(n) >= curWin/2 {
		next := curWin * 2
		if next > maxWin || next < curWin {
			next = maxWin
		}
		if w.win.CompareAndSwap(curWin, next) {
			w.tuned.Store(0)
		}
	}
}

// windowBytes returns the current unscaled receive window in bytes.
func (w *tcpWindowTracker) windowBytes() uint32 {
	if cur := w.win.Load(); cur > 0 {
		return cur
	}
	return packet.DefaultWindowSize
}

// advertise returns the 16-bit scaled TCP window header value for the next outgoing segment.
func (w *tcpWindowTracker) advertise(rxLen, rxCap int, seq uint32) uint16 {
	curWin := w.win.Load()
	if curWin == 0 {
		return dynamicTCPWindow(rxLen, rxCap, seq)
	}
	unread := w.unread.Swap(0)
	if capDrop := curWin / 4; unread > capDrop {
		unread = capDrop
	}
	free := curWin - unread
	// Reflect actual rxCh queue occupancy gently (up to 1/4 of free space).
	if rxCap > 0 && rxLen > 0 {
		qDrop := (uint64(free) * uint64(rxLen)) / uint64(rxCap*4)
		if uint32(qDrop) < free/2 {
			free -= uint32(qDrop)
		}
	}
	scale := uint8(w.scale.Load())
	var scaled uint32
	if scale > 0 {
		scaled = free >> scale
	} else {
		scaled = free
	}
	if scaled > 0xFFFF {
		scaled = 0xFFFF
	}
	// Gentle low-order fluctuation (~0..31 scaled units) when buffer is well above floor.
	jitter := ((seq >> 6) ^ (seq >> 14)) & 0x1F
	if scaled > 64+jitter {
		scaled -= jitter
	}
	if scaled == 0 {
		scaled = 1
	}
	return uint16(scaled)
}
