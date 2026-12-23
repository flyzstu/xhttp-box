//go:build linux && (with_kcp_over_tcp || with_udpx)

// Adapted from filefox/kcp-over-tcp v1.0.0 (AGPL-3.0), 2026-12-16. Local imports and build constraints.
package faketcp

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/sagernet/sing-box/protocol/internal/crypto"
	"github.com/sagernet/sing-box/protocol/internal/packet"
)

// readerPledges holds the reader signals waiting for a queued frame. An
// Append that lands after the frame was handed over would never fire, so
// delivery drains the set first and Append reports whether its pledge is still
// live.
type readerPledges struct {
	mu     sync.Mutex
	active map[uint64]func()
}

func (p *readerPledges) Append(id uint64, fn func()) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.active == nil {
		p.active = make(map[uint64]func())
	}
	p.active[id] = fn
	return true
}

// Remove reports whether id was still pledged; the caller fires it only then.
func (p *readerPledges) Remove(id uint64) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if _, ok := p.active[id]; !ok {
		return false
	}
	delete(p.active, id)
	return true
}

// drain pledges every pending signal and empties the set, so a frame handed
// over wakes all of them exactly once.
func (p *readerPledges) drain() {
	p.mu.Lock()
	pending := make([]func(), 0, len(p.active))
	for _, fn := range p.active {
		pending = append(pending, fn)
	}
	clear(p.active)
	p.mu.Unlock()
	for _, fn := range pending {
		fn()
	}
}

// rxWakeInterval bounds how long a reader waits for the next frame: the rx
// queue has no waiter of its own, and a polling read must not spin.
const rxWakeInterval = 2 * time.Millisecond

var (
	ErrPeerReset      = errors.New("faketcp peer reset")
	ErrConnClosed     = errors.New("faketcp connection closed")
	ErrHandshakeFail  = errors.New("faketcp handshake failed")
	ErrUnknownPeer    = errors.New("faketcp unknown peer")
	ErrDeadlineExceed = &timeoutError{}
)

type timeoutError struct{}

func (e *timeoutError) Error() string   { return "i/o timeout" }
func (e *timeoutError) Timeout() bool   { return true }
func (e *timeoutError) Temporary() bool { return true }

// Hooks provides optional lock-free metric callbacks for TX, RX, and auth/replay drops.
type Hooks struct {
	OnTx func(bytes int)
	OnRx func(bytes int)
	// OnWireTx and OnWireRx report whole frame lengths, encrypted header and
	// parity shards included; OnTx and OnRx count payload only.
	OnWireTx   func(bytes int)
	OnWireRx   func(bytes int)
	OnAuthDrop func()
	OnClose    func(err error)
	// OnFrame reports every written data frame as one pair, so a caller can
	// relate payload to wire without inferring it from unrelated totals.
	OnFrame func(wireBytes int, payloadBytes int)
}

type PeerKey struct {
	IP   netip.Addr
	Port uint16
}

// PeerAddr implements net.Addr for Fake-TCP peers (IPv4 or IPv6).
type PeerAddr struct {
	IP   netip.Addr
	Port uint16
	str  string
}

func NewPeerAddr(ip netip.Addr, port uint16) *PeerAddr {
	ip = ip.Unmap()
	return &PeerAddr{
		IP:   ip,
		Port: port,
		str:  netip.AddrPortFrom(ip, port).String(),
	}
}

func (a *PeerAddr) Network() string { return "faketcp" }
func (a *PeerAddr) String() string {
	if a.str != "" {
		return a.str
	}
	return netip.AddrPortFrom(a.IP, a.Port).String()
}

func (a *PeerAddr) Key() PeerKey {
	return PeerKey{IP: a.IP, Port: a.Port}
}

func maxPlaintextForTemplate(c *crypto.SessionCipher, tpl *packet.HeaderTemplate) int {
	m := c.MaxPlaintextLen()
	if tpl.IsIPv6() {
		m -= packet.IPv6HeaderLen - packet.IPv4HeaderLen
	}
	return m
}

// SeqAfter reports whether sequence number a is strictly after b in RFC 1982 32-bit serial arithmetic.
func SeqAfter(a, b uint32) bool {
	return int32(a-b) > 0
}

// SeqInWindow reports whether seq lies in [rcvNxt, rcvNxt + win] modulo 2^32.
func SeqInWindow(seq, rcvNxt, win uint32) bool {
	return uint32(seq-rcvNxt) <= win
}

func cryptoRandUint32() uint32 {
	var b [4]byte
	_, _ = rand.Read(b[:])
	return binary.BigEndian.Uint32(b[:])
}

func randomEphemeralPort() uint16 {
	// Ephemeral range [32768, 60999]
	const minPort = 32768
	const span = 60999 - minPort + 1
	return uint16(minPort + int(cryptoRandUint32()%span))
}

type rxItem struct {
	buf  *[packet.MaxFrameSize]byte
	n    int
	addr net.Addr
}

type deadlineSignal struct {
	mu      sync.Mutex
	dl      time.Time
	timer   *time.Timer
	expired chan struct{}
}

func newDeadlineSignal() *deadlineSignal {
	return &deadlineSignal{
		expired: make(chan struct{}),
	}
}

func (d *deadlineSignal) Set(t time.Time) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.timer != nil {
		d.timer.Stop()
		d.timer = nil
	}
	d.dl = t
	select {
	case <-d.expired:
		d.expired = make(chan struct{})
	default:
	}
	if t.IsZero() {
		return
	}
	dur := time.Until(t)
	if dur <= 0 {
		close(d.expired)
		return
	}
	ch := d.expired
	d.timer = time.AfterFunc(dur, func() {
		d.mu.Lock()
		defer d.mu.Unlock()
		if d.expired == ch {
			select {
			case <-ch:
			default:
				close(ch)
			}
		}
	})
}

func (d *deadlineSignal) Chan() <-chan struct{} {
	d.mu.Lock()
	ch := d.expired
	d.mu.Unlock()
	return ch
}

func (d *deadlineSignal) IsExpired() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return !d.dl.IsZero() && !time.Now().Before(d.dl)
}
