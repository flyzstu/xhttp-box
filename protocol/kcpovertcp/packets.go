//go:build linux && with_kcp_over_tcp

package kcpovertcp

import (
	"bytes"
	"context"
	"errors"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/protocol/kcpovertcp/internal/socks5"
	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
)

const (
	defaultMaxUDPDests    = 256
	defaultUDPIdleTimeout = 2 * time.Minute
)

var ErrUDPDestinationMismatch = errors.New("kcp-over-tcp: UDP destination mismatch within association")

type udpPacket struct {
	target  M.Socksaddr
	payload []byte
	err     error
}

// udpBindConn is a full-cone style local PacketConn: each destination gets its
// own server-side SOCKS stream and association, so a destination's peer scoping
// and session lifetime stay independent of every other destination.
type udpBindConn struct {
	open        func(ctx context.Context, cmd byte, target string) (net.Conn, error)
	ctx         context.Context
	cancel      context.CancelFunc
	close       chan struct{}
	inbox       chan udpPacket
	maxDests    int
	idleTimeout time.Duration

	mu            sync.RWMutex
	dest          map[string]*udpDest
	activeWriters map[*udpDest]struct{}
	readNotify    chan struct{}
	writeNotify   chan struct{}
	timeout       atomic.Int64
	readDeadline  atomic.Int64
	writeDeadline atomic.Int64
	closed        atomic.Bool
}

type udpDest struct {
	writeSem  chan struct{}
	conn      net.Conn
	done      chan struct{}
	loopDone  chan struct{}
	closeOnce sync.Once
	lastUse   atomic.Int64
}

func newUDPDest(conn net.Conn) *udpDest {
	sem := make(chan struct{}, 1)
	sem <- struct{}{}
	d := &udpDest{
		writeSem: sem,
		conn:     conn,
		done:     make(chan struct{}),
		loopDone: make(chan struct{}),
	}
	d.touch()
	return d
}

func (d *udpDest) close() {
	d.closeOnce.Do(func() {
		close(d.done)
		_ = d.conn.Close()
	})
}

// touch records activity so the idle clock follows real datagrams only.
func (d *udpDest) touch() { d.lastUse.Store(time.Now().UnixNano()) }

// Timeout and SetTimeout satisfy canceler.PacketConn.
func (c *udpBindConn) Timeout() time.Duration { return time.Duration(c.timeout.Load()) }

func (c *udpBindConn) SetTimeout(timeout time.Duration) bool {
	c.timeout.Store(int64(timeout))
	c.notifyReadDeadline()
	return true
}

func newUDPBindConn(ctx context.Context, open func(context.Context, byte, string) (net.Conn, error)) *udpBindConn {
	return newUDPBindConnWithLimits(ctx, open, defaultMaxUDPDests, defaultUDPIdleTimeout)
}

func newUDPBindConnWithLimits(ctx context.Context, open func(context.Context, byte, string) (net.Conn, error), maxDests int, idleTimeout time.Duration) *udpBindConn {
	if maxDests <= 0 {
		maxDests = defaultMaxUDPDests
	}
	if idleTimeout <= 0 {
		idleTimeout = defaultUDPIdleTimeout
	}
	// An association is opened by whichever copy leg fires first, and the
	// router cancels the connection context as soon as either leg returns:
	// opening therefore must not inherit that cancellation, while the bind conn
	// itself stops at Close.
	baseCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	c := &udpBindConn{
		open:          open,
		ctx:           baseCtx,
		cancel:        cancel,
		close:         make(chan struct{}),
		inbox:         make(chan udpPacket, 256),
		maxDests:      maxDests,
		idleTimeout:   idleTimeout,
		dest:          make(map[string]*udpDest),
		activeWriters: make(map[*udpDest]struct{}),
		readNotify:    make(chan struct{}),
		writeNotify:   make(chan struct{}),
	}
	go c.reapLoop()
	return c
}

func (c *udpBindConn) notifyReadDeadline() {
	c.mu.Lock()
	close(c.readNotify)
	c.readNotify = make(chan struct{})
	c.mu.Unlock()
}

func (c *udpBindConn) reapLoop() {
	interval := min(max(c.idleTimeout/2, 10*time.Millisecond), time.Minute)
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-c.close:
			return
		case <-ticker.C:
			c.evictIdle(time.Now())
		}
	}
}

func (c *udpBindConn) evictIdle(now time.Time) {
	cutoff := now.Add(-c.idleTimeout).UnixNano()
	var stale []*udpDest
	c.mu.Lock()
	for k, d := range c.dest {
		if d.lastUse.Load() < cutoff {
			stale = append(stale, d)
			delete(c.dest, k)
		}
	}
	c.mu.Unlock()
	for _, d := range stale {
		d.close()
	}
}

func (c *udpBindConn) destination(ctx context.Context, addr string) (*udpDest, error) {
	if c.closed.Load() {
		return nil, net.ErrClosed
	}
	c.mu.RLock()
	d := c.dest[addr]
	c.mu.RUnlock()
	if d != nil {
		return d, nil
	}
	conn, err := c.open(ctx, socks5.CmdUDP, addr)
	if err != nil {
		return nil, err
	}
	d = newUDPDest(conn)

	var evicted []*udpDest
	now := time.Now()
	cutoff := now.Add(-c.idleTimeout).UnixNano()

	c.mu.Lock()
	if c.closed.Load() {
		c.mu.Unlock()
		_ = conn.Close()
		return nil, net.ErrClosed
	}
	if old := c.dest[addr]; old != nil {
		// Another caller won the race; keep its association.
		c.mu.Unlock()
		_ = conn.Close()
		return old, nil
	}
	for k, existing := range c.dest {
		if existing.lastUse.Load() < cutoff {
			evicted = append(evicted, existing)
			delete(c.dest, k)
		}
	}
	for len(c.dest) >= c.maxDests {
		var oldestKey string
		var oldest *udpDest
		var oldestTime int64
		for k, existing := range c.dest {
			t := existing.lastUse.Load()
			if oldest == nil || t < oldestTime {
				oldestKey = k
				oldest = existing
				oldestTime = t
			}
		}
		if oldest == nil {
			break
		}
		evicted = append(evicted, oldest)
		delete(c.dest, oldestKey)
	}
	c.dest[addr] = d
	c.mu.Unlock()

	for _, old := range evicted {
		old.close()
	}
	go c.readLoop(d)
	return d, nil
}

func (c *udpBindConn) readLoop(d *udpDest) {
	defer close(d.loopDone)
	defer c.drop(d)
	raw := make([]byte, socks5.MaxUDPPayload)
	for {
		target, data, err := socks5.ReadUDPFrame(d.conn, raw)
		if err != nil {
			if errors.Is(err, socks5.ErrBufferTooSmall) || errors.Is(err, socks5.ErrUDPPayloadTooLarge) {
				select {
				case c.inbox <- udpPacket{err: err}:
				case <-d.done:
				case <-c.close:
				}
			}
			return
		}
		d.touch()
		pkt := udpPacket{
			target:  M.ParseSocksaddr(target),
			payload: bytes.Clone(data),
		}
		select {
		case c.inbox <- pkt:
		case <-d.done:
			return
		case <-c.close:
			return
		}
	}
}

func (c *udpBindConn) ReadFrom(b []byte) (int, net.Addr, error) {
	// FreeBytes is what a read fills; the destination buffer is the caller's own.
	p := buf.As(b)
	p.Resize(0, 0)
	target, err := c.ReadPacket(p)
	if err != nil {
		return 0, nil, err
	}
	return p.Len(), target, nil
}

// ReadPacket waits for one framed datagram from any active destination
// association, or returns net.ErrClosed when the bind connection closes.
func (c *udpBindConn) ReadPacket(buffer *buf.Buffer) (M.Socksaddr, error) {
	for {
		if c.closed.Load() {
			return M.Socksaddr{}, net.ErrClosed
		}
		c.mu.RLock()
		notify := c.readNotify
		c.mu.RUnlock()

		var deadline time.Time
		if dl := c.readDeadline.Load(); dl != 0 {
			deadline = time.Unix(0, dl)
		}
		if timeout := time.Duration(c.timeout.Load()); timeout > 0 {
			t := time.Now().Add(timeout)
			if deadline.IsZero() || t.Before(deadline) {
				deadline = t
			}
		}

		var timer *time.Timer
		var timeoutC <-chan time.Time
		if !deadline.IsZero() {
			rem := time.Until(deadline)
			if rem <= 0 {
				return M.Socksaddr{}, os.ErrDeadlineExceeded
			}
			timer = time.NewTimer(rem)
			timeoutC = timer.C
		}

		select {
		case <-c.close:
			if timer != nil {
				timer.Stop()
			}
			return M.Socksaddr{}, net.ErrClosed
		case <-timeoutC:
			return M.Socksaddr{}, E.Cause(os.ErrDeadlineExceeded, "read deadline exceeded")
		case <-notify:
			if timer != nil {
				timer.Stop()
			}
			continue
		case pkt := <-c.inbox:
			if timer != nil {
				timer.Stop()
			}
			if pkt.err != nil {
				return M.Socksaddr{}, pkt.err
			}
			if len(pkt.payload) > buffer.FreeLen() {
				return M.Socksaddr{}, socks5.ErrBufferTooSmall
			}
			_, _ = buffer.Write(pkt.payload)
			return pkt.target, nil
		}
	}
}

func (c *udpBindConn) WritePacket(buffer *buf.Buffer, destination M.Socksaddr) error {
	defer buffer.Release()
	_, err := c.WriteTo(buffer.Bytes(), destination)
	return err
}

func (c *udpBindConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	if c.closed.Load() {
		return 0, net.ErrClosed
	}
	if dl := c.writeDeadline.Load(); dl != 0 && !time.Unix(0, dl).After(time.Now()) {
		return 0, os.ErrDeadlineExceeded
	}

	// Watcher drives writeCtx cancellation for open() and d.writeSem wait only;
	// it never touches d.conn directly, so it cannot race with activeWriters.
	writeCtx, cancelWrite := context.WithCancelCause(c.ctx)
	watchStop := make(chan struct{})
	watchDone := make(chan struct{})
	go func() {
		defer close(watchDone)
		for {
			c.mu.RLock()
			notify := c.writeNotify
			c.mu.RUnlock()

			dlNano := c.writeDeadline.Load()
			var timer *time.Timer
			var timeoutC <-chan time.Time
			if dlNano != 0 {
				rem := time.Until(time.Unix(0, dlNano))
				if rem <= 0 {
					cancelWrite(os.ErrDeadlineExceeded)
					return
				}
				timer = time.NewTimer(rem)
				timeoutC = timer.C
			}

			select {
			case <-watchStop:
				if timer != nil {
					timer.Stop()
				}
				return
			case <-c.close:
				if timer != nil {
					timer.Stop()
				}
				cancelWrite(net.ErrClosed)
				return
			case <-timeoutC:
				cancelWrite(os.ErrDeadlineExceeded)
				return
			case <-notify:
				if timer != nil {
					timer.Stop()
				}
			}
		}
	}()
	stopWatch := func() {
		select {
		case <-watchStop:
		default:
			close(watchStop)
		}
		<-watchDone
		cancelWrite(nil)
	}

	target := addr.String()
	d, err := c.destination(writeCtx, target)
	if err != nil {
		cause := context.Cause(writeCtx)
		stopWatch()
		if errors.Is(cause, os.ErrDeadlineExceeded) {
			return 0, os.ErrDeadlineExceeded
		}
		return 0, err
	}

	select {
	case <-d.writeSem:
	case <-writeCtx.Done():
		cause := context.Cause(writeCtx)
		stopWatch()
		if errors.Is(cause, os.ErrDeadlineExceeded) {
			return 0, os.ErrDeadlineExceeded
		}
		return 0, writeCtx.Err()
	case <-d.done:
		stopWatch()
		return 0, net.ErrClosed
	}
	// Stop the pre-write watcher before touching d.conn or releasing writeSem.
	stopWatch()
	defer func() {
		d.writeSem <- struct{}{}
	}()

	// Register d and apply the current write deadline atomically under c.mu so
	// concurrent SetWriteDeadline calls cannot miss d or race with cleanup.
	c.mu.Lock()
	if c.closed.Load() {
		c.mu.Unlock()
		return 0, net.ErrClosed
	}
	var dl time.Time
	if dlNano := c.writeDeadline.Load(); dlNano != 0 {
		dl = time.Unix(0, dlNano)
		if !dl.After(time.Now()) {
			c.mu.Unlock()
			return 0, os.ErrDeadlineExceeded
		}
	}
	c.activeWriters[d] = struct{}{}
	_ = d.conn.SetWriteDeadline(dl)
	c.mu.Unlock()

	err = socks5.WriteUDPFrame(d.conn, target, b)

	c.mu.Lock()
	delete(c.activeWriters, d)
	_ = d.conn.SetWriteDeadline(time.Time{})
	c.mu.Unlock()

	if err != nil {
		// Always drop the association on any write error (including timeout) so
		// a partially-written frame on smux can never desynchronize the stream.
		c.drop(d)
		return 0, err
	}
	d.touch()
	return len(b), nil
}

// drop forgets a dead association so the next write reconnects it.
func (c *udpBindConn) drop(d *udpDest) {
	d.close()
	c.mu.Lock()
	for k, v := range c.dest {
		if v == d {
			delete(c.dest, k)
		}
	}
	c.mu.Unlock()
}

// association is the server half of a UDP stream: every datagram on the stream
// is routed by the single association that opened it, and the stream is
// released with it. One stream therefore never mixes destinations.
type association struct {
	conn      net.Conn
	readMu    sync.Mutex
	writeMu   sync.Mutex
	hasTarget bool
	target    M.Socksaddr
}

func (a *association) checkTargetLocked(dst M.Socksaddr) error {
	if !a.hasTarget {
		a.target = dst
		a.hasTarget = true
		return nil
	}
	if dst != a.target {
		_ = a.conn.Close()
		return E.Cause(ErrUDPDestinationMismatch, "got ", dst, ", expected ", a.target)
	}
	return nil
}

func (a *association) ReadPacket(buffer *buf.Buffer) (M.Socksaddr, error) {
	a.readMu.Lock()
	defer a.readMu.Unlock()
	target, data, err := socks5.ReadUDPFrame(a.conn, buffer.FreeBytes())
	if err != nil {
		return M.Socksaddr{}, err
	}
	dst := M.ParseSocksaddr(target)
	if err := a.checkTargetLocked(dst); err != nil {
		return M.Socksaddr{}, err
	}
	buffer.Truncate(len(data))
	return dst, nil
}

func (a *association) WritePacket(buffer *buf.Buffer, destination M.Socksaddr) error {
	defer buffer.Release()
	_, err := a.WriteTo(buffer.Bytes(), destination)
	return err
}

func (a *association) ReadFrom(b []byte) (int, net.Addr, error) {
	a.readMu.Lock()
	defer a.readMu.Unlock()
	target, data, err := socks5.ReadUDPFrame(a.conn, b)
	if err != nil {
		return 0, nil, err
	}
	dst := M.ParseSocksaddr(target)
	if err := a.checkTargetLocked(dst); err != nil {
		return 0, nil, err
	}
	return len(data), dst, nil
}

func (a *association) WriteTo(b []byte, addr net.Addr) (int, error) {
	a.writeMu.Lock()
	defer a.writeMu.Unlock()
	if err := socks5.WriteUDPFrame(a.conn, addr.String(), b); err != nil {
		return 0, err
	}
	return len(b), nil
}

func (a *association) Close() error                       { return a.conn.Close() }
func (a *association) LocalAddr() net.Addr                { return a.conn.LocalAddr() }
func (a *association) SetDeadline(t time.Time) error      { return a.conn.SetDeadline(t) }
func (a *association) SetReadDeadline(t time.Time) error  { return a.conn.SetReadDeadline(t) }
func (a *association) SetWriteDeadline(t time.Time) error { return a.conn.SetWriteDeadline(t) }

func (c *udpBindConn) Close() error {
	if c.closed.Swap(true) {
		return nil
	}
	c.cancel()
	close(c.close)
	c.mu.Lock()
	dests := make([]*udpDest, 0, len(c.dest))
	for _, d := range c.dest {
		dests = append(dests, d)
	}
	clear(c.dest)
	c.mu.Unlock()
	for _, d := range dests {
		d.close()
	}
	return nil
}

func (c *udpBindConn) LocalAddr() net.Addr { return M.Socksaddr{} }

func (c *udpBindConn) SetDeadline(t time.Time) error {
	_ = c.SetReadDeadline(t)
	_ = c.SetWriteDeadline(t)
	return nil
}

func (c *udpBindConn) SetReadDeadline(t time.Time) error {
	if t.IsZero() {
		c.readDeadline.Store(0)
	} else {
		c.readDeadline.Store(t.UnixNano())
	}
	c.notifyReadDeadline()
	return nil
}

func (c *udpBindConn) SetWriteDeadline(t time.Time) error {
	c.mu.Lock()
	if t.IsZero() {
		c.writeDeadline.Store(0)
	} else {
		c.writeDeadline.Store(t.UnixNano())
	}
	close(c.writeNotify)
	c.writeNotify = make(chan struct{})
	for d := range c.activeWriters {
		_ = d.conn.SetWriteDeadline(t)
	}
	c.mu.Unlock()
	return nil
}
