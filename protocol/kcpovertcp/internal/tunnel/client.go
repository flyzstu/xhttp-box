//go:build linux && with_kcp_over_tcp

// Adapted from filefox/kcp-over-tcp v1.0.0 (AGPL-3.0), 2026-12-16. Local imports and build constraints.
package tunnel

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/protocol/kcpovertcp/internal/config"
	"github.com/sagernet/sing-box/protocol/kcpovertcp/internal/faketcp"

	kcp "github.com/xtaci/kcp-go/v5"
	"github.com/xtaci/smux"
)

var ErrPoolClosed = errors.New("tunnel client pool closed")

type DialFakeTCPFunc func(ctx context.Context) (*faketcp.ClientConn, error)

type poolSlot struct {
	sem      chan struct{}
	fakeConn *faketcp.ClientConn
	kcpSess  *kcp.UDPSession
	smuxSess *smux.Session
}

func newPoolSlot() *poolSlot {
	sem := make(chan struct{}, 1)
	sem <- struct{}{}
	return &poolSlot{sem: sem}
}

func (s *poolSlot) tryLock() bool {
	select {
	case <-s.sem:
		return true
	default:
		return false
	}
}

func (s *poolSlot) lock(ctx context.Context, doneCh <-chan struct{}) error {
	select {
	case <-s.sem:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	case <-doneCh:
		return ErrPoolClosed
	}
}

func (s *poolSlot) lockBlocking() {
	<-s.sem
}

func (s *poolSlot) unlock() {
	s.sem <- struct{}{}
}

func (s *poolSlot) isHealthyLocked() bool {
	if s.fakeConn == nil || s.smuxSess == nil {
		return false
	}
	select {
	case <-s.fakeConn.Done():
		return false
	default:
	}
	return !s.smuxSess.IsClosed()
}

func (s *poolSlot) closeLocked() {
	if s.smuxSess != nil {
		_ = s.smuxSess.Close()
		s.smuxSess = nil
	}
	if s.kcpSess != nil {
		_ = s.kcpSess.Close()
		s.kcpSess = nil
	}
	if s.fakeConn != nil {
		_ = s.fakeConn.Close()
		s.fakeConn = nil
	}
}

type ClientPool struct {
	dialFn      DialFakeTCPFunc
	cfg         *config.Config
	onReconnect func()
	slots       []*poolSlot
	rr          atomic.Uint64

	closeMu sync.Mutex
	closed  bool
	doneCh  chan struct{}
}

func NewClientPool(dialFn DialFakeTCPFunc, cfg *config.Config, onReconnect func()) (*ClientPool, error) {
	if dialFn == nil || cfg == nil {
		return nil, errors.New("dialFn and cfg are required")
	}
	n := cfg.ConnNum
	if n <= 0 {
		n = 1
	}
	slots := make([]*poolSlot, n)
	for i := range slots {
		slots[i] = newPoolSlot()
	}
	return &ClientPool{
		dialFn:      dialFn,
		cfg:         cfg,
		onReconnect: onReconnect,
		slots:       slots,
		doneCh:      make(chan struct{}),
	}, nil
}

func (p *ClientPool) dialSlotLocked(ctx context.Context, slot *poolSlot, isReconnect bool) error {
	slot.closeLocked()

	backoff := 200 * time.Millisecond
	var lastErr error
	for range 3 {
		if p.isClosed() {
			return ErrPoolClosed
		}
		// A cancelled dial or a closed pool ends the retry loop immediately:
		// backoff below never outlives the caller's context.
		if err := ctx.Err(); err != nil {
			return err
		}
		fakeConn, err := p.dialFn(ctx)
		if err != nil {
			if ctxErr := ctx.Err(); ctxErr != nil {
				return ctxErr
			}
			lastErr = err
			timer := time.NewTimer(backoff)
			select {
			case <-ctx.Done():
				timer.Stop()
				return ctx.Err()
			case <-p.doneCh:
				timer.Stop()
				return ErrPoolClosed
			case <-timer.C:
			}
			if backoff < 2*time.Second {
				backoff *= 2
			}
			continue
		}

		// Built-in kcp-go BlockCrypt is explicitly disabled (nil); AEAD runs inside faketcp.
		kcpSess, err := kcp.NewConn2(fakeConn.RemoteAddr(), nil, p.cfg.KCP.DataShards, p.cfg.KCP.ParityShards, fakeConn)
		if err != nil {
			_ = fakeConn.Close()
			lastErr = err
			continue
		}
		ApplyKCPConfig(kcpSess, p.cfg.KCP)

		smuxSess, err := smux.Client(kcpSess, NewSmuxConfig())
		if err != nil {
			_ = kcpSess.Close()
			_ = fakeConn.Close()
			lastErr = err
			continue
		}

		slot.fakeConn = fakeConn
		slot.kcpSess = kcpSess
		slot.smuxSess = smuxSess

		// Tear down smux/KCP promptly if underlying Fake-TCP receives valid RST or closes.
		go func(fc *faketcp.ClientConn, ks *kcp.UDPSession, ss *smux.Session) {
			select {
			case <-fc.Done():
				_ = ss.Close()
				_ = ks.Close()
			case <-ss.CloseChan():
				_ = ks.Close()
				_ = fc.Close()
			case <-p.doneCh:
			}
		}(fakeConn, kcpSess, smuxSess)

		if isReconnect && p.onReconnect != nil {
			p.onReconnect()
		}
		return nil
	}
	return fmt.Errorf("dial tunnel slot failed: %w", lastErr)
}

// OpenStream opens a multiplexed smux stream, dialing or reconnecting a Fake-TCP+KCP slot as needed.
//
// The per-slot semaphore is never held across OpenStream or while waiting without
// respecting ctx cancellation, so one stalled slot never blocks cancelled callers.
func (p *ClientPool) OpenStream(ctx context.Context) (net.Conn, error) {
	if p.isClosed() {
		return nil, ErrPoolClosed
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if p.allHealthy() {
		slot := p.slots[int(p.rr.Add(1)-1)%len(p.slots)]
		if err := slot.lock(ctx, p.doneCh); err != nil {
			return nil, err
		}
		st, err := p.openOnSlotUnlocked(ctx, slot)
		if err == nil || !errors.Is(err, errSlotUnhealthy) {
			return st, err
		}
	}
	return p.openOnReservedSlot(ctx)
}

var errSlotUnhealthy = errors.New("tunnel slot unhealthy; reconnect required")

// allHealthy reports whether every slot holds a live smux session. It picks
// between the contended fast path and the reserved reconnect path, and never
// waits on a slot another stream is dialing.
func (p *ClientPool) allHealthy() bool {
	for _, slot := range p.slots {
		if !slot.tryLock() {
			return false
		}
		healthy := slot.isHealthyLocked()
		slot.unlock()
		if !healthy {
			return false
		}
	}
	return true
}

// openOnReservedSlot takes one slot exclusively for the whole dial so that
// concurrent callers never queue behind it; healthy slots are still preferred.
func (p *ClientPool) openOnReservedSlot(ctx context.Context) (net.Conn, error) {
	base := int(p.rr.Add(1) - 1)
	for i := range len(p.slots) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		slot := p.slots[(base+i)%len(p.slots)]
		if !slot.tryLock() {
			continue
		}
		st, err := p.openOnSlotUnlocked(ctx, slot)
		if err == nil {
			return st, nil
		}
		if ctx.Err() != nil || errors.Is(err, ErrPoolClosed) {
			return nil, err
		}
	}
	// Every slot is busy dialing; wait for the round-robin slot with ctx support.
	slot := p.slots[base%len(p.slots)]
	if err := slot.lock(ctx, p.doneCh); err != nil {
		return nil, err
	}
	return p.openOnSlotUnlocked(ctx, slot)
}

// openOnSlotUnlocked expects the caller to hold slot's semaphore and ALWAYS
// releases it before returning. smuxSess.OpenStream runs outside the slot
// semaphore with ctx cancellation support so late streams are closed cleanly.
func (p *ClientPool) openOnSlotUnlocked(ctx context.Context, slot *poolSlot) (net.Conn, error) {
	if p.isClosed() {
		slot.unlock()
		return nil, ErrPoolClosed
	}
	if err := ctx.Err(); err != nil {
		slot.unlock()
		return nil, err
	}
	if slot.isHealthyLocked() {
		ss := slot.smuxSess
		slot.unlock()
		st, err := p.openSmuxStream(ctx, ss)
		if err == nil || ctx.Err() != nil || errors.Is(err, ErrPoolClosed) {
			return st, err
		}
		// Session died while opening stream; reacquire slot to reconnect.
		if err := slot.lock(ctx, p.doneCh); err != nil {
			return nil, err
		}
		if p.isClosed() {
			slot.unlock()
			return nil, ErrPoolClosed
		}
		if slot.isHealthyLocked() && slot.smuxSess != ss {
			nextSS := slot.smuxSess
			slot.unlock()
			return p.openSmuxStream(ctx, nextSS)
		}
	} else if slot.fakeConn == nil && slot.smuxSess == nil {
		if err := p.dialSlotLocked(ctx, slot, false); err != nil {
			slot.unlock()
			return nil, err
		}
		ss := slot.smuxSess
		slot.unlock()
		return p.openSmuxStream(ctx, ss)
	}
	if err := p.dialSlotLocked(ctx, slot, true); err != nil {
		slot.unlock()
		return nil, err
	}
	ss := slot.smuxSess
	slot.unlock()
	st, err := p.openSmuxStream(ctx, ss)
	if err != nil {
		if ctx.Err() != nil || errors.Is(err, ErrPoolClosed) {
			return nil, err
		}
		return nil, fmt.Errorf("%w: %v", errSlotUnhealthy, err)
	}
	return st, nil
}

func (p *ClientPool) openSmuxStream(ctx context.Context, ss *smux.Session) (net.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	type result struct {
		st  *smux.Stream
		err error
	}
	ch := make(chan result, 1)
	go func() {
		st, err := ss.OpenStream()
		ch <- result{st: st, err: err}
	}()
	select {
	case res := <-ch:
		if res.err != nil {
			return nil, res.err
		}
		return res.st, nil
	case <-ctx.Done():
		go func() {
			if res := <-ch; res.st != nil {
				_ = res.st.Close()
			}
		}()
		return nil, ctx.Err()
	case <-p.doneCh:
		go func() {
			if res := <-ch; res.st != nil {
				_ = res.st.Close()
			}
		}()
		return nil, ErrPoolClosed
	}
}

func (p *ClientPool) isClosed() bool {
	p.closeMu.Lock()
	c := p.closed
	p.closeMu.Unlock()
	return c
}

func (p *ClientPool) Close() error {
	p.closeMu.Lock()
	if p.closed {
		p.closeMu.Unlock()
		return nil
	}
	p.closed = true
	close(p.doneCh)
	p.closeMu.Unlock()

	for _, slot := range p.slots {
		slot.lockBlocking()
		slot.closeLocked()
		slot.unlock()
	}
	return nil
}
