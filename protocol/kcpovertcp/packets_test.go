//go:build linux && with_kcp_over_tcp

package kcpovertcp

import (
	"context"
	"net"
	"os"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/sing-box/protocol/kcpovertcp/internal/socks5"
	"github.com/sagernet/sing/common/buf"

	"github.com/stretchr/testify/require"
)

// dialFuncs records the destination each association stream was opened for and
// returns a net.Pipe whose far end the test owns.
type fakePool struct {
	mu     sync.Mutex
	opened []string
	far    []net.Conn
	peers  chan net.Conn
}

func (p *fakePool) open(_ context.Context, cmd byte, target string) (net.Conn, error) {
	if cmd != 0x02 {
		return nil, net.ErrClosed
	}
	a, b := net.Pipe()
	p.mu.Lock()
	defer p.mu.Unlock()
	p.opened = append(p.opened, target)
	p.far = append(p.far, a)
	return b, nil
}

// TestUDPPerDestinationAssociations proves each write opens its own
// association: a datagram is readable only through the association it was
// written to, and a silent peer never yields another destination's payload.
func TestUDPPerDestinationAssociations(t *testing.T) {
	pool := &fakePool{peers: make(chan net.Conn, 2)}
	pc := newUDPBindConn(context.Background(), pool.open)
	defer pc.Close()
	addrA := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 53}
	addrB := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 2), Port: 53}

	servers := make([]net.Conn, 2)
	for i, a := range []net.Addr{addrA, addrB} {
		go func(a net.Addr) { _, _ = pc.WriteTo([]byte("q"), a) }(a)
		// The association is registered before any read of it, so observing it
		// here never races with the dial in flight.
		for {
			pool.mu.Lock()
			got := len(pool.far)
			if got > i {
				servers[i] = pool.far[i]
			}
			pool.mu.Unlock()
			if got > i {
				break
			}
			runtime.Gosched()
		}
	}
	require.Equal(t, []string{addrA.String(), addrB.String()}, pool.opened)

	const payload = "alpha"
	go func() {
		raw := make([]byte, 64)
		target, data, err := socks5.ReadUDPFrame(servers[0], raw)
		if err != nil {
			t.Error(err)
			return
		}
		if target != addrA.String() || string(data) != "q" {
			t.Errorf("unexpected client frame: target=%q data=%q", target, string(data))
			return
		}
		if err := socks5.WriteUDPFrame(servers[0], "192.0.2.9:53", []byte(payload)); err != nil {
			t.Error(err)
		}
	}()

	buf := make([]byte, 64)
	n, src, err := pc.ReadFrom(buf)
	require.NoError(t, err)
	require.Equal(t, payload, string(buf[:n]))
	require.Equal(t, "192.0.2.9:53", src.String())
}

// TestUDPNoAssociation closes the bind connection while a read is in flight.
func TestUDPNoAssociation(t *testing.T) {
	pool := &fakePool{peers: make(chan net.Conn, 1)}
	pc := newUDPBindConn(context.Background(), pool.open)
	errCh := make(chan error, 1)
	go func() {
		buf := make([]byte, 8)
		_, _, err := pc.ReadFrom(buf)
		errCh <- err
	}()
	require.NoError(t, pc.Close())
	require.ErrorIs(t, <-errCh, net.ErrClosed)
}

// TestAssociationRejectsMismatchedDestination verifies H1: a server-side UDP
// association locks onto the first datagram's destination and rejects any later
// datagram carrying a different destination.
func TestAssociationRejectsMismatchedDestination(t *testing.T) {
	cSide, sSide := net.Pipe()
	defer cSide.Close()
	defer sSide.Close()

	assoc := &association{conn: sSide}
	go func() {
		_ = socks5.WriteUDPFrame(cSide, "192.0.2.1:53", []byte("one"))
		_ = socks5.WriteUDPFrame(cSide, "192.0.2.2:53", []byte("two"))
	}()

	b := buf.NewSize(socks5.MaxUDPPayload)
	defer b.Release()
	dst, err := assoc.ReadPacket(b)
	require.NoError(t, err)
	require.Equal(t, "192.0.2.1:53", dst.String())
	require.Equal(t, "one", string(b.Bytes()))

	b.Reset()
	_, err = assoc.ReadPacket(b)
	require.ErrorIs(t, err, ErrUDPDestinationMismatch)
}

// TestUDPBindEvictsIdleAndCapsDestinations verifies H2: udpBindConn enforces
// both maxDests LRU eviction and idleTimeout reclamation.
func TestUDPBindEvictsIdleAndCapsDestinations(t *testing.T) {
	pool := &fakePool{peers: make(chan net.Conn, 4)}
	pc := newUDPBindConnWithLimits(context.Background(), pool.open, 2, 50*time.Millisecond)
	defer pc.Close()

	writeAndDrain := func(addr *net.UDPAddr) net.Conn {
		t.Helper()
		pool.mu.Lock()
		prevLen := len(pool.far)
		pool.mu.Unlock()
		done := make(chan error, 1)
		go func() {
			_, err := pc.WriteTo([]byte("x"), addr)
			done <- err
		}()
		var far net.Conn
		deadline := time.Now().Add(time.Second)
		for time.Now().Before(deadline) {
			pool.mu.Lock()
			if len(pool.far) > prevLen {
				far = pool.far[len(pool.far)-1]
			}
			pool.mu.Unlock()
			if far != nil {
				break
			}
			runtime.Gosched()
		}
		require.NotNil(t, far)
		raw := make([]byte, 64)
		_, _, err := socks5.ReadUDPFrame(far, raw)
		require.NoError(t, err)
		require.NoError(t, <-done)
		return far
	}

	farA := writeAndDrain(&net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 53})
	time.Sleep(5 * time.Millisecond)
	_ = writeAndDrain(&net.UDPAddr{IP: net.IPv4(192, 0, 2, 2), Port: 53})
	time.Sleep(5 * time.Millisecond)
	// Opening a 3rd destination exceeds maxDests=2 and evicts the oldest (farA).
	_ = writeAndDrain(&net.UDPAddr{IP: net.IPv4(192, 0, 2, 3), Port: 53})

	// farA must now be closed.
	_ = farA.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	_, err := farA.Read(make([]byte, 8))
	require.Error(t, err)

	pc.mu.RLock()
	require.LessOrEqual(t, len(pc.dest), 2)
	pc.mu.RUnlock()

	// Wait past idleTimeout so the background reaper reclaims remaining destinations.
	require.Eventually(t, func() bool {
		pc.mu.RLock()
		n := len(pc.dest)
		pc.mu.RUnlock()
		return n == 0
	}, time.Second, 15*time.Millisecond)
}

// TestUDPBindDeadlinesAndCloseCancelsOpen verifies M2: SetReadDeadline wakes a
// blocked ReadPacket, Timeout() reflects SetTimeout, and Close() cancels open().
func TestUDPBindDeadlinesAndCloseCancelsOpen(t *testing.T) {
	openStarted := make(chan struct{})
	openCanceled := make(chan error, 1)
	pc := newUDPBindConn(context.Background(), func(ctx context.Context, _ byte, _ string) (net.Conn, error) {
		close(openStarted)
		<-ctx.Done()
		openCanceled <- ctx.Err()
		return nil, ctx.Err()
	})
	defer pc.Close()

	pc.SetTimeout(250 * time.Millisecond)
	require.Equal(t, 250*time.Millisecond, pc.Timeout())
	pc.SetTimeout(0)

	readErr := make(chan error, 1)
	go func() {
		b := buf.NewSize(64)
		defer b.Release()
		_, err := pc.ReadPacket(b)
		readErr <- err
	}()
	time.Sleep(15 * time.Millisecond)
	require.NoError(t, pc.SetReadDeadline(time.Now().Add(10*time.Millisecond)))
	require.ErrorIs(t, <-readErr, os.ErrDeadlineExceeded)

	go func() {
		_, _ = pc.WriteTo([]byte("q"), &net.UDPAddr{IP: net.IPv4(192, 0, 2, 9), Port: 53})
	}()
	<-openStarted
	require.NoError(t, pc.Close())
	require.ErrorIs(t, <-openCanceled, context.Canceled)
}

// TestUDPBindEvictedDestExitsWhenInboxFull verifies M7: an evicted destination's
// readLoop exits via d.done even when c.inbox is completely full.
func TestUDPBindEvictedDestExitsWhenInboxFull(t *testing.T) {
	pool := &fakePool{peers: make(chan net.Conn, 2)}
	pc := newUDPBindConnWithLimits(context.Background(), pool.open, 1, time.Minute)
	defer pc.Close()

	// Fill inbox to capacity so readLoop blocks on `c.inbox <- pkt`.
	for range cap(pc.inbox) {
		pc.inbox <- udpPacket{}
	}

	addrA := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 10), Port: 53}
	doneW := make(chan error, 1)
	go func() {
		_, err := pc.WriteTo([]byte("q"), addrA)
		doneW <- err
	}()
	var farA net.Conn
	for farA == nil {
		pool.mu.Lock()
		if len(pool.far) > 0 {
			farA = pool.far[0]
		}
		pool.mu.Unlock()
		runtime.Gosched()
	}
	raw := make([]byte, 64)
	_, _, err := socks5.ReadUDPFrame(farA, raw)
	require.NoError(t, err)
	require.NoError(t, <-doneW)

	pc.mu.RLock()
	destA := pc.dest[addrA.String()]
	pc.mu.RUnlock()
	require.NotNil(t, destA)

	// Send one server reply so readLoop blocks trying to push into full inbox.
	go func() {
		_ = socks5.WriteUDPFrame(farA, addrA.String(), []byte("reply"))
	}()
	time.Sleep(15 * time.Millisecond)

	// Evict addrA by opening addrB (maxDests=1).
	addrB := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 11), Port: 53}
	go func() { _, _ = pc.WriteTo([]byte("q2"), addrB) }()
	var farB net.Conn
	for farB == nil {
		pool.mu.Lock()
		if len(pool.far) > 1 {
			farB = pool.far[1]
		}
		pool.mu.Unlock()
		runtime.Gosched()
	}
	_, _, err = socks5.ReadUDPFrame(farB, raw)
	require.NoError(t, err)

	// addrA's readLoop must exit promptly even though inbox was never drained.
	select {
	case <-destA.loopDone:
	case <-time.After(time.Second):
		t.Fatal("evicted destination readLoop remained blocked on full inbox")
	}
}

// TestUDPBindDynamicWriteDeadline verifies M8/H2/H3/M5/L3: SetWriteDeadline
// dynamically interrupts open(), blocked WriteUDPFrame (dropping the timed-out
// association so framing never corrupts), and a second writer waiting on writeSem;
// clearing the deadline lets a subsequent write succeed cleanly on a fresh stream.
func TestUDPBindDynamicWriteDeadline(t *testing.T) {
	// Case 1: interrupt an in-flight open().
	openStarted := make(chan struct{})
	pc1 := newUDPBindConn(context.Background(), func(ctx context.Context, _ byte, _ string) (net.Conn, error) {
		close(openStarted)
		<-ctx.Done()
		return nil, ctx.Err()
	})
	defer pc1.Close()

	wErr1 := make(chan error, 1)
	go func() {
		_, err := pc1.WriteTo([]byte("a"), &net.UDPAddr{IP: net.IPv4(192, 0, 2, 20), Port: 53})
		wErr1 <- err
	}()
	<-openStarted
	require.NoError(t, pc1.SetWriteDeadline(time.Now().Add(15*time.Millisecond)))
	require.ErrorIs(t, <-wErr1, os.ErrDeadlineExceeded)

	// Case 2: interrupt a blocked WriteUDPFrame AND a concurrent writer waiting
	// on writeSem; then clear the deadline and verify a fresh association delivers
	// the next datagram intact.
	pool := &fakePool{peers: make(chan net.Conn, 4)}
	pc2 := newUDPBindConn(context.Background(), pool.open)
	defer pc2.Close()

	targetAddr := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 21), Port: 53}
	wErr2 := make(chan error, 1)
	go func() {
		_, err := pc2.WriteTo([]byte("blocked-1"), targetAddr)
		wErr2 <- err
	}()
	// Wait until the first association is registered and inside WriteUDPFrame.
	require.Eventually(t, func() bool {
		pc2.mu.RLock()
		n := len(pc2.activeWriters)
		pc2.mu.RUnlock()
		return n == 1
	}, time.Second, 2*time.Millisecond)

	// Start a second concurrent writer to the same destination so it blocks on writeSem.
	wErr3 := make(chan error, 1)
	go func() {
		_, err := pc2.WriteTo([]byte("blocked-2"), targetAddr)
		wErr3 <- err
	}()
	time.Sleep(10 * time.Millisecond)

	require.NoError(t, pc2.SetWriteDeadline(time.Now().Add(15*time.Millisecond)))
	require.ErrorIs(t, <-wErr2, os.ErrDeadlineExceeded)
	err3 := <-wErr3
	require.Error(t, err3) // either os.ErrDeadlineExceeded or net.ErrClosed after drop

	// The timed-out association must have been dropped (H3).
	pc2.mu.RLock()
	require.Empty(t, pc2.dest)
	pc2.mu.RUnlock()

	// Clear deadline and verify a subsequent write opens a fresh association and
	// delivers the full framed datagram intact (L3).
	require.NoError(t, pc2.SetWriteDeadline(time.Time{}))
	wErr4 := make(chan error, 1)
	go func() {
		_, err := pc2.WriteTo([]byte("recovered"), targetAddr)
		wErr4 <- err
	}()
	var freshFar net.Conn
	require.Eventually(t, func() bool {
		pool.mu.Lock()
		defer pool.mu.Unlock()
		if len(pool.far) >= 2 {
			freshFar = pool.far[len(pool.far)-1]
			return true
		}
		return false
	}, time.Second, 2*time.Millisecond)

	raw := make([]byte, 64)
	gotTarget, gotData, err := socks5.ReadUDPFrame(freshFar, raw)
	require.NoError(t, err)
	require.Equal(t, targetAddr.String(), gotTarget)
	require.Equal(t, "recovered", string(gotData))
	require.NoError(t, <-wErr4)
}
