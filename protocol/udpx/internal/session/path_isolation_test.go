//go:build with_udpx

package session

import (
	"context"
	"net"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/sing-box/protocol/udpx/internal/contract"
	"github.com/sagernet/sing-box/protocol/udpx/internal/link"
	"github.com/stretchr/testify/require"
)

// flakyPathIO is a PacketIO wrapper that can fail sends on one path or on
// every path and exposes connection-generation status changes like multiLink.
type flakyPathIO struct {
	inner contract.PacketIO
	mu    sync.Mutex
	stats map[uint16]contract.PathStatus
	sent  map[uint16]int
	fail  uint16
	all   bool
	ch    chan struct{}
}

func newFlakyPathIO(inner contract.PacketIO, paths int) *flakyPathIO {
	f := &flakyPathIO{
		inner: inner,
		stats: make(map[uint16]contract.PathStatus, paths),
		sent:  make(map[uint16]int, paths),
		fail:  0xFFFF,
		ch:    make(chan struct{}, 1),
	}
	for i := range paths {
		f.stats[uint16(i)] = contract.PathStatus{ID: uint16(i), Generation: 1, Up: true}
	}
	return f
}

func (f *flakyPathIO) notify() {
	select {
	case f.ch <- struct{}{}:
	default:
	}
}

func (f *flakyPathIO) setStatus(id uint16, gen uint64, up bool) {
	f.mu.Lock()
	f.stats[id] = contract.PathStatus{ID: id, Generation: gen, Up: up}
	f.mu.Unlock()
	f.notify()
}

func (f *flakyPathIO) sentCount(id uint16) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.sent[id]
}

func (f *flakyPathIO) Receive(ctx context.Context) (contract.Packet, error) {
	return f.inner.Receive(ctx)
}

func (f *flakyPathIO) Close() error { return f.inner.Close() }

func (f *flakyPathIO) Send(ctx context.Context, pkt contract.Packet) error {
	f.mu.Lock()
	st := f.stats[pkt.Path]
	failPath := f.fail == pkt.Path
	failAll := f.all
	f.mu.Unlock()
	if failPath || failAll {
		kind := contract.SendFailurePath
		if failAll {
			kind = contract.SendFailureAllClosed
		}
		return &contract.PathSendError{Kind: kind, Path: pkt.Path, Generation: st.Generation, Err: net.ErrClosed}
	}
	if err := f.inner.Send(ctx, pkt); err != nil {
		return err
	}
	f.mu.Lock()
	f.sent[pkt.Path]++
	f.mu.Unlock()
	return nil
}

func (f *flakyPathIO) PathStatuses() []contract.PathStatus {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]contract.PathStatus, 0, len(f.stats))
	for _, st := range f.stats {
		out = append(out, st)
	}
	slices.SortFunc(out, func(a, b contract.PathStatus) int {
		if a.ID < b.ID {
			return -1
		}
		if a.ID > b.ID {
			return 1
		}
		return 0
	})
	return out
}

func (f *flakyPathIO) PathChanged() <-chan struct{} { return f.ch }

func (e *testEnv) pathDown(id uint16) bool {
	var down bool
	_ = e.client.configure(func() error {
		if p := e.client.m2.routes[id]; p != nil {
			down = p.down
		}
		return nil
	})
	return down
}

func TestPathIsolationRecoveryAndStaleGeneration(t *testing.T) {
	clock := link.NewManualClock(testTime())
	a, b := link.NewMockPair(clock, 0)
	fl := newFlakyPathIO(a, 3)
	client := NewM2(true, fl, clock).(*session)
	server := NewM2(false, b, clock).(*session)
	e := &testEnv{clock: clock, pair: a.Pair(), a: a, b: b, client: client, server: server}
	t.Cleanup(func() {
		client.Close()
		server.Close()
	})
	e.pump(t, "active paths client", func() bool { return client.SetActivePaths(3) == nil }, time.Millisecond, 1000)
	e.pump(t, "active paths server", func() bool { return server.SetActivePaths(3) == nil }, time.Millisecond, 1000)
	c, s := e.openPair(t)

	fl.mu.Lock()
	fl.fail = 0
	fl.mu.Unlock()
	fl.setStatus(0, 1, false)
	payload := pattern(1137 * 20)
	_, err := c.Write(payload)
	require.NoError(t, err)
	e.pump(t, "delivery around failed path", func() bool {
		return server.Stats().ConnRecvBytes >= len(payload)
	}, time.Millisecond, 5000)
	require.Equal(t, payload, e.readN(t, s, len(payload)))
	require.True(t, e.pathDown(0), "failed path should be marked unavailable")
	select {
	case <-client.done:
		t.Fatal("single path failure must not close the session")
	default:
	}

	// A late failure from the previous connection generation must not
	// disable the replacement connection that is now current.
	fl.mu.Lock()
	fl.fail = 0xFFFF
	fl.mu.Unlock()
	fl.setStatus(0, 2, true)
	e.pump(t, "path recovery", func() bool { return !e.pathDown(0) }, time.Millisecond, 1000)
	_ = client.configure(func() error {
		client.pathUnavailable(0, 1)
		return nil
	})
	require.False(t, e.pathDown(0), "stale generation failure must be ignored")

	// The recovered path carries new business traffic again.
	payload2 := pattern(1137 * 8)
	_, err = c.Write(payload2)
	require.NoError(t, err)
	e.pump(t, "recovered path used", func() bool { return fl.sentCount(0) > 0 }, time.Millisecond, 5000)
	require.Equal(t, payload2, e.readN(t, s, len(payload2)))
}

func TestAllPathsClosedFailsSession(t *testing.T) {
	clock := link.NewManualClock(testTime())
	a, b := link.NewMockPair(clock, 0)
	fl := newFlakyPathIO(a, 2)
	client := NewM2(true, fl, clock).(*session)
	server := NewM2(false, b, clock).(*session)
	e := &testEnv{clock: clock, pair: a.Pair(), a: a, b: b, client: client, server: server}
	t.Cleanup(func() {
		client.Close()
		server.Close()
	})
	e.pump(t, "active paths client", func() bool { return client.SetActivePaths(2) == nil }, time.Millisecond, 1000)
	e.pump(t, "active paths server", func() bool { return server.SetActivePaths(2) == nil }, time.Millisecond, 1000)
	c, _ := e.openPair(t)
	fl.mu.Lock()
	fl.all = true
	fl.mu.Unlock()
	_, err := c.Write(pattern(1137 * 4))
	require.NoError(t, err)
	e.pump(t, "all closed session", func() bool {
		select {
		case <-client.done:
			return true
		default:
			return false
		}
	}, time.Millisecond, 1000)
}
