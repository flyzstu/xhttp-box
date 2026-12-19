//go:build with_udpx

package link

import (
	"context"
	"fmt"
	"math/rand/v2"
	"net"
	"os"
	"sort"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/sing-box/protocol/udpx/internal/contract"

	"github.com/stretchr/testify/require"
)

func newPair(t *testing.T, latency time.Duration) (*MockLink, *MockLink) {
	t.Helper()
	a, b := NewMockPair(NewManualClock(testTime()), latency)
	t.Cleanup(func() {
		a.Close()
		b.Close()
	})
	return a, b
}

func send(t *testing.T, io contract.PacketIO, payload string) {
	t.Helper()
	require.NoError(t, io.Send(context.Background(), contract.Packet{Bytes: []byte(payload)}))
}

func recv(t *testing.T, io contract.PacketIO) string {
	t.Helper()
	pkt, err := io.Receive(context.Background())
	require.NoError(t, err)
	return string(pkt.Bytes)
}

func TestMockPairRoundTrip(t *testing.T) {
	a, b := newPair(t, 0)
	send(t, a, "ping")
	require.Equal(t, "ping", recv(t, b))
	send(t, b, "pong")
	require.Equal(t, "pong", recv(t, a))
}

func TestSendBorrowsUntilReturnAndCopies(t *testing.T) {
	a, b := newPair(t, 0)
	buf := []byte("original")
	require.NoError(t, a.Send(context.Background(), contract.Packet{Bytes: buf}))
	// Caller may reuse the buffer immediately after Send returns.
	copy(buf, "mutated!")
	pkt, err := b.Receive(context.Background())
	require.NoError(t, err)
	require.Equal(t, "original", string(pkt.Bytes))
	// Receive transferred exclusive ownership: mutating it affects nothing else.
	copy(pkt.Bytes, "xxxxxxxx")
}

func TestReceiveTransfersExclusiveOwnership(t *testing.T) {
	a, b := newPair(t, 0)
	a.Pair().SetScript(func(dir, seq int) ScriptEvent {
		return ScriptEvent{Duplicate: 2}
	})
	send(t, a, "payload")
	first, err := b.Receive(context.Background())
	require.NoError(t, err)
	second, err := b.Receive(context.Background())
	require.NoError(t, err)
	third, err := b.Receive(context.Background())
	require.NoError(t, err)
	// Independent copies: mutating one delivery must not touch the others.
	for i := range first.Bytes {
		first.Bytes[i] = 0
	}
	require.Equal(t, "payload", string(second.Bytes))
	require.Equal(t, "payload", string(third.Bytes))
}

func TestScriptDirectionalDrop(t *testing.T) {
	a, b := newPair(t, 0)
	a.Pair().SetScript(func(dir, seq int) ScriptEvent {
		if dir == 0 && seq == 1 {
			return ScriptEvent{Drop: true}
		}
		return ScriptEvent{}
	})
	send(t, a, "a0")
	send(t, a, "a1") // dropped, Send still succeeds
	send(t, a, "a2")
	send(t, b, "b0") // reverse direction unaffected
	require.Equal(t, "a0", recv(t, b))
	require.Equal(t, "a2", recv(t, b))
	require.Equal(t, "b0", recv(t, a))
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()
	_, err := b.Receive(ctx)
	require.ErrorIs(t, err, context.DeadlineExceeded)
}

func TestScriptDuplicate(t *testing.T) {
	a, b := newPair(t, 0)
	a.Pair().SetScript(func(dir, seq int) ScriptEvent {
		if seq == 0 {
			return ScriptEvent{Duplicate: 2}
		}
		return ScriptEvent{}
	})
	send(t, a, "dup")
	send(t, a, "next")
	for range 3 {
		require.Equal(t, "dup", recv(t, b))
	}
	require.Equal(t, "next", recv(t, b))
}

func TestScriptReorder(t *testing.T) {
	a, b := newPair(t, 0)
	a.Pair().SetScript(func(dir, seq int) ScriptEvent {
		if dir == 0 && seq == 0 {
			return ScriptEvent{Reorder: 2}
		}
		return ScriptEvent{}
	})
	send(t, a, "held")
	send(t, a, "s1")
	require.Equal(t, "s1", recv(t, b))
	send(t, a, "s2")
	require.Equal(t, "s2", recv(t, b))
	require.Equal(t, "held", recv(t, b)) // released after the later sends
}

func TestScriptDelayAndBaseLatency(t *testing.T) {
	a, b := newPair(t, 10*time.Millisecond)
	pair := a.Pair()
	pair.SetScript(func(dir, seq int) ScriptEvent {
		switch seq {
		case 0:
			return ScriptEvent{Delay: 30 * time.Millisecond} // arrives at 40ms
		case 1:
			return ScriptEvent{} // arrives at 10ms
		case 2:
			return ScriptEvent{Delay: 10 * time.Millisecond} // arrives at 20ms
		}
		return ScriptEvent{}
	})
	send(t, a, "late")
	send(t, a, "early")
	send(t, a, "mid")
	pair.Advance(9 * time.Millisecond)
	requireNothing(t, b)
	pair.Advance(time.Millisecond) // 10ms: base latency delivers "early"
	require.Equal(t, "early", recv(t, b))
	requireNothing(t, b)
	pair.Advance(10 * time.Millisecond) // 20ms
	require.Equal(t, "mid", recv(t, b))
	pair.Advance(20 * time.Millisecond) // 40ms
	require.Equal(t, "late", recv(t, b))
}

func requireNothing(t *testing.T, io contract.PacketIO) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	// A cancelled context must not mask an already queued packet.
	pkt, err := io.Receive(ctx)
	if err == nil {
		t.Fatalf("unexpected packet %q", pkt.Bytes)
	}
}

func TestWriteFailureConsumesOrdinal(t *testing.T) {
	a, b := newPair(t, 0)
	pair := a.Pair()
	injected := net.ErrClosed
	pair.SetFail(func(dir, seq int) error {
		if dir == 0 && seq == 0 {
			return injected
		}
		return nil
	})
	pair.SetScript(func(dir, seq int) ScriptEvent {
		if dir == 0 && seq == 1 {
			return ScriptEvent{Drop: true}
		}
		return ScriptEvent{}
	})
	err := a.Send(context.Background(), contract.Packet{Bytes: []byte("fail")})
	require.ErrorIs(t, err, injected)
	// Ordinal consumed: seq 1 is dropped by the script, seq 2 arrives.
	send(t, a, "dropped")
	send(t, a, "ok")
	require.Equal(t, "ok", recv(t, b))
}

func TestSendOversize(t *testing.T) {
	a, _ := newPair(t, 0)
	err := a.Send(context.Background(), contract.Packet{Bytes: make([]byte, MaxDatagramSize+1)})
	require.Error(t, err)
	send(t, a, string(make([]byte, MaxDatagramSize)))
}

func TestReceiveContextCancel(t *testing.T) {
	_, b := newPair(t, 0)
	ctx, cancel := context.WithCancel(context.Background())
	type result struct {
		err error
	}
	done := make(chan result, 1)
	go func() {
		_, err := b.Receive(ctx)
		done <- result{err}
	}()
	cancel()
	select {
	case r := <-done:
		require.ErrorIs(t, r.err, context.Canceled)
	case <-time.After(time.Second):
		t.Fatal("Receive did not unblock on cancel")
	}
}

func TestCloseUnblocksAndIsIdempotent(t *testing.T) {
	a, b := newPair(t, 0)
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, err := b.Receive(context.Background())
		require.ErrorIs(t, err, net.ErrClosed)
	}()
	go func() {
		defer wg.Done()
		_, err := a.Receive(context.Background())
		require.ErrorIs(t, err, net.ErrClosed)
	}()
	require.NoError(t, b.Close())
	require.NoError(t, b.Close()) // idempotent
	require.NoError(t, a.Close())
	wg.Wait()
	require.ErrorIs(t, a.Send(context.Background(), contract.Packet{Bytes: []byte("x")}), net.ErrClosed)
	_, err := b.Receive(context.Background())
	require.ErrorIs(t, err, net.ErrClosed)
}

func TestDelayedDeliveryToClosedPeerDropped(t *testing.T) {
	a, b := newPair(t, 10*time.Millisecond)
	send(t, a, "inflight")
	require.NoError(t, b.Close())
	a.Pair().Advance(time.Second)
	require.NoError(t, a.Close())
}

func TestConcurrentSendReceiveClose(t *testing.T) {
	a, b := newPair(t, 0)
	var wg sync.WaitGroup
	stop := make(chan struct{})
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
			}
			if err := a.Send(context.Background(), contract.Packet{Bytes: []byte("load")}); err != nil {
				return
			}
		}
	}()
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			if _, err := b.Receive(context.Background()); err != nil {
				return
			}
		}
	}()
	time.Sleep(5 * time.Millisecond)
	close(stop)
	require.NoError(t, a.Close())
	require.NoError(t, b.Close())
	wg.Wait() // all goroutines exit
}

// TestRandomScript drives both directions with a seeded random mix of drop,
// duplicate, reorder and delay, and checks the exact delivered multiset per
// direction. The seed is printed on failure for reproduction; override with
// UDPX_LINK_SEED.
func TestRandomScript(t *testing.T) {
	seed := time.Now().UnixNano()
	if env := os.Getenv("UDPX_LINK_SEED"); env != "" {
		var err error
		seed, err = strconv.ParseInt(env, 10, 64)
		require.NoError(t, err)
	}
	rng := rand.New(rand.NewPCG(uint64(seed), 0x9e3779b97f4a7c15))
	a, b := newPair(t, 0)
	pair := a.Pair()
	const sends = 200
	events := [2][sends]ScriptEvent{}
	for dir := range 2 {
		for seq := range sends {
			var ev ScriptEvent
			switch rng.IntN(5) {
			case 0:
				ev.Drop = true
			case 1:
				ev.Duplicate = rng.IntN(3) + 1
			case 2:
				// Cap so a later send always releases the held packet before
				// the script ends; a packet held past the last send is lost.
				ev.Reorder = min(rng.IntN(4)+1, sends-1-seq)
			case 3:
				ev.Delay = time.Duration(rng.IntN(5)+1) * time.Millisecond
			}
			events[dir][seq] = ev
		}
	}
	pair.SetScript(func(dir, seq int) ScriptEvent {
		return events[dir][seq]
	})
	payload := func(dir, seq int) string {
		return fmt.Sprintf("%d/%03d", dir, seq)
	}
	want := [2][]string{}
	for dir := range 2 {
		src := a
		if dir == 1 {
			src = b
		}
		for seq := range sends {
			require.NoError(t, src.Send(context.Background(), contract.Packet{Bytes: []byte(payload(dir, seq))}),
				"seed %d dir %d seq %d", seed, dir, seq)
			ev := events[dir][seq]
			if !ev.Drop {
				for range 1 + ev.Duplicate {
					want[dir] = append(want[dir], payload(dir, seq))
				}
			}
		}
	}
	pair.Advance(time.Second)
	got := [2][]string{}
	for dir, dst := range [2]*MockLink{b, a} {
		for {
			ctx, cancel := context.WithCancel(context.Background())
			cancel() // queued packets still win over the cancelled context
			pkt, err := dst.Receive(ctx)
			if err != nil {
				break
			}
			got[dir] = append(got[dir], string(pkt.Bytes))
		}
	}
	for dir := range 2 {
		sort.Strings(want[dir])
		sort.Strings(got[dir])
		if len(want[dir]) != len(got[dir]) {
			t.Fatalf("seed %d dir %d: delivered %d packets, want %d", seed, dir, len(got[dir]), len(want[dir]))
		}
		for i := range want[dir] {
			if want[dir][i] != got[dir][i] {
				t.Fatalf("seed %d dir %d packet %d: got %q want %q", seed, dir, i, got[dir][i], want[dir][i])
			}
		}
	}
}
