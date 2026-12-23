//go:build with_udpx

package session

import (
	"bytes"
	"context"
	"io"
	"net"
	"os"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/protocol/udpx/internal/contract"
	"github.com/sagernet/sing-box/protocol/udpx/internal/link"
	"github.com/sagernet/sing-box/protocol/udpx/internal/wire"

	"github.com/stretchr/testify/require"
)

func testTime() time.Time { return time.Date(2026, 12, 19, 0, 0, 0, 0, time.UTC) }

// yield lets the session goroutines run without sleeping.
func yield(n int) {
	for range n {
		runtime.Gosched()
	}
}

// waitFor spins until cond holds. Only atomic counters and channel state
// may be read from cond; loop-owned fields stay untouched.
func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for range 2_000_000 {
		if cond() {
			return
		}
		runtime.Gosched()
	}
	t.Fatal("timeout waiting for " + what)
}

type testEnv struct {
	clock  *link.ManualClock
	pair   *link.MockPair
	a, b   *link.MockLink
	client *session
	server *session
}

func newTestEnv(t *testing.T, latency time.Duration) *testEnv {
	t.Helper()
	clock := link.NewManualClock(testTime())
	a, b := link.NewMockPair(clock, latency)
	env := &testEnv{
		clock:  clock,
		pair:   a.Pair(),
		a:      a,
		b:      b,
		client: New(true, a, clock).(*session),
		server: New(false, b, clock).(*session),
	}
	t.Cleanup(func() {
		env.client.Close()
		env.server.Close()
	})
	return env
}

// pump advances the manual clock in steps until cond holds, yielding
// between steps so the loops process deliveries and re-arm timers.
func (e *testEnv) pump(t *testing.T, what string, cond func() bool, step time.Duration, maxSteps int) {
	t.Helper()
	for range maxSteps {
		if cond() {
			return
		}
		e.pair.Advance(step)
		yield(200)
		_ = e.client.Stats()
		_ = e.server.Stats()
		yield(200)
		_ = e.client.Stats()
		_ = e.server.Stats()
	}
	if !cond() {
		t.Fatal("pump timeout waiting for " + what)
	}
}

func (e *testEnv) openPair(t *testing.T) (contract.Stream, contract.Stream) {
	t.Helper()
	type acc struct {
		st  contract.Stream
		err error
	}
	accCh := make(chan acc, 1)
	go func() {
		st, err := e.server.AcceptStream(context.Background())
		accCh <- acc{st, err}
	}()
	cs, err := e.client.OpenStream(context.Background())
	require.NoError(t, err)
	var a acc
	select {
	case a = <-accCh:
	case <-time.After(5 * time.Second):
		t.Fatal("accept did not complete")
	}
	require.NoError(t, a.err)
	return cs, a.st
}

func readAll(t *testing.T, st contract.Stream, n int) []byte {
	t.Helper()
	out := make([]byte, 0, n)
	buf := make([]byte, 4096)
	for len(out) < n {
		got, err := st.Read(buf)
		if err != nil {
			require.ErrorIs(t, err, io.EOF)
			break
		}
		out = append(out, buf[:got]...)
	}
	return out
}

func pattern(n int) []byte {
	p := make([]byte, n)
	for i := range p {
		p[i] = byte(i*7 + 3)
	}
	return p
}

// readN pumps the manual clock while reading n bytes from st.
func (e *testEnv) readN(t *testing.T, st contract.Stream, n int) []byte {
	t.Helper()
	ch := make(chan []byte, 1)
	go func() { ch <- readAll(t, st, n) }()
	var out []byte
	e.pump(t, "read", func() bool {
		select {
		case out = <-ch:
			return true
		default:
			return false
		}
	}, 20*time.Millisecond, 20000)
	return out
}

// waitErr pumps the manual clock until ch delivers.
func (e *testEnv) waitErr(t *testing.T, what string, ch <-chan error) error {
	t.Helper()
	var err error
	done := false
	e.pump(t, what, func() bool {
		if done {
			return true
		}
		select {
		case err = <-ch:
			done = true
			return true
		default:
			return false
		}
	}, 20*time.Millisecond, 20000)
	return err
}

// ---- handshake, roles, ids ----

func TestOpenAcceptOddIDAndAddrs(t *testing.T) {
	env := newTestEnv(t, 0)
	cs, ss := env.openPair(t)
	require.Equal(t, "udpx", cs.LocalAddr().Network())
	require.Equal(t, "client:1", cs.LocalAddr().String())
	require.Equal(t, "server:1", cs.RemoteAddr().String())
	require.Equal(t, "server:1", ss.LocalAddr().String())
	require.Equal(t, "client:1", ss.RemoteAddr().String())
}

func TestWrongRoleOperations(t *testing.T) {
	env := newTestEnv(t, 0)
	_, err := env.server.OpenStream(context.Background())
	require.Error(t, err)
	_, err = env.client.AcceptStream(context.Background())
	require.Error(t, err)
}

func TestSerialOpenRejectsConcurrentAndLimit(t *testing.T) {
	env := newTestEnv(t, 5*time.Millisecond)
	done := make(chan error, 1)
	go func() {
		_, err := env.client.OpenStream(context.Background())
		done <- err
	}()
	yield(2000) // let the first OPEN reach the loop before the second
	// While the first OPEN is outstanding (nothing advanced yet), a second
	// open is rejected: OPEN is serial.
	_, err := env.client.OpenStream(context.Background())
	require.Error(t, err)
	env.pump(t, "first open completes", func() bool {
		select {
		case err := <-done:
			require.NoError(t, err)
			return true
		default:
			return false
		}
	}, 5*time.Millisecond, 100)
	// Up to 64 concurrent active streams are allowed; the next is refused.
	for range maxActiveStreams - 1 {
		ch := make(chan error, 1)
		go func() {
			_, err := env.client.OpenStream(context.Background())
			ch <- err
		}()
		env.pump(t, "serial open", func() bool {
			select {
			case err := <-ch:
				require.NoError(t, err)
				return true
			default:
				return false
			}
		}, 5*time.Millisecond, 100)
	}
	_, err = env.client.OpenStream(context.Background())
	require.Error(t, err)
}

// ---- bidirectional stream, FIN, EOF ----

func TestStreamEchoAndCloseWrite(t *testing.T) {
	env := newTestEnv(t, 0)
	cs, ss := env.openPair(t)

	payload := pattern(5000) // several chunks
	n, err := cs.Write(payload)
	require.NoError(t, err)
	require.Equal(t, len(payload), n)
	got := env.readN(t, ss, len(payload))
	require.Equal(t, payload, got)

	reply := pattern(3000)
	n, err = ss.Write(reply)
	require.NoError(t, err)
	require.Equal(t, len(reply), n)
	require.Equal(t, reply, env.readN(t, cs, len(reply)))

	require.NoError(t, cs.CloseWrite())
	// Idempotent.
	require.NoError(t, cs.CloseWrite())
	_, err = cs.Write([]byte("x"))
	require.ErrorIs(t, err, net.ErrClosed)

	buf := make([]byte, 64)
	readErr := make(chan error, 1)
	go func() {
		_, err := ss.Read(buf)
		readErr <- err
	}()
	require.ErrorIs(t, env.waitErr(t, "server EOF", readErr), io.EOF)
	_ = buf
	// Read direction stays usable after local CloseWrite.
	require.NoError(t, ss.CloseWrite())
	_, err = cs.Read(buf)
	require.ErrorIs(t, err, io.EOF)
	// After graceful release, reads keep returning EOF.
	_, err = cs.Read(buf)
	require.ErrorIs(t, err, io.EOF)
}

func TestReadDeadlineExpires(t *testing.T) {
	env := newTestEnv(t, 0)
	cs, _ := env.openPair(t)
	require.NoError(t, cs.SetReadDeadline(time.Now().Add(-time.Second)))
	_, err := cs.Read(make([]byte, 8))
	require.ErrorIs(t, err, os.ErrDeadlineExceeded)
	require.NoError(t, cs.SetReadDeadline(time.Time{}))
}

// ---- dynamic deadlines: shorten, extend, clear (H5) ----

// TestDynamicReadDeadlineShortened: SetDeadline on an idle stream must wake a
// blocked Read so the shorter deadline takes effect.
func TestDynamicReadDeadlineShortened(t *testing.T) {
	env := newTestEnv(t, 0)
	cs, _ := env.openPair(t)
	rerr := make(chan error, 1)
	go func() {
		_, err := cs.Read(make([]byte, 8))
		rerr <- err
	}()
	yield(1000) // park the read with no deadline
	require.NoError(t, cs.SetReadDeadline(time.Now().Add(30*time.Millisecond)))
	select {
	case err := <-rerr:
		require.ErrorIs(t, err, os.ErrDeadlineExceeded)
	case <-time.After(5 * time.Second):
		t.Fatal("shortening the deadline did not wake the blocked read")
	}
}

// TestDynamicReadDeadlineExtended: extending a deadline must rebuild the
// blocked Read's wait context; data arriving after the original deadline
// must still be delivered.
func TestDynamicReadDeadlineExtended(t *testing.T) {
	env := newTestEnv(t, 0)
	cs, ss := env.openPair(t)
	require.NoError(t, cs.SetReadDeadline(time.Now().Add(60*time.Millisecond)))
	buf := make([]byte, 8)
	type rres struct {
		n   int
		err error
	}
	rch := make(chan rres, 1)
	go func() {
		n, err := cs.Read(buf)
		rch <- rres{n, err}
	}()
	// Push the deadline out before the original one fires.
	time.Sleep(20 * time.Millisecond)
	require.NoError(t, cs.SetReadDeadline(time.Now().Add(2*time.Second)))
	// Data arrives well after the original 60ms deadline would have expired.
	time.Sleep(60 * time.Millisecond)
	_, err := ss.Write([]byte("hello"))
	require.NoError(t, err)
	env.pump(t, "read returns data after deadline extension", func() bool {
		return len(rch) > 0 // peek: the value is consumed after the pump
	}, 20*time.Millisecond, 500)
	r := <-rch
	require.NoError(t, r.err)
	require.Equal(t, "hello", string(buf[:r.n]))
}

// TestDynamicReadDeadlineCleared: clearing a deadline must wake the blocked
// Read and keep it waiting indefinitely for data.
func TestDynamicReadDeadlineCleared(t *testing.T) {
	env := newTestEnv(t, 0)
	cs, ss := env.openPair(t)
	require.NoError(t, cs.SetReadDeadline(time.Now().Add(40*time.Millisecond)))
	buf := make([]byte, 8)
	type rres struct {
		n   int
		err error
	}
	rch := make(chan rres, 1)
	go func() {
		n, err := cs.Read(buf)
		rch <- rres{n, err}
	}()
	// Clear the deadline before it fires; the original context must be dropped.
	time.Sleep(15 * time.Millisecond)
	require.NoError(t, cs.SetReadDeadline(time.Time{}))
	time.Sleep(40 * time.Millisecond) // past the original 40ms deadline
	_, err := ss.Write([]byte("hello"))
	require.NoError(t, err)
	env.pump(t, "read returns data after deadline cleared", func() bool {
		return len(rch) > 0 // peek: the value is consumed after the pump
	}, 20*time.Millisecond, 500)
	r := <-rch
	require.NoError(t, r.err)
	require.Equal(t, "hello", string(buf[:r.n]))
}

// TestWriteDeadlineExpiryAndClear: an expired write deadline fails the Write
// at entry; clearing it restores normal writes.
func TestWriteDeadlineExpiryAndClear(t *testing.T) {
	env := newTestEnv(t, 0)
	cs, _ := env.openPair(t)
	require.NoError(t, cs.SetWriteDeadline(time.Now().Add(-time.Second)))
	_, err := cs.Write([]byte("x"))
	require.ErrorIs(t, err, os.ErrDeadlineExceeded)
	require.NoError(t, cs.SetWriteDeadline(time.Time{}))
	_, err = cs.Write([]byte("x"))
	require.NoError(t, err)
}

// ---- loss, duplication, reordering: deliver exactly once ----

func TestOpenLossRetransmit(t *testing.T) {
	env := newTestEnv(t, 0)
	env.pair.SetScript(func(dir, seq int) link.ScriptEvent {
		if dir == 0 && seq == 0 {
			return link.ScriptEvent{Drop: true} // first OPEN copy lost
		}
		return link.ScriptEvent{}
	})
	type acc struct {
		st  contract.Stream
		err error
	}
	accCh := make(chan acc, 1)
	go func() {
		st, err := env.server.AcceptStream(context.Background())
		accCh <- acc{st, err}
	}()
	openCh := make(chan error, 1)
	go func() {
		_, err := env.client.OpenStream(context.Background())
		openCh <- err
	}()
	env.pump(t, "open after retransmit", func() bool {
		select {
		case err := <-openCh:
			require.NoError(t, err)
			return true
		default:
			return false
		}
	}, 100*time.Millisecond, 100)
	a := <-accCh
	require.NoError(t, a.err)
	require.GreaterOrEqual(t, env.client.statRetransmits.Load(), uint64(1))
}

func TestACKLossRetransmitOpen(t *testing.T) {
	env := newTestEnv(t, 0)
	env.pair.SetScript(func(dir, seq int) link.ScriptEvent {
		if dir == 1 && seq == 0 {
			return link.ScriptEvent{Drop: true} // ACK of OPEN lost
		}
		return link.ScriptEvent{}
	})
	type res struct {
		st  contract.Stream
		err error
	}
	ch := make(chan res, 1)
	go func() {
		st, err := env.client.OpenStream(context.Background())
		ch <- res{st, err}
	}()
	env.pump(t, "open despite lost ACK", func() bool {
		select {
		case r := <-ch:
			require.NoError(t, r.err)
			return true
		default:
			return false
		}
	}, 100*time.Millisecond, 100)
}

func TestDuplicateDataDeliveredOnce(t *testing.T) {
	env := newTestEnv(t, 0)
	cs, ss := env.openPair(t)
	env.pair.SetScript(func(dir, seq int) link.ScriptEvent {
		if dir == 0 && seq == 1 {
			return link.ScriptEvent{Duplicate: 2}
		}
		return link.ScriptEvent{}
	})
	payload := pattern(2000)
	_, err := cs.Write(payload)
	require.NoError(t, err)
	require.Equal(t, payload, env.readN(t, ss, len(payload)))
	waitFor(t, "duplicates counted", func() bool {
		return env.server.statDupFrames.Load() >= 2
	})
}

func TestReorderedChunksReassembled(t *testing.T) {
	env := newTestEnv(t, 0)
	cs, ss := env.openPair(t)
	env.pair.SetScript(func(dir, seq int) link.ScriptEvent {
		if dir == 0 && seq == 1 {
			return link.ScriptEvent{Reorder: 2} // first data chunk arrives last
		}
		return link.ScriptEvent{}
	})
	payload := pattern(2400) // 1173 + 1173 + 54
	_, err := cs.Write(payload)
	require.NoError(t, err)
	gotCh := make(chan []byte, 1)
	go func() { gotCh <- readAll(t, ss, len(payload)) }()
	env.pump(t, "reordered delivery", func() bool {
		select {
		case got := <-gotCh:
			require.Equal(t, payload, got)
			return true
		default:
			return false
		}
	}, 20*time.Millisecond, 500)
}

// dropChunkOnceIO drops the first STREAM chunk starting at offset exactly
// once; retransmissions of the same chunk pass, so only the original copy
// of the last chunk is lost.
type dropChunkOnceIO struct {
	contract.PacketIO
	offset uint64
	drop   atomic.Bool
}

func (d *dropChunkOnceIO) Send(ctx context.Context, pkt contract.Packet) error {
	if f, err := wire.Decode(pkt.Bytes); err == nil {
		if sb, ok := f.Body.(*wire.StreamBody); ok && sb.Offset == d.offset && d.drop.CompareAndSwap(false, true) {
			return nil // simulated network drop of the last chunk
		}
	}
	return d.PacketIO.Send(ctx, pkt)
}

// TestLastDataPacketLossDeliveredOnce drops precisely the last STREAM chunk
// (offset 3519 of a 4000-byte payload) and asserts the drop actually
// happened, a retransmit recovered it, and the payload arrived intact.
func TestLastDataPacketLossDeliveredOnce(t *testing.T) {
	clock := link.NewManualClock(testTime())
	a, b := link.NewMockPair(clock, 0)
	dropper := &dropChunkOnceIO{PacketIO: a, offset: 3519}
	client := New(true, dropper, clock).(*session)
	server := New(false, b, clock).(*session)
	t.Cleanup(func() { client.Close(); server.Close() })
	env := &testEnv{clock: clock, pair: a.Pair(), a: a, b: b, client: client, server: server}
	cs, ss := env.openPair(t)
	payload := pattern(4000) // 1173 + 1173 + 1173 + 481: last chunk starts at 3519
	_, err := cs.Write(payload)
	require.NoError(t, err)
	gotCh := make(chan []byte, 1)
	go func() { gotCh <- readAll(t, ss, len(payload)) }()
	env.pump(t, "loss recovery", func() bool {
		select {
		case got := <-gotCh:
			require.Equal(t, payload, got)
			return true
		default:
			return false
		}
	}, 50*time.Millisecond, 1000)
	require.True(t, dropper.drop.Load(), "the last STREAM chunk must actually be dropped")
	require.GreaterOrEqual(t, client.statRetransmits.Load(), uint64(1))
}

func TestThreeLaterACKsTriggerRetransmit(t *testing.T) {
	env := newTestEnv(t, 0)
	cs, ss := env.openPair(t)
	env.pair.SetScript(func(dir, seq int) link.ScriptEvent {
		if dir == 0 && seq == 1 {
			return link.ScriptEvent{Drop: true} // first data packet lost
		}
		return link.ScriptEvent{}
	})
	payload := pattern(8000) // 7 chunks: enough later ACKs for the 3-ACK rule
	_, err := cs.Write(payload)
	require.NoError(t, err)
	gotCh := make(chan []byte, 1)
	go func() { gotCh <- readAll(t, ss, len(payload)) }()
	// Small steps: recovery must happen via later ACKs, well before the
	// 600ms initial RTO would fire.
	env.pump(t, "fast retransmit", func() bool {
		select {
		case got := <-gotCh:
			require.Equal(t, payload, got)
			return true
		default:
			return false
		}
	}, 20*time.Millisecond, 25)
	require.GreaterOrEqual(t, env.client.statRetransmits.Load(), uint64(1))
}

func TestControlRetransmitExhaustionCloses(t *testing.T) {
	env := newTestEnv(t, 0)
	env.pair.SetScript(func(dir, seq int) link.ScriptEvent {
		if dir == 0 {
			return link.ScriptEvent{Drop: true}
		}
		return link.ScriptEvent{}
	})
	errCh := make(chan error, 1)
	go func() {
		_, err := env.client.OpenStream(context.Background())
		errCh <- err
	}()
	env.pump(t, "open exhaustion", func() bool {
		select {
		case err := <-errCh:
			require.Error(t, err)
			return true
		default:
			return false
		}
	}, 200*time.Millisecond, 100)
}

// ---- pending early ACK ----

// gateIO blocks the first Send until released, so an ACK can be injected
// before the write result reaches the loop.
type gateIO struct {
	inner   contract.PacketIO
	started chan struct{}
	release chan struct{}
	once    bool
}

func (g *gateIO) Receive(ctx context.Context) (contract.Packet, error) { return g.inner.Receive(ctx) }
func (g *gateIO) Close() error                                         { return g.inner.Close() }
func (g *gateIO) Send(ctx context.Context, pkt contract.Packet) error {
	if !g.once {
		g.once = true
		close(g.started)
		<-g.release
	}
	return g.inner.Send(ctx, pkt)
}

func TestEarlyACKBeforeSendResult(t *testing.T) {
	clock := link.NewManualClock(testTime())
	a, b := link.NewMockPair(clock, 0)
	gate := &gateIO{inner: a, started: make(chan struct{}), release: make(chan struct{})}
	client := New(true, gate, clock).(*session)
	server := New(false, b, clock).(*session)
	t.Cleanup(func() { client.Close(); server.Close() })

	openCh := make(chan error, 1)
	go func() {
		_, err := client.OpenStream(context.Background())
		openCh <- err
	}()
	<-gate.started // OPEN PN 1 allocated, write parked before the link

	// Inject the peer ACK for PN 1 while the write is still outstanding.
	ack := &wire.ACKBody{Path: 0, Ranges: []wire.Range{{Lo: 1, Hi: 1}}}
	buf := make([]byte, wire.EncodedSize(ack))
	_, err := wire.Encode(buf, 0, 1, ack)
	require.NoError(t, err)
	require.NoError(t, b.Send(context.Background(), contract.Packet{Bytes: buf}))
	waitFor(t, "early ACK stashed", func() bool { return client.statEarlyACKs.Load() == 1 })

	close(gate.release)
	select {
	case err := <-openCh:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("open did not complete after early ACK")
	}
	require.Equal(t, 0, client.inflightSnapshot())
}

// inflightSnapshot reads the loop-owned inflight counter after the open
// reply barrier: the loop is idle and no further sends are scheduled, so
// this observation is stable. Test-only.
func (s *session) inflightSnapshot() int {
	yield(1000)
	return s.inflight
}

// ---- credit / flow control ----

func TestCreditBlocksThenReopensWrite(t *testing.T) {
	env := newTestEnv(t, 0)
	cs, ss := env.openPair(t)
	payload := pattern(300_000) // beyond the 262144 initial credit
	n, err := cs.Write(payload)
	require.NoError(t, err)
	require.Equal(t, len(payload), n)
	require.Equal(t, payload, env.readN(t, ss, len(payload)))
}

// ---- cancel, close, reset ----

func TestCancelOpenAfterSentSendsReset(t *testing.T) {
	env := newTestEnv(t, 5*time.Millisecond)
	// Drop the OPEN ACK so the open stays pending until canceled.
	env.pair.SetScript(func(dir, seq int) link.ScriptEvent {
		if dir == 1 && seq == 0 {
			return link.ScriptEvent{Drop: true}
		}
		return link.ScriptEvent{}
	})
	ctx, cancel := context.WithCancel(context.Background())
	openCh := make(chan error, 1)
	go func() {
		_, err := env.client.OpenStream(ctx)
		openCh <- err
	}()
	// Deliver the OPEN; the server accepts it.
	ssCh := make(chan contract.Stream, 1)
	go func() {
		st, err := env.server.AcceptStream(context.Background())
		require.NoError(t, err)
		ssCh <- st
	}()
	var ss contract.Stream
	env.pump(t, "server accept", func() bool {
		select {
		case ss = <-ssCh:
			return true
		default:
			return false
		}
	}, 5*time.Millisecond, 100)
	_ = ss
	cancel()
	select {
	case err := <-openCh:
		require.ErrorIs(t, err, context.Canceled)
	case <-time.After(5 * time.Second):
		t.Fatal("canceled open did not return")
	}
	// The sent OPEN keeps retransmitting; after it settles, RESET(1)
	// tears the server stream down.
	readErr := make(chan error, 1)
	go func() {
		_, err := ss.Read(make([]byte, 8))
		readErr <- err
	}()
	env.pump(t, "reset after canceled open", func() bool {
		select {
		case err := <-readErr:
			require.Error(t, err)
			return true
		default:
			return false
		}
	}, 100*time.Millisecond, 200)
}

func TestStreamCloseResetsPeer(t *testing.T) {
	env := newTestEnv(t, 0)
	cs, ss := env.openPair(t)
	readErr := make(chan error, 1)
	go func() {
		_, err := ss.Read(make([]byte, 8))
		readErr <- err
	}()
	yield(1000) // let the read park
	require.NoError(t, cs.Close())
	require.Error(t, env.waitErr(t, "peer read woken by RESET", readErr))
	_, err := cs.Write([]byte("x"))
	require.Error(t, err)
}

func TestCloseUnblocksAndNotifiesPeer(t *testing.T) {
	env := newTestEnv(t, 0)
	cs, ss := env.openPair(t)
	readErr := make(chan error, 1)
	go func() {
		_, err := ss.Read(make([]byte, 8))
		readErr <- err
	}()
	yield(1000)
	require.NoError(t, env.client.Close())
	require.NoError(t, env.client.Close()) // idempotent
	_, err := cs.Read(make([]byte, 8))
	require.Error(t, err)
	// The peer received CLOSE and shuts down too.
	select {
	case err := <-readErr:
		require.Error(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("peer not woken by CLOSE")
	}
	_, err = env.server.AcceptStream(context.Background())
	require.Error(t, err)
}

// ---- idle ping and timeout ----

func TestIdlePingKeepsAlive(t *testing.T) {
	env := newTestEnv(t, 0)
	env.openPair(t)
	env.pump(t, "first ping", func() bool { return env.client.statPingsSent.Load() >= 1 }, 5*time.Second, 10)
	// The peer acknowledges the PING, refreshing progress.
	env.pump(t, "second ping", func() bool { return env.client.statPingsSent.Load() >= 2 }, 5*time.Second, 10)
}

func TestIdleTimeoutCloses(t *testing.T) {
	env := newTestEnv(t, 0)
	cs, _ := env.openPair(t)
	// Silence the peer entirely: no ACK ever refreshes progress.
	env.pair.SetScript(func(dir, seq int) link.ScriptEvent {
		if dir == 1 {
			return link.ScriptEvent{Drop: true}
		}
		return link.ScriptEvent{}
	})
	readErr := make(chan error, 1)
	go func() {
		_, err := cs.Read(make([]byte, 8))
		readErr <- err
	}()
	yield(1000)
	env.pump(t, "idle timeout", func() bool {
		select {
		case err := <-readErr:
			require.Error(t, err)
			return true
		default:
			return false
		}
	}, 10*time.Second, 12)
}

// ---- raw wire validation: path=0, odd sequential ids, malformed ----

func rawServer(t *testing.T) (*session, *link.MockLink, *link.ManualClock) {
	t.Helper()
	clock := link.NewManualClock(testTime())
	a, b := link.NewMockPair(clock, 0)
	server := New(false, b, clock).(*session)
	t.Cleanup(func() { server.Close(); a.Close() })
	return server, a, clock
}

func sendFrame(t *testing.T, io contract.PacketIO, path uint16, pn uint64, body wire.Body) {
	t.Helper()
	buf := make([]byte, wire.EncodedSize(body))
	_, err := wire.Encode(buf, path, pn, body)
	require.NoError(t, err)
	require.NoError(t, io.Send(context.Background(), contract.Packet{Path: path, Bytes: buf}))
}

func recvFrame(t *testing.T, io contract.PacketIO) wire.Frame {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	pkt, err := io.Receive(ctx)
	require.NoError(t, err)
	frame, err := wire.Decode(pkt.Bytes)
	require.NoError(t, err)
	return frame
}

func TestOffPathFrameDroppedUnacked(t *testing.T) {
	server, a, _ := rawServer(t)
	sendFrame(t, a, 1, 1, wire.PingBody{}) // path != 0: dropped
	yield(2000)
	require.GreaterOrEqual(t, server.statDroppedFrames.Load(), uint64(1))
	require.Equal(t, uint64(0), server.statACKsSent.Load())
	sendFrame(t, a, 0, 2, wire.PingBody{})
	frame := recvFrame(t, a)
	require.Equal(t, wire.TypeACK, frame.Type)
	ack := frame.Body.(*wire.ACKBody)
	require.Equal(t, uint16(0), ack.Path)
	require.Equal(t, []wire.Range{{Lo: 2, Hi: 2}}, ack.Ranges)
}

func TestMalformedFrameDroppedUnacked(t *testing.T) {
	server, a, _ := rawServer(t)
	require.NoError(t, a.Send(context.Background(), contract.Packet{Bytes: []byte{0xFF, 0x00, 0x01}}))
	yield(2000)
	require.GreaterOrEqual(t, server.statDroppedFrames.Load(), uint64(1))
	require.Equal(t, uint64(0), server.statACKsSent.Load())
	sendFrame(t, a, 0, 1, wire.PingBody{})
	require.Equal(t, wire.TypeACK, recvFrame(t, a).Type)
}

func TestEvenStreamIDClosesConnection(t *testing.T) {
	server, a, _ := rawServer(t)
	accErr := make(chan error, 1)
	go func() {
		_, err := server.AcceptStream(context.Background())
		accErr <- err
	}()
	yield(1000)
	sendFrame(t, a, 0, 1, &wire.OpenBody{ID: 2})
	select {
	case err := <-accErr:
		require.Error(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("even id did not close the connection")
	}
	frame := recvFrame(t, a)
	require.Equal(t, wire.TypeClose, frame.Type)
	require.Equal(t, wire.CloseProtocolError, frame.Body.(*wire.CloseBody).Code)
}

func TestOpenIDGapDroppedThenSequentialAccept(t *testing.T) {
	server, a, _ := rawServer(t)
	accCh := make(chan contract.Stream, 1)
	go func() {
		st, err := server.AcceptStream(context.Background())
		require.NoError(t, err)
		accCh <- st
	}()
	yield(1000)
	sendFrame(t, a, 0, 1, &wire.OpenBody{ID: 3}) // gap: dropped unacked
	yield(2000)
	select {
	case <-accCh:
		t.Fatal("gap OPEN must not be accepted")
	default:
	}
	require.Equal(t, uint64(0), server.statACKsSent.Load())
	sendFrame(t, a, 0, 2, &wire.OpenBody{ID: 1})
	select {
	case st := <-accCh:
		require.Equal(t, "server:1", st.LocalAddr().String())
	case <-time.After(5 * time.Second):
		t.Fatal("sequential OPEN not accepted")
	}
	// Duplicate old OPEN: acknowledged, never rebuilt.
	sendFrame(t, a, 0, 3, &wire.OpenBody{ID: 1})
	waitFor(t, "dup OPEN acked", func() bool { return server.statACKsSent.Load() >= 2 })
}

// recvFrameWithin waits up to d for a frame without failing the test.
func recvFrameWithin(t *testing.T, io contract.PacketIO, d time.Duration) (wire.Frame, bool) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), d)
	defer cancel()
	pkt, err := io.Receive(ctx)
	if err != nil {
		return wire.Frame{}, false
	}
	frame, err := wire.Decode(pkt.Bytes)
	require.NoError(t, err)
	return frame, true
}

// TestMaxDataLostRecoveredByTimer: the last MAX_DATA update is lost; with no
// other traffic the RTO timer must retransmit it and the ACK must settle it,
// clearing st.maxDataOp.
func TestMaxDataLostRecoveredByTimer(t *testing.T) {
	server, a, _ := rawServer(t)
	sendFrame(t, a, 0, 1, &wire.OpenBody{ID: 1})
	require.Equal(t, wire.TypeACK, recvFrame(t, a).Type)
	st, err := server.AcceptStream(context.Background())
	require.NoError(t, err)

	// Inject 70KB so the reader crosses creditStep and publishes MAX_DATA.
	buf := make([]byte, 70*1024)
	pn := uint64(2)
	off := uint64(0)
	for off < uint64(len(buf)) {
		n := min(1173, len(buf)-int(off))
		sendFrame(t, a, 0, pn, &wire.StreamBody{ID: 1, Offset: off, Data: buf[off : off+uint64(n)]})
		pn++
		off += uint64(n)
		_ = recvFrame(t, a) // per-chunk ACK
	}
	rerr := make(chan error, 1)
	readBuf := make([]byte, len(buf))
	go func() { _, err := io.ReadFull(st, readBuf); rerr <- err }()

	// Drain frames until the MAX_DATA update shows up.
	var pnA uint64
	for pnA == 0 {
		if f, ok := recvFrameWithin(t, a, 20*time.Millisecond); ok {
			if md, ok2 := f.Body.(*wire.MaxDataBody); ok2 {
				_ = md
				pnA = f.PN
			}
		} else {
			a.Pair().Advance(50 * time.Millisecond)
			yield(200)
		}
	}
	// No further traffic: only the loss timer can recover the lost update.
	for i := 0; i < 100 && server.statRetransmits.Load() == 0; i++ {
		a.Pair().Advance(100 * time.Millisecond)
		yield(200)
	}
	require.GreaterOrEqual(t, server.statRetransmits.Load(), uint64(1), "the lost MAX_DATA must be retransmitted by the timer")
	// Collect the retransmission and ACK its (new) PN.
	var retransPN uint64
	for retransPN == 0 || retransPN == pnA {
		if f, ok := recvFrameWithin(t, a, 20*time.Millisecond); ok {
			if _, ok2 := f.Body.(*wire.MaxDataBody); ok2 {
				retransPN = f.PN
			}
		} else {
			a.Pair().Advance(100 * time.Millisecond)
			yield(200)
		}
	}
	sendFrame(t, a, 0, 1<<40, &wire.ACKBody{Path: 0, Ranges: []wire.Range{{Lo: retransPN, Hi: retransPN}}})
	waitFor(t, "MAX_DATA update settled", func() bool { return server.Stats().Inflight == 0 })
	require.Equal(t, uint64(1), rerrChErr(t, rerr)) // full read completed
	yield(1000)
	require.Equal(t, 0, server.Stats().Inflight, "settled MAX_DATA must leave no pending op")
}

func rerrChErr(t *testing.T, ch <-chan error) uint64 {
	t.Helper()
	select {
	case err := <-ch:
		require.NoError(t, err)
		return 1
	case <-time.After(5 * time.Second):
		t.Fatal("read did not complete")
		return 0
	}
}

// TestLateOldMaxDataACKKeepsNewUpdate: the ACK for a superseded MAX_DATA op
// arriving after the newer op was published must not clear st.maxDataOp.
func TestLateOldMaxDataACKKeepsNewUpdate(t *testing.T) {
	server, a, _ := rawServer(t)
	sendFrame(t, a, 0, 1, &wire.OpenBody{ID: 1})
	require.Equal(t, wire.TypeACK, recvFrame(t, a).Type)
	st, err := server.AcceptStream(context.Background())
	require.NoError(t, err)

	// 140KB: crosses creditStep twice so two MAX_DATA ops are published.
	const total = 140 * 1024
	pn := uint64(2)
	off := 0
	for off < total {
		n := min(1173, total-off)
		sendFrame(t, a, 0, pn, &wire.StreamBody{ID: 1, Offset: uint64(off), Data: pattern(n)})
		pn++
		off += n
		_ = recvFrame(t, a)
	}
	readBuf := make([]byte, total)
	rerr := make(chan error, 1)
	go func() { _, err := io.ReadFull(st, readBuf); rerr <- err }()

	// Collect both published MAX_DATA updates (op A then op B).
	var pnA, pnB uint64
	for pnB == 0 {
		if f, ok := recvFrameWithin(t, a, 20*time.Millisecond); ok {
			if _, ok2 := f.Body.(*wire.MaxDataBody); ok2 {
				if pnA == 0 {
					pnA = f.PN
				} else {
					pnB = f.PN
				}
			}
		} else {
			a.Pair().Advance(50 * time.Millisecond)
			yield(200)
		}
	}
	// ACK the old op A while op B is the current update.
	sendFrame(t, a, 0, 1<<41, &wire.ACKBody{Path: 0, Ranges: []wire.Range{{Lo: pnA, Hi: pnA}}})
	waitFor(t, "old op settled", func() bool { return server.Stats().Inflight <= 1 })
	require.Equal(t, 1, server.Stats().Inflight, "a late old ACK must not clear the newer update")
	sendFrame(t, a, 0, 1<<42, &wire.ACKBody{Path: 0, Ranges: []wire.Range{{Lo: pnB, Hi: pnB}}})
	waitFor(t, "new op settled", func() bool { return server.Stats().Inflight == 0 })
	yield(1000)
	require.Equal(t, 0, server.Stats().Inflight, "the newer update must settle too")
	require.NoError(t, <-rerr)
}

// TestACKOutOfRangeWholeFrameRejected: an ACK frame carrying any range above
// maxPN must be rejected as a whole; no part of it may settle records.
func TestACKOutOfRangeWholeFrameRejected(t *testing.T) {
	server, a, _ := rawServer(t)
	sendFrame(t, a, 0, 1, &wire.OpenBody{ID: 1})
	require.Equal(t, wire.TypeACK, recvFrame(t, a).Type)
	st, err := server.AcceptStream(context.Background())
	require.NoError(t, err)
	// The server writes one segment: a single unacked outbound STREAM op.
	go func() { _, _ = st.Write([]byte("hello")) }()
	var dataPN uint64
	for dataPN == 0 {
		f := recvFrame(t, a)
		if sb, ok := f.Body.(*wire.StreamBody); ok && len(sb.Data) > 0 {
			dataPN = f.PN
		}
	}
	require.Equal(t, 1, server.Stats().Inflight)
	// Range for the data op (valid) plus {7,7} (above maxPN): the whole
	// frame must be dropped, so the data op stays inflight. ACK ranges
	// are encoded descending, non-adjacent (wire.validateACKRanges).
	sendFrame(t, a, 0, 2, &wire.ACKBody{Path: 0, Ranges: []wire.Range{{Lo: 7, Hi: 7}, {Lo: dataPN, Hi: dataPN}}})
	yield(2000)
	require.Equal(t, 1, server.Stats().Inflight, "out-of-range ACK must not settle any record")
	// A clean ACK settles it.
	sendFrame(t, a, 0, 3, &wire.ACKBody{Path: 0, Ranges: []wire.Range{{Lo: dataPN, Hi: dataPN}}})
	waitFor(t, "clean ACK settles", func() bool { return server.Stats().Inflight == 0 })
}

// TestFutureStreamControlNotACKed: MAX_DATA and RESET for an unknown future
// stream id must not be ACKed; ids of released streams still are.
func TestFutureStreamControlNotACKed(t *testing.T) {
	server, a, _ := rawServer(t)
	sendFrame(t, a, 0, 1, &wire.OpenBody{ID: 1})
	require.Equal(t, wire.TypeACK, recvFrame(t, a).Type)
	if st, err := server.AcceptStream(context.Background()); err == nil {
		_ = st
	}
	base := server.Stats().ACKsSent
	// Unknown future id 999: not old, not known -> no ACK.
	sendFrame(t, a, 0, 2, &wire.MaxDataBody{ID: 999, Limit: 1 << 20})
	sendFrame(t, a, 0, 3, &wire.ResetBody{ID: 999, Code: wire.ResetCancel})
	yield(2000)
	require.Equal(t, base, server.Stats().ACKsSent, "future-stream MAX_DATA/RESET must not be ACKed")
	// Stream 1 exists, then is released: both forms are old and ACKed.
	sendFrame(t, a, 0, 4, &wire.ResetBody{ID: 1, Code: wire.ResetCancel})
	sendFrame(t, a, 0, 5, &wire.ResetBody{ID: 1, Code: wire.ResetCancel})
	waitFor(t, "old stream RESETs acked", func() bool { return server.Stats().ACKsSent >= base+2 })
	require.Zero(t, server.Stats().ActiveStreams)
}

// TestReleasedStreamRemovedFromAcceptQueue: a RESET for a queued-but-unaccepted
// stream must remove it from acceptQueue so AcceptStream never returns it.
func TestReleasedStreamRemovedFromAcceptQueue(t *testing.T) {
	server, a, _ := rawServer(t)
	sendFrame(t, a, 0, 1, &wire.OpenBody{ID: 1})
	require.Equal(t, wire.TypeACK, recvFrame(t, a).Type)
	waitFor(t, "stream queued", func() bool { return server.Stats().AcceptQueue == 1 })
	sendFrame(t, a, 0, 2, &wire.ResetBody{ID: 1, Code: wire.ResetCancel})
	waitFor(t, "released stream dequeued", func() bool { return server.Stats().AcceptQueue == 0 })
	require.Zero(t, server.Stats().ActiveStreams)
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	_, err := server.AcceptStream(ctx)
	require.Error(t, err, "a released stream must never be accepted")
}

// ---- unit: fixed window CC, RTT estimator, budgets ----

func TestFixedWindowPacingAndWindow(t *testing.T) {
	clock := link.NewManualClock(testTime())
	cc := newFixedWindowCC(clock)
	now := testTime()
	require.Equal(t, 10*1200, cc.WindowBytes())

	ok, wait := cc.Allow(now, 1200, 0)
	require.True(t, ok)
	require.Zero(t, wait)
	cc.OnSent(contract.Sent{Path: 0, PN: 1, Size: 1200, At: now, InflightAfter: 1})

	// One packet per SRTT/10 = 20ms; no idle burst accumulation.
	ok, wait = cc.Allow(now.Add(10*time.Millisecond), 1200, 1)
	require.False(t, ok)
	require.Equal(t, 10*time.Millisecond, wait)
	ok, _ = cc.Allow(now.Add(20*time.Millisecond), 1200, 1)
	require.True(t, ok)

	// Fill the window: 10 packets, each at its pacing slot.
	for i := 2; i <= 10; i++ {
		at := now.Add(time.Duration(i-1) * 20 * time.Millisecond)
		ok, _ := cc.Allow(at, 1200, i-1)
		require.True(t, ok)
		cc.OnSent(contract.Sent{Path: 0, PN: uint64(i), Size: 1200, At: at, InflightAfter: i})
	}
	ok, wait = cc.Allow(now.Add(200*time.Millisecond), 1200, 10)
	require.False(t, ok)
	require.Zero(t, wait) // window full: wait for feedback, no timer

	cc.OnAck(contract.Feedback{Packet: contract.Sent{Size: 1200}, Now: now.Add(200 * time.Millisecond), RTT: 20 * time.Millisecond, SRTT: 180 * time.Millisecond})
	ok, _ = cc.Allow(now.Add(200*time.Millisecond), 1200, 9)
	require.True(t, ok)

	rate, ok := cc.RateBytesPerSecond()
	require.True(t, ok)
	require.Equal(t, uint64(12000)*uint64(time.Second)/uint64(180*time.Millisecond), rate)
}

func TestRTTEstimator(t *testing.T) {
	s := &session{srtt: initialSRTT, rttVar: initialRTTVar}
	s.updateRTT(100 * time.Millisecond)
	// Var = (3*100 + |200-100|)/4 = 100ms; SRTT = (7*200+100)/8 = 187.5ms
	require.Equal(t, 100*time.Millisecond, s.rttVar)
	require.Equal(t, 187500*time.Microsecond, s.srtt)
	require.Equal(t, 587500*time.Microsecond, s.rto()) // 187.5+400
	s.updateRTT(-5)                                    // negative samples clamp to zero
	require.Equal(t, 164062500*time.Nanosecond, s.srtt)
}

func TestSendBudgetReservation(t *testing.T) {
	s := &session{}
	st := newStream(s, 1, true)
	require.True(t, s.reserveSend(st, maxStreamSendBytes))
	require.False(t, s.reserveSend(st, 1)) // stream byte budget full
	require.Equal(t, maxStreamSendBytes, s.sendBudgetUsed)
	require.Equal(t, 1, s.sendSegments)
	s.releaseSend(st, maxStreamSendBytes)
	require.Zero(t, s.sendBudgetUsed)
	require.Zero(t, st.sendBudgetUsed)
	// Segment limit.
	for range maxStreamSendSegs {
		require.True(t, s.reserveSend(st, 1))
	}
	require.False(t, s.reserveSend(st, 1))
}

// TestCloseWritePendingFINRecoversOnRelease: a FIN blocked by a full stream
// segment budget parks CloseWrite; releasing budget through releaseSend must
// re-run tryQueueFIN via wakeWrite and complete CloseWrite.
func TestCloseWritePendingFINRecoversOnRelease(t *testing.T) {
	s := &session{}
	st := newStream(s, 1, true)
	// Fill the stream segment budget with a zero-byte charge per segment.
	for range maxStreamSendSegs {
		require.True(t, s.reserveSend(st, 0))
	}
	req := &request{kind: reqCloseWrite, reply: make(chan any, 1)}
	st.queueFIN(req)
	require.True(t, st.pendingFIN, "FIN must block while the segment budget is full")
	select {
	case <-req.reply:
		t.Fatal("CloseWrite must not complete while blocked")
	default:
	}
	// Releasing one segment must wake the parked CloseWrite.
	s.releaseSend(st, 0)
	select {
	case v := <-req.reply:
		require.Nil(t, v)
	case <-time.After(5 * time.Second):
		t.Fatal("CloseWrite did not recover after budget release")
	}
	require.True(t, st.finQueued)
	require.False(t, st.pendingFIN)
}

// TestFinishedMapBounded: markFinished must evict the oldest entries so the
// finished stream-id map cannot grow without bound.
func TestFinishedMapBounded(t *testing.T) {
	s := &session{}
	for i := range maxFinished + 8 {
		s.markFinished(uint32(i))
	}
	require.Len(t, s.finished, maxFinished)
	require.Len(t, s.finishedOrder, maxFinished)
	_, oldestKept := s.finished[0]
	require.False(t, oldestKept, "the oldest finished id must be evicted")
	_, newest := s.finished[uint32(maxFinished+7)]
	require.True(t, newest)
}

func TestWriteFIFOOrdering(t *testing.T) {
	env := newTestEnv(t, 0)
	cs, ss := env.openPair(t)
	// Fill the stream send budget so subsequent writes park, then verify
	// FIFO wake as acknowledged data releases budget.
	first := pattern(maxStreamSendBytes)
	n, err := cs.Write(first)
	require.NoError(t, err)
	require.Equal(t, len(first), n)

	second := pattern(100)
	third := pattern(100)
	w2 := make(chan int, 1)
	w3 := make(chan int, 1)
	go func() {
		n, err := cs.Write(second)
		require.NoError(t, err)
		w2 <- n
	}()
	yield(2000)
	go func() {
		n, err := cs.Write(third)
		require.NoError(t, err)
		w3 <- n
	}()
	yield(2000)

	gotCh := make(chan []byte, 1)
	go func() { gotCh <- readAll(t, ss, len(first)+200) }()
	var all []byte
	env.pump(t, "credit reopened writes", func() bool {
		select {
		case all = <-gotCh:
			return true
		default:
			return false
		}
	}, 20*time.Millisecond, 100000)
	require.Equal(t, 100, <-w2)
	require.Equal(t, 100, <-w3)
	require.Equal(t, first, all[:len(first)])
	require.Equal(t, second, all[len(first):len(first)+100])
	require.Equal(t, third, all[len(first)+100:])
	require.True(t, bytes.Equal(second, third)) // same pattern, distinct writes
}

// TestConnBudgetReleaseWakesOtherStream: stream B blocked on the 4MiB
// connection send budget must be woken when stream A's releaseSend frees it,
// in round-robin order (H2 cross-stream wake).
func TestConnBudgetReleaseWakesOtherStream(t *testing.T) {
	env := newTestEnv(t, 0)
	a1c, a1s := env.openPair(t)
	env.pair.Advance(50 * time.Millisecond)
	a2c, _ := env.openPair(t)
	env.pair.Advance(50 * time.Millisecond)
	bc, _ := env.openPair(t)

	// Freeze ACKs so budget only returns when we unblock the link.
	env.pair.SetScript(func(dir, seq int) link.ScriptEvent {
		if dir == 1 {
			return link.ScriptEvent{Drop: true}
		}
		return link.ScriptEvent{}
	})
	payload := pattern(maxStreamSendBytes)
	n, err := a1c.Write(payload)
	require.NoError(t, err)
	require.Equal(t, len(payload), n)
	n, err = a2c.Write(payload)
	require.NoError(t, err)
	require.Equal(t, len(payload), n)
	require.Equal(t, 2*maxStreamSendBytes, env.client.Stats().SendBudget, "connection budget must be full")

	// B's write parks: connection budget exhausted.
	type wres struct {
		n   int
		err error
	}
	wch := make(chan wres, 1)
	go func() {
		n, err := bc.Write([]byte("x"))
		wch <- wres{n, err}
	}()
	yield(4000)
	select {
	case r := <-wch:
		t.Fatalf("write must park on the full connection budget, got n=%d err=%v", r.n, r.err)
	default:
	}

	// Unfreeze; reading A's data releases its budget, which must wake B.
	env.pair.SetScript(nil)
	env.readN(t, a1s, len(payload))
	env.pump(t, "b woken by a's budget release", func() bool {
		select {
		case r := <-wch:
			require.NoError(t, r.err)
			require.Equal(t, 1, r.n)
			return true
		default:
			return false
		}
	}, 20*time.Millisecond, 100000)
}

func TestAcceptCancellationDuringDelivery(t *testing.T) {
	s := &session{reqQ: make(chan *request, 2), expectedID: 1, streams: map[uint32]*stream{}}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan contract.Stream, 1)
	go func() { st, _ := s.AcceptStream(ctx); done <- st }()
	s.handleAccept(<-s.reqQ)
	cancel()
	// Hold the cancellation request until OPEN has completed delivery.
	r := <-s.reqQ
	require.True(t, s.processOpen(&wire.OpenBody{ID: 1}))
	s.handleRequest(r)
	require.Same(t, s.streams[1], <-done)
}

func TestWriteAcrossBudget(t *testing.T) {
	e := newTestEnv(t, 0)
	c, s := e.openPair(t)
	p := pattern(maxStreamSendBytes + 1)
	done := make(chan writeResult, 1)
	go func() { n, err := c.Write(p); done <- writeResult{n: n, err: err} }()
	require.Equal(t, p, e.readN(t, s, len(p)))
	res := <-done
	require.NoError(t, res.err)
	require.Equal(t, len(p), res.n)
}

func TestPartialWriteDeadline(t *testing.T) {
	e := newTestEnv(t, 0)
	c, _ := e.openPair(t)
	p := pattern(3 << 20)
	done := make(chan writeResult, 1)
	go func() { n, err := c.Write(p); done <- writeResult{n: n, err: err} }()
	waitFor(t, "partial write", func() bool { return e.client.Stats().SendBudget > 0 })
	require.NoError(t, c.SetWriteDeadline(time.Now().Add(-time.Second)))
	res := <-done
	require.ErrorIs(t, res.err, os.ErrDeadlineExceeded)
	require.Positive(t, res.n)
	require.Less(t, res.n, len(p))
}

func TestDispatchAfterWriterExit(t *testing.T) {
	ctx, cancel := context.WithCancelCause(context.Background())
	s := &session{ctx: ctx, writerDone: make(chan struct{}), sendCh: make(chan sendJob), sendRecords: make(map[uint64]*sendRecord), nextPN: 1}
	cancel(net.ErrClosed)
	go s.writeLoop()
	<-s.writerDone
	done := make(chan struct{})
	go func() {
		s.dispatchSend(sendJob{op: &op{kind: opACK}})
		close(done)
	}()
	select {
	case <-done:
		require.True(t, s.closed)
		require.ErrorIs(t, s.closeErr, net.ErrClosed)
	case <-time.After(time.Second):
		t.Fatal("dispatch blocked after writer exit")
	}
}

type stepClock struct {
	now  time.Time
	step time.Duration
}

func (c *stepClock) Now() time.Time {
	t := c.now
	c.now = c.now.Add(c.step)
	return t
}

func (c *stepClock) NewTimer(time.Duration) contract.Timer { return nil }

func TestPacingTimerNotLostOnClockAdvance(t *testing.T) {
	base := time.Unix(1000, 0)
	clk := &stepClock{now: base, step: 2 * time.Millisecond}
	cc := &fixedWindowCC{clock: clk, windowBytes: 10 * datagramBudget, nextSendAt: base.Add(time.Millisecond)}
	o := &op{kind: opMaxData, streamID: 1, seq: 1, body: &wire.MaxDataBody{ID: 1, Limit: initialCredit}}
	s := &session{
		clock:            clk,
		cc:               cc,
		ops:              []*op{o},
		lastPeerProgress: base,
		srtt:             initialSRTT,
		rttVar:           initialRTTVar,
	}
	s.schedule()
	require.False(t, s.sending)
	require.Equal(t, base.Add(time.Millisecond), s.pacingAt)
	kind, at := s.nextTimerAt(clk.Now())
	require.Equal(t, timerPacing, kind)
	require.Equal(t, base.Add(time.Millisecond), at)
}
