//go:build with_udpx

package session

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/protocol/udpx/internal/contract"
	"github.com/sagernet/sing-box/protocol/udpx/internal/link"
	"github.com/sagernet/sing-box/protocol/udpx/internal/wire"

	"github.com/stretchr/testify/require"
)

// TestM1TwoStreamsAExhaustsBCompletes verifies two concurrent streams where
// stream A loses all data packets until retry exhaustion while stream B still
// delivers completely intact.
func TestM1TwoStreamsAExhaustsBCompletes(t *testing.T) {
	clock := link.NewManualClock(testTime())
	a, b := link.NewMockPair(clock, 0)
	var dropStreamID atomic.Uint32
	filterA := &dropStreamIO{PacketIO: a, dropID: &dropStreamID}
	client := New(true, filterA, clock).(*session)
	server := New(false, b, clock).(*session)
	t.Cleanup(func() {
		client.Close()
		server.Close()
	})
	e := &testEnv{clock: clock, pair: a.Pair(), a: a, b: b, client: client, server: server}
	cA, _ := e.openPair(t)
	e.pair.Advance(50 * time.Millisecond)
	cB, sB := e.openPair(t)
	dropStreamID.Store(cA.(*stream).id)

	payloadA := pattern(2000)
	payloadB := pattern(6000)
	_, err := cA.Write(payloadA)
	require.NoError(t, err)
	_, err = cB.Write(payloadB)
	require.NoError(t, err)
	require.NoError(t, cB.CloseWrite())

	gotBCh := make(chan []byte, 1)
	go func() {
		got, _ := io.ReadAll(sB)
		gotBCh <- got
	}()
	e.pump(t, "stream B completes while A exhausts", func() bool {
		select {
		case got := <-gotBCh:
			require.Equal(t, payloadB, got)
			return true
		default:
			return false
		}
	}, 200*time.Millisecond, 50)

	// Advance until stream A's retry budget is exhausted and it resets.
	e.pump(t, "stream A exhausted", func() bool {
		return client.Stats().ActiveStreams <= 1
	}, 500*time.Millisecond, 60)
}

type dropStreamIO struct {
	contract.PacketIO
	dropID *atomic.Uint32
}

func (d *dropStreamIO) Send(ctx context.Context, pkt contract.Packet) error {
	if target := d.dropID.Load(); target != 0 {
		if f, err := wire.Decode(pkt.Bytes); err == nil {
			if sb, ok := f.Body.(*wire.StreamBody); ok && sb.ID == target {
				return nil // simulated network drop
			}
		}
	}
	return d.PacketIO.Send(ctx, pkt)
}

// TestM1Reversed129SegmentsDirectInject injects 129 reversed consecutive small
// segments (independent PNs, within credit) directly to the receiver and
// verifies in-order single delivery.
func TestM1Reversed129SegmentsDirectInject(t *testing.T) {
	clock := link.NewManualClock(testTime())
	a, b := link.NewMockPair(clock, 0)
	server := New(false, b, clock).(*session)
	t.Cleanup(func() { server.Close(); a.Close() })

	sendFrame(t, a, 0, 1, &wire.OpenBody{ID: 1})
	ack := recvFrame(t, a)
	require.Equal(t, wire.TypeACK, ack.Type)

	st, err := server.AcceptStream(context.Background())
	require.NoError(t, err)

	const count = 129
	const segSize = 16
	want := pattern(count * segSize)

	// Inject segments 128 down to 0 in reverse order, each with a fresh PN.
	pn := uint64(2)
	for i := count - 1; i >= 0; i-- {
		off := uint64(i * segSize)
		chunk := want[i*segSize : (i+1)*segSize]
		fin := i == count-1
		sendFrame(t, a, 0, pn, &wire.StreamBody{ID: 1, Offset: off, FIN: fin, Data: chunk})
		pn++
		_ = recvFrame(t, a)
	}

	got, err := io.ReadAll(st)
	require.NoError(t, err)
	require.Equal(t, want, got)
	require.Equal(t, uint64(0), server.Stats().DuplicateFrames)
}

// TestM1OverlapOverflow4GiBAndFINFirst tests duplicate/overlapping segments,
// end overflow (RESET(4)), offset crossing 4GiB, and FIN arriving before data.
func TestM1OverlapOverflow4GiBAndFINFirst(t *testing.T) {
	t.Run("overlap and FIN first", func(t *testing.T) {
		clock := link.NewManualClock(testTime())
		a, b := link.NewMockPair(clock, 0)
		server := New(false, b, clock).(*session)
		t.Cleanup(func() { server.Close(); a.Close() })

		sendFrame(t, a, 0, 1, &wire.OpenBody{ID: 1})
		_ = recvFrame(t, a)
		st, err := server.AcceptStream(context.Background())
		require.NoError(t, err)

		// FIN arrives first at offset 10.
		sendFrame(t, a, 0, 2, &wire.StreamBody{ID: 1, Offset: 10, FIN: true})
		_ = recvFrame(t, a)
		// Overlapping segments covering 0..10: [4..10], [0..6], duplicate [0..6].
		sendFrame(t, a, 0, 3, &wire.StreamBody{ID: 1, Offset: 4, Data: []byte("456789")})
		_ = recvFrame(t, a)
		sendFrame(t, a, 0, 4, &wire.StreamBody{ID: 1, Offset: 0, Data: []byte("012345")})
		_ = recvFrame(t, a)
		sendFrame(t, a, 0, 5, &wire.StreamBody{ID: 1, Offset: 0, Data: []byte("012345")})
		_ = recvFrame(t, a)

		got, err := io.ReadAll(st)
		require.NoError(t, err)
		require.Equal(t, []byte("0123456789"), got)
	})

	t.Run("end overflow resets stream", func(t *testing.T) {
		clock := link.NewManualClock(testTime())
		a, b := link.NewMockPair(clock, 0)
		server := New(false, b, clock).(*session)
		t.Cleanup(func() { server.Close(); a.Close() })

		sendFrame(t, a, 0, 1, &wire.OpenBody{ID: 1})
		_ = recvFrame(t, a)
		st, err := server.AcceptStream(context.Background())
		require.NoError(t, err)

		// Send a STREAM frame exceeding published credit (maxStreamRecv) -> RESET(4).
		sendFrame(t, a, 0, 2, &wire.StreamBody{ID: 1, Offset: maxStreamRecv, Data: []byte("abcd")})
		// Expect ACK and RESET(4).
		sawReset := false
		for range 4 {
			f := recvFrame(t, a)
			if rb, ok := f.Body.(*wire.ResetBody); ok {
				require.Equal(t, uint32(1), rb.ID)
				require.Equal(t, wire.ResetProtocolError, rb.Code)
				sawReset = true
				break
			}
		}
		require.True(t, sawReset)
		buf := make([]byte, 8)
		_, err = st.Read(buf)
		require.Error(t, err)
	})

	t.Run("offset crosses 4GiB", func(t *testing.T) {
		clock := link.NewManualClock(testTime())
		a, b := link.NewMockPair(clock, 0)
		server := New(false, b, clock).(*session)
		t.Cleanup(func() { server.Close(); a.Close() })

		sendFrame(t, a, 0, 1, &wire.OpenBody{ID: 1})
		_ = recvFrame(t, a)
		stIface, err := server.AcceptStream(context.Background())
		require.NoError(t, err)
		st := stIface.(*stream)

		// Preset adjacent state just below 4GiB (1<<32) through the event
		// loop, never by writing loop-owned fields directly.
		const base = uint64(1)<<32 - 10
		require.NoError(t, st.presetReceive(base, base+maxStreamRecv))

		payload := []byte("0123456789abcdefghij") // 20 bytes crossing 4GiB
		sendFrame(t, a, 0, 2, &wire.StreamBody{ID: 1, Offset: base, FIN: true, Data: payload})
		_ = recvFrame(t, a)

		got, err := io.ReadAll(st)
		require.NoError(t, err)
		require.Equal(t, payload, got)
	})

	t.Run("FIN conflicting with data resets stream", func(t *testing.T) {
		clock := link.NewManualClock(testTime())
		a, b := link.NewMockPair(clock, 0)
		server := New(false, b, clock).(*session)
		t.Cleanup(func() { server.Close(); a.Close() })

		sendFrame(t, a, 0, 1, &wire.OpenBody{ID: 1})
		_ = recvFrame(t, a)
		st, err := server.AcceptStream(context.Background())
		require.NoError(t, err)

		// Data covers [0,10); a FIN claiming the stream ends at 5 must be
		// rejected immediately with RESET(4).
		sendFrame(t, a, 0, 2, &wire.StreamBody{ID: 1, Offset: 0, Data: []byte("0123456789")})
		_ = recvFrame(t, a)
		sendFrame(t, a, 0, 3, &wire.StreamBody{ID: 1, Offset: 5, FIN: true})
		sawReset := false
		for range 4 {
			f := recvFrame(t, a)
			if rb, ok := f.Body.(*wire.ResetBody); ok {
				require.Equal(t, uint32(1), rb.ID)
				require.Equal(t, wire.ResetProtocolError, rb.Code)
				sawReset = true
				break
			}
		}
		require.True(t, sawReset, "FIN below the received end must send RESET(4)")
		buf := make([]byte, 8)
		_, err = st.Read(buf)
		require.Error(t, err)
	})
}

// dropFirstRefusedResetIO drops the first RESET(3) (ResetRefused) the server
// sends, so the refusal protocol can be observed end to end.
type dropFirstRefusedResetIO struct {
	contract.PacketIO
	dropped atomic.Bool
}

func (d *dropFirstRefusedResetIO) Send(ctx context.Context, pkt contract.Packet) error {
	if f, err := wire.Decode(pkt.Bytes); err == nil {
		if rb, ok := f.Body.(*wire.ResetBody); ok && rb.Code == wire.ResetRefused && d.dropped.CompareAndSwap(false, true) {
			return nil // first refusal lost on the wire
		}
	}
	return d.PacketIO.Send(ctx, pkt)
}

// dropCancelResetIO drops every RESET(1) (ResetCancel) while enabled.
type dropCancelResetIO struct {
	contract.PacketIO
	enabled *atomic.Bool
}

func (d *dropCancelResetIO) Send(ctx context.Context, pkt contract.Packet) error {
	if d.enabled.Load() {
		if f, err := wire.Decode(pkt.Bytes); err == nil {
			if rb, ok := f.Body.(*wire.ResetBody); ok && rb.Code == wire.ResetCancel {
				return nil
			}
		}
	}
	return d.PacketIO.Send(ctx, pkt)
}

// blockSendIO blocks every Send until closed; used to hold datagrams in the
// send queue so their lifetime can expire.
type blockSendIO struct {
	contract.PacketIO
	gate chan struct{}
	once sync.Once
}

func (b *blockSendIO) Send(ctx context.Context, pkt contract.Packet) error {
	select {
	case <-b.gate:
		return errors.New("udpx: test link blocked")
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (b *blockSendIO) close() { b.once.Do(func() { close(b.gate) }) }

// TestM1QueueFullRejectionAndRecovery fills the server accept queue past
// maxAcceptQueue and verifies the real RESET(3) refusal protocol: the first
// RESET(3) is lost, the duplicate OPEN is not ACKed, the RESET(3)
// retransmission is ACKed late, OpenStream fails with errStreamRefused and
// leaves no usable stream, and the next sequential id opens after draining.
func TestM1QueueFullRejectionAndRecovery(t *testing.T) {
	t.Run("refused open wire protocol", func(t *testing.T) {
		clock := link.NewManualClock(testTime())
		a, b := link.NewMockPair(clock, 0)
		dropper := &dropFirstRefusedResetIO{PacketIO: b}
		server := New(false, dropper, clock).(*session)
		t.Cleanup(func() { server.Close(); a.Close() })

		// Fill acceptQueue to the limit with raw sequential OPENs.
		for i := range maxAcceptQueue {
			id := uint32(2*i + 1)
			sendFrame(t, a, 0, uint64(i+1), &wire.OpenBody{ID: id})
			require.Equal(t, wire.TypeACK, recvFrame(t, a).Type)
		}
		require.Equal(t, maxAcceptQueue, server.Stats().AcceptQueue)
		base := server.Stats().ACKsSent

		// 65th OPEN: the server refuses it (RESET(3), first copy dropped);
		// the duplicate refused OPEN must not be ACKed.
		sendFrame(t, a, 0, 65, &wire.OpenBody{ID: 129})
		sendFrame(t, a, 0, 66, &wire.OpenBody{ID: 129})
		yield(2000)
		require.True(t, dropper.dropped.Load(), "the first RESET(3) must be dropped")
		require.Equal(t, base, server.Stats().ACKsSent, "refused and duplicate OPENs must not be ACKed")

		// The RESET(3) retransmits once the RTO elapses; ACK it late.
		var resetPN uint64
		for i := 0; i < 100 && resetPN == 0; i++ {
			if f, ok := recvFrameWithin(t, a, 20*time.Millisecond); ok {
				if rb, ok2 := f.Body.(*wire.ResetBody); ok2 && rb.Code == wire.ResetRefused && rb.ID == 129 {
					resetPN = f.PN
				}
			} else {
				a.Pair().Advance(100 * time.Millisecond)
				yield(200)
			}
		}
		require.NotZero(t, resetPN, "RESET(3) must retransmit")
		sendFrame(t, a, 0, 67, &wire.ACKBody{Path: 0, Ranges: []wire.Range{{Lo: resetPN, Hi: resetPN}}})
		waitFor(t, "RESET(3) acknowledged late", func() bool { return server.Stats().PendingResets == 0 })

		// Drain: accept every queued stream, then cancel them so both the
		// queue and the active count fall below the limits.
		for range maxAcceptQueue {
			st, err := server.AcceptStream(context.Background())
			require.NoError(t, err)
			require.NotNil(t, st)
		}
		for i := range maxAcceptQueue {
			id := uint32(2*i + 1)
			sendFrame(t, a, 0, uint64(68+i), &wire.ResetBody{ID: id, Code: wire.ResetCancel})
			require.Equal(t, wire.TypeACK, recvFrame(t, a).Type)
		}
		require.Zero(t, server.Stats().AcceptQueue)
		require.Zero(t, server.Stats().ActiveStreams)
		sendFrame(t, a, 0, 132, &wire.OpenBody{ID: 131})
		require.Equal(t, wire.TypeACK, recvFrame(t, a).Type)
		next, err := server.AcceptStream(context.Background())
		require.NoError(t, err)
		require.Equal(t, "server:131", next.LocalAddr().String())
	})

	t.Run("client sees errStreamRefused", func(t *testing.T) {
		clock := link.NewManualClock(testTime())
		a, b := link.NewMockPair(clock, 0)
		var dropReset atomic.Bool
		client := New(true, &dropCancelResetIO{PacketIO: a, enabled: &dropReset}, clock).(*session)
		server := New(false, b, clock).(*session)
		t.Cleanup(func() { client.Close(); server.Close() })
		env := &testEnv{clock: clock, pair: a.Pair(), a: a, b: b, client: client, server: server}

		// Fill the server accept queue: 64 opens, never accepted.
		opened := make([]contract.Stream, 0, maxActiveStreams)
		for range maxActiveStreams {
			env.pair.Advance(50 * time.Millisecond)
			st, err := client.OpenStream(context.Background())
			require.NoError(t, err)
			opened = append(opened, st)
		}
		env.pair.Advance(50 * time.Millisecond)
		require.Equal(t, maxActiveStreams, server.Stats().AcceptQueue)
		require.Equal(t, maxActiveStreams, client.Stats().ActiveStreams)

		// Close locally while RESET(1)s are dropped: the client releases its
		// streams immediately, the server stays full until they retransmit.
		dropReset.Store(true)
		for _, st := range opened {
			require.NoError(t, st.Close())
		}
		waitFor(t, "client released closed streams", func() bool { return client.Stats().ActiveStreams == 0 })

		// The 65th open: the server refuses with RESET(3).
		errCh := make(chan error, 1)
		go func() { _, err := client.OpenStream(context.Background()); errCh <- err }()
		env.pump(t, "server refusal", func() bool {
			select {
			case err := <-errCh:
				require.ErrorIs(t, err, errStreamRefused)
				return true
			default:
				return false
			}
		}, 50*time.Millisecond, 200)
		waitFor(t, "refused stream released", func() bool { return client.Stats().ActiveStreams == 0 })
		// Stop dropping RESET(1) only after the refusal: the queued and
		// retransmitted resets must drain the server for the next open.
		dropReset.Store(false)

		// Retransmitted RESET(1)s drain the server; the next id opens.
		env.pump(t, "server drained", func() bool {
			return server.Stats().ActiveStreams == 0 && server.Stats().AcceptQueue == 0
		}, 100*time.Millisecond, 100)
		type ores struct {
			st  contract.Stream
			err error
		}
		och := make(chan ores, 1)
		go func() { st, err := client.OpenStream(context.Background()); och <- ores{st, err} }()
		env.pump(t, "next id opens after drain", func() bool {
			select {
			case r := <-och:
				require.NoError(t, r.err)
				require.NotNil(t, r.st)
				require.Equal(t, "server:131", r.st.RemoteAddr().String())
				return true
			default:
				return false
			}
		}, 50*time.Millisecond, 200)
	})
}

// TestM1TempWriteFailureBudgetUnchanged verifies temporary write failure does
// not double-charge budget or consume retry count, and releases once on ACK.
func TestM1TempWriteFailureBudgetUnchanged(t *testing.T) {
	env := newTestEnv(t, 0)
	cs, ss := env.openPair(t)

	var failedOnce atomic.Bool
	env.pair.SetFail(func(dir, seq int) error {
		if dir == 0 && !failedOnce.Swap(true) {
			return errors.New("temporary EAGAIN")
		}
		return nil
	})

	payload := pattern(1000)
	_, err := cs.Write(payload)
	require.NoError(t, err)
	require.NoError(t, cs.CloseWrite())

	gotCh := make(chan []byte, 1)
	go func() {
		got, _ := io.ReadAll(ss)
		gotCh <- got
	}()
	env.pump(t, "recover after temp write failure", func() bool {
		select {
		case got := <-gotCh:
			require.Equal(t, payload, got)
			return true
		default:
			return false
		}
	}, 20*time.Millisecond, 30)

	// Wait for ACKs to settle; budget and segments must return to 0.
	env.pump(t, "budget released once", func() bool {
		st := env.client.Stats()
		return st.SendBudget == 0 && st.SendSegments == 0 && st.Inflight == 0
	}, 20*time.Millisecond, 20)
	require.Equal(t, uint64(0), env.client.Stats().Retransmits)
}

// TestM1DatagramUnderTCPSaturationAndExpiry verifies UDP send opportunity under
// TCP saturation, expiry drop, and oversize error.
func TestM1DatagramUnderTCPSaturationAndExpiry(t *testing.T) {
	env := newTestEnv(t, 0)
	cs, ss := env.openPair(t)

	// Oversize error.
	err := env.client.SendDatagram(context.Background(), 1, make([]byte, wire.MaxDatagramData+1))
	require.ErrorIs(t, err, wire.ErrTooLarge)

	// Saturate TCP stream with 32KB of data.
	_, err = cs.Write(pattern(32 * 1024))
	require.NoError(t, err)

	// Enqueue a UDP datagram while TCP is saturated.
	require.NoError(t, env.client.SendDatagram(context.Background(), 7, []byte("udp-ping")))

	type dg struct {
		assoc uint32
		data  []byte
		err   error
	}
	dgCh := make(chan dg, 1)
	go func() {
		a, d, e := env.server.ReceiveDatagram(context.Background())
		dgCh <- dg{a, d, e}
	}()
	// Pump a few pacing steps: UDP must arrive well before 32KB TCP drains.
	env.pump(t, "udp delivered under tcp saturation", func() bool {
		select {
		case got := <-dgCh:
			require.NoError(t, got.err)
			require.Equal(t, uint32(7), got.assoc)
			require.Equal(t, []byte("udp-ping"), got.data)
			return true
		default:
			return false
		}
	}, 20*time.Millisecond, 10)
	_ = ss

	// Expiry: block the link so nothing leaves the sender, enqueue two
	// datagrams, then jump the clock past the 200ms lifetime. They must be
	// counted as expired before Close, and the receiver must never see them.
	clock := link.NewManualClock(testTime())
	a, b := link.NewMockPair(clock, 0)
	blocked := &blockSendIO{PacketIO: a, gate: make(chan struct{})}
	client := New(true, blocked, clock).(*session)
	server := New(false, b, clock).(*session)
	t.Cleanup(func() { blocked.close(); client.Close(); server.Close() })
	require.NoError(t, client.SendDatagram(context.Background(), 9, []byte("first")))
	require.NoError(t, client.SendDatagram(context.Background(), 9, []byte("second")))
	require.GreaterOrEqual(t, client.Stats().DgramSendQ, 1, "datagrams must be queued while sends are blocked")
	for i := 0; i < 20 && client.Stats().DatagramsExpired == 0; i++ {
		a.Pair().Advance(100 * time.Millisecond)
		yield(500)
	}
	require.GreaterOrEqual(t, client.Stats().DatagramsExpired, uint64(1), "expired datagrams must be counted before Close")
	// The receiver must never see an expired datagram.
	rctx, rcancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer rcancel()
	_, _, err = server.ReceiveDatagram(rctx)
	require.Error(t, err)
	blocked.close()
	require.NoError(t, client.Close())
	require.Equal(t, 0, client.Stats().DgramSendQ)
}

// TestM1ACKOnlyDoesNotReply verifies receiving an ACK-only frame does not
// trigger an ACK reply.
func TestM1ACKOnlyDoesNotReply(t *testing.T) {
	clock := link.NewManualClock(testTime())
	a, b := link.NewMockPair(clock, 0)
	server := New(false, b, clock).(*session)
	t.Cleanup(func() { server.Close(); a.Close() })

	sendFrame(t, a, 0, 1, &wire.ACKBody{Path: 0, Ranges: []wire.Range{{Lo: 1, Hi: 1}}})
	yield(500)
	require.Equal(t, uint64(0), server.Stats().ACKsSent)
}

// TestM1ResourceZeroOnCloseAndConcurrentCancel really fills the 4MiB
// connection send budget and the 64-descriptor limit, parks a write on the
// exhausted budget, then concurrently cancels Open/Accept, expires a read
// deadline and closes both sessions; every resource counter must return to
// zero.
func TestM1ResourceZeroOnCloseAndConcurrentCancel(t *testing.T) {
	env := newTestEnv(t, 0)

	// Fill the server accept queue to the 64-descriptor limit.
	opened := make([]contract.Stream, 0, maxActiveStreams)
	for range maxActiveStreams {
		env.pair.Advance(50 * time.Millisecond)
		st, err := env.client.OpenStream(context.Background())
		require.NoError(t, err)
		opened = append(opened, st)
	}
	env.pair.Advance(50 * time.Millisecond)
	require.Equal(t, maxActiveStreams, env.server.Stats().AcceptQueue)

	// Freeze ACKs so the connection send budget stays fully charged.
	env.pair.SetScript(func(dir, seq int) link.ScriptEvent {
		if dir == 1 {
			return link.ScriptEvent{Drop: true}
		}
		return link.ScriptEvent{}
	})
	payload := pattern(maxStreamSendBytes)
	n, err := opened[0].Write(payload)
	require.NoError(t, err)
	require.Equal(t, len(payload), n)
	n, err = opened[1].Write(payload)
	require.NoError(t, err)
	require.Equal(t, len(payload), n)
	require.Equal(t, 2*maxStreamSendBytes, env.client.Stats().SendBudget, "connection send budget must be fully charged")

	// A write parks on the exhausted connection budget.
	wch := make(chan error, 1)
	go func() {
		_, err := opened[2].Write([]byte("x"))
		wch <- err
	}()
	yield(4000)
	select {
	case err := <-wch:
		t.Fatalf("write must park on the full budget, got %v", err)
	default:
	}

	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Add(4)
	go func() {
		defer wg.Done()
		_, _ = env.server.AcceptStream(ctx)
	}()
	go func() {
		defer wg.Done()
		_ = opened[3].SetDeadline(time.Now().Add(time.Millisecond))
		buf := make([]byte, 16)
		_, _ = opened[3].Read(buf)
	}()
	go func() {
		defer wg.Done()
		_, _ = env.client.OpenStream(ctx) // at the descriptor limit: rejected locally
	}()
	go func() {
		defer wg.Done()
		cancel()
		_ = env.client.Close()
		_ = env.server.Close()
	}()
	wg.Wait()

	// The parked write must fail once the session shuts down.
	waitFor(t, "parked write fails on close", func() bool {
		select {
		case err := <-wch:
			return err != nil
		default:
			return false
		}
	})

	// Both sessions closed: every resource counter must be zero.
	stC := env.client.Stats()
	stS := env.server.Stats()
	require.Equal(t, 0, stC.ActiveStreams)
	require.Equal(t, 0, stC.SendBudget)
	require.Equal(t, 0, stC.SendSegments)
	require.Equal(t, 0, stC.Inflight)
	require.Equal(t, 0, stC.InflightBytes)
	require.Equal(t, 0, stC.PendingOps)
	require.Equal(t, 0, stC.PendingResets)
	require.Equal(t, 0, stC.TxQ)
	require.Equal(t, 0, stC.ACKQueue)
	require.Equal(t, 0, stC.SendRecords)
	require.Equal(t, 0, stC.DgramSendQ)
	require.Equal(t, 0, stC.ConnRecvBytes)
	require.Equal(t, 0, stS.ActiveStreams)
	require.Equal(t, 0, stS.AcceptQueue)
	require.Equal(t, 0, stS.ConnRecvBytes)
	require.Equal(t, 0, stS.SendBudget)
	require.Equal(t, 0, stS.SendSegments)
	require.Equal(t, 0, stS.Inflight)
	require.Equal(t, 0, stS.InflightBytes)
	require.Equal(t, 0, stS.PendingOps)
	require.Equal(t, 0, stS.TxQ)
	require.Equal(t, 0, stS.ACKQueue)
	require.Equal(t, 0, stS.SendRecords)
	_ = net.ErrClosed
}
