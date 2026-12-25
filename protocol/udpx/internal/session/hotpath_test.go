//go:build with_udpx

package session

import (
	"bytes"
	"context"
	"io"
	"testing"
	"time"

	"github.com/sagernet/sing-box/protocol/udpx/internal/contract"
	"github.com/stretchr/testify/require"
)

func TestM2DelayedACKCoalescing(t *testing.T) {
	e := m2Pair(t)
	require.NoError(t, e.client.SetFEC(0, 0))
	require.NoError(t, e.server.SetFEC(0, 0))
	require.NoError(t, e.client.SetCC("brutal"))
	require.NoError(t, e.server.SetCC("brutal"))
	cs, ss := e.openPair(t)

	// Send 64 ordered stream chunks (~72 KiB). With ackCoalesceThreshold=2,
	// ordered bursts arriving within ackCoalesceDelay (3ms) should coalesce ACKs.
	payload := pattern(1137 * 64)
	_, err := cs.Write(payload)
	require.NoError(t, err)
	readCh := make(chan []byte, 1)
	go func() { readCh <- readAll(t, ss, len(payload)) }()
	var got []byte
	e.pump(t, "read ordered burst", func() bool {
		select {
		case got = <-readCh:
			return true
		default:
			return false
		}
	}, 100*time.Microsecond, 20000)
	require.True(t, bytes.Equal(payload, got))

	// Wait for the trailing delayed ACK (3ms) to flush and settle all inflight packets.
	e.pump(t, "settle trailing ack", func() bool {
		return e.client.Stats().Inflight == 0
	}, time.Millisecond, 1000)

	acksSent := e.server.Stats().ACKsSent
	// 1 OPEN + 64 STREAM chunks => without coalescing ~65 ACKs; with coalescing + batching far fewer.
	require.Less(t, acksSent, uint64(35), "ordered M2 data frames should coalesce ACKs")
	require.GreaterOrEqual(t, acksSent, uint64(2), "coalesced ACKs must still be emitted")
}

func TestM2PipelinedThroughputAndIntegrity(t *testing.T) {
	for _, tc := range []struct {
		name string
		k, r byte
	}{
		{name: "fec_off", k: 0, r: 0},
		{name: "fec_8x1", k: 8, r: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := m2Pair(t)
			c, s := env.client, env.server
			require.NoError(t, c.SetFEC(tc.k, tc.r))
			require.NoError(t, s.SetFEC(tc.k, tc.r))
			require.NoError(t, c.SetCC("brutal"))
			require.NoError(t, s.SetCC("brutal"))

			cs, ss := env.openPair(t)

			const total = 512 * 1024
			payload := pattern(total)
			done := make(chan error, 1)
			go func() {
				_, err := cs.Write(payload)
				done <- err
			}()
			got := env.readN(t, ss, total)
			require.NoError(t, <-done)
			require.True(t, bytes.Equal(payload, got))
			env.pump(t, "drain inflight", func() bool {
				return c.Stats().Inflight == 0
			}, time.Millisecond, 2000)
			require.Equal(t, initialCredit, uint64(1024*1024))
		})
	}
}

type chanPipeIO struct {
	tx     chan contract.Packet
	rx     chan contract.Packet
	closed chan struct{}
}

func newChanPipePair() (*chanPipeIO, *chanPipeIO) {
	ab := make(chan contract.Packet, 256)
	ba := make(chan contract.Packet, 256)
	closed := make(chan struct{})
	return &chanPipeIO{tx: ab, rx: ba, closed: closed}, &chanPipeIO{tx: ba, rx: ab, closed: closed}
}

func (c *chanPipeIO) Send(ctx context.Context, pkt contract.Packet) error {
	cp := make([]byte, len(pkt.Bytes))
	copy(cp, pkt.Bytes)
	select {
	case c.tx <- contract.Packet{Path: pkt.Path, Bytes: cp}:
		return nil
	case <-c.closed:
		return io.EOF
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (c *chanPipeIO) Receive(ctx context.Context) (contract.Packet, error) {
	select {
	case pkt := <-c.rx:
		return pkt, nil
	case <-c.closed:
		return contract.Packet{}, io.EOF
	case <-ctx.Done():
		return contract.Packet{}, ctx.Err()
	}
}

func (c *chanPipeIO) Close() error {
	select {
	case <-c.closed:
	default:
		close(c.closed)
	}
	return nil
}

type realBenchClock struct{}

func (realBenchClock) Now() time.Time { return time.Now() }
func (realBenchClock) NewTimer(d time.Duration) contract.Timer {
	return &realBenchTimer{t: time.NewTimer(d)}
}

type realBenchTimer struct{ t *time.Timer }

func (r *realBenchTimer) C() <-chan time.Time { return r.t.C }
func (r *realBenchTimer) Stop() bool          { return r.t.Stop() }

func BenchmarkM2StreamThroughput(b *testing.B) {
	for _, tc := range []struct {
		name string
		k, r byte
	}{
		{name: "fec_off", k: 0, r: 0},
		{name: "fec_8x1", k: 8, r: 1},
	} {
		b.Run(tc.name, func(b *testing.B) {
			a, peer := newChanPipePair()
			clk := realBenchClock{}
			c := NewM2(true, a, clk).(*session)
			s := NewM2(false, peer, clk).(*session)
			defer c.Close()
			defer s.Close()
			require.NoError(b, c.SetFEC(tc.k, tc.r))
			require.NoError(b, s.SetFEC(tc.k, tc.r))
			require.NoError(b, c.SetCC("brutal"))
			require.NoError(b, s.SetCC("brutal"))

			csCh := make(chan contract.Stream, 1)
			go func() {
				st, err := c.OpenStream(context.Background())
				if err == nil {
					csCh <- st
				}
			}()
			ss, err := s.AcceptStream(context.Background())
			require.NoError(b, err)
			cs := <-csCh

			const chunk = 64 * 1024
			src := bytes.Repeat([]byte{0x5a}, chunk)
			dst := make([]byte, chunk)
			b.SetBytes(chunk)
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				errCh := make(chan error, 1)
				go func() {
					_, werr := cs.Write(src)
					errCh <- werr
				}()
				_, rerr := io.ReadFull(ss, dst)
				require.NoError(b, rerr)
				require.NoError(b, <-errCh)
			}
			b.StopTimer()
		})
	}
}

type directChanPipeIO struct {
	*chanPipeIO
}

func (c *directChanPipeIO) SendDirect(pkt contract.Packet) error {
	return c.Send(context.Background(), pkt)
}

func BenchmarkM2DirectStreamThroughput(b *testing.B) {
	for _, tc := range []struct {
		name string
		k, r byte
	}{
		{name: "fec_off", k: 0, r: 0},
		{name: "fec_8x1", k: 8, r: 1},
	} {
		b.Run(tc.name, func(b *testing.B) {
			aBase, peerBase := newChanPipePair()
			a := &directChanPipeIO{aBase}
			peer := &directChanPipeIO{peerBase}
			clk := realBenchClock{}
			c := NewM2(true, a, clk).(*session)
			s := NewM2(false, peer, clk).(*session)
			defer c.Close()
			defer s.Close()
			require.NoError(b, c.SetFEC(tc.k, tc.r))
			require.NoError(b, s.SetFEC(tc.k, tc.r))
			require.NoError(b, c.SetCC("brutal"))
			require.NoError(b, s.SetCC("brutal"))

			csCh := make(chan contract.Stream, 1)
			go func() {
				st, err := c.OpenStream(context.Background())
				if err == nil {
					csCh <- st
				}
			}()
			ss, err := s.AcceptStream(context.Background())
			require.NoError(b, err)
			cs := <-csCh

			const chunk = 64 * 1024
			src := bytes.Repeat([]byte{0x5a}, chunk)
			dst := make([]byte, chunk)
			b.SetBytes(chunk)
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				errCh := make(chan error, 1)
				go func() {
					_, werr := cs.Write(src)
					errCh <- werr
				}()
				_, rerr := io.ReadFull(ss, dst)
				require.NoError(b, rerr)
				require.NoError(b, <-errCh)
			}
			b.StopTimer()
		})
	}
}
