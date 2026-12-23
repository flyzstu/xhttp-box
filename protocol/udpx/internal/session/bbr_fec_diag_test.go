//go:build with_udpx

package session

import (
	"bytes"
	"fmt"
	"testing"
	"time"

	"github.com/sagernet/sing-box/protocol/udpx/internal/contract"
	"github.com/sagernet/sing-box/protocol/udpx/internal/link"
	"github.com/stretchr/testify/require"
)

func TestBBRQuicheFECDiagnosis(t *testing.T) {
	if testing.Short() {
		t.Skip("short mode")
	}
	type scenario struct {
		name      string
		oneWay    time.Duration
		dropEvery int // 0 = no loss; N = drop 1 in N packets on dir 0
		k, r      byte
		autoFEC   bool
	}
	scenarios := []scenario{
		{name: "rtt60_loss0_fecOff", oneWay: 30 * time.Millisecond, dropEvery: 0, k: 0, r: 0},
		{name: "rtt60_loss0_fec8x1", oneWay: 30 * time.Millisecond, dropEvery: 0, k: 8, r: 1},
		{name: "rtt60_loss2pct_fecOff", oneWay: 30 * time.Millisecond, dropEvery: 50, k: 0, r: 0},
		{name: "rtt60_loss2pct_fec8x1", oneWay: 30 * time.Millisecond, dropEvery: 50, k: 8, r: 1},
		{name: "rtt60_loss5pct_fecOff", oneWay: 30 * time.Millisecond, dropEvery: 20, k: 0, r: 0},
		{name: "rtt60_loss5pct_fec8x1", oneWay: 30 * time.Millisecond, dropEvery: 20, k: 8, r: 1},
		{name: "rtt150_loss2pct_fecOff", oneWay: 75 * time.Millisecond, dropEvery: 50, k: 0, r: 0},
		{name: "rtt150_loss2pct_fec8x1", oneWay: 75 * time.Millisecond, dropEvery: 50, k: 8, r: 1},
		{name: "rtt150_loss5pct_fecOff", oneWay: 75 * time.Millisecond, dropEvery: 20, k: 0, r: 0},
		{name: "rtt150_loss5pct_fec8x1", oneWay: 75 * time.Millisecond, dropEvery: 20, k: 8, r: 1},
		{name: "rtt150_ackLoss10_fecOff", oneWay: 75 * time.Millisecond, dropEvery: -10, k: 0, r: 0},
		{name: "rtt150_ackLoss10_fec8x1", oneWay: 75 * time.Millisecond, dropEvery: -10, k: 8, r: 1},
	}

	const total = 512 * 1024
	payload := pattern(total)

	for _, sc := range scenarios {
		t.Run(sc.name, func(t *testing.T) {
			clock := link.NewManualClock(testTime())
			a, b := link.NewMockPair(clock, sc.oneWay)
			if sc.dropEvery > 0 {
				a.Pair().SetScript(func(dir, seq int) link.ScriptEvent {
					return link.ScriptEvent{Drop: dir == 0 && seq > 5 && seq%sc.dropEvery == 0}
				})
			} else if sc.dropEvery < 0 {
				n := -sc.dropEvery
				a.Pair().SetScript(func(dir, seq int) link.ScriptEvent {
					return link.ScriptEvent{Drop: dir == 1 && seq > 5 && seq%n == 0}
				})
			}
			c := NewM2(true, a, clock).(*session)
			s := NewM2(false, b, clock).(*session)
			defer c.Close()
			defer s.Close()
			require.NoError(t, c.SetCC("bbr_quiche"))
			require.NoError(t, s.SetCC("bbr_quiche"))
			require.NoError(t, c.SetFEC(sc.k, sc.r))
			require.NoError(t, s.SetFEC(sc.k, sc.r))
			require.NoError(t, c.SetObserve(true))

			e := &testEnv{clock: clock, pair: a.Pair(), a: a, b: b, client: c, server: s}
			openCh := make(chan any, 1)
			acceptCh := make(chan any, 1)
			go func() {
				st, err := c.OpenStream(t.Context())
				if err != nil {
					openCh <- err
					return
				}
				openCh <- st
			}()
			go func() {
				st, err := s.AcceptStream(t.Context())
				if err != nil {
					acceptCh <- err
					return
				}
				acceptCh <- st
			}()
			e.pump(t, "open", func() bool { return len(openCh) > 0 && len(acceptCh) > 0 }, 5*time.Millisecond, 500)
			cs, ok := (<-openCh).(contract.Stream)
			require.True(t, ok)
			ss, ok := (<-acceptCh).(contract.Stream)
			require.True(t, ok)

			startAt := clock.Now()
			werr := make(chan error, 1)
			go func() {
				_, err := cs.Write(payload)
				werr <- err
			}()
			readCh := make(chan []byte, 1)
			go func() { readCh <- readAll(t, ss, total) }()
			e.pump(t, "read", func() bool { return len(readCh) > 0 }, time.Millisecond, 50000)
			got := <-readCh
			require.NoError(t, <-werr)
			require.True(t, bytes.Equal(payload, got))
			elapsed := clock.Now().Sub(startAt)
			mbps := float64(total*8) / elapsed.Seconds() / 1e6
			obs := c.Observe()
			cwnd := obs.Stats.Cwnd
			var pacing uint64
			_ = c.configure(func() error {
				pacing, _ = c.m2.current.cc.RateBytesPerSecond()
				return nil
			})
			t.Logf("DIAG %-24s mbps=%6.2f elapsed=%7v cwnd=%7d pacing=%9dB/s retrans=%4d fastLoss=%4d timeouts=%3d parity=%4d recov=%3d blk[cwnd=%v pacing=%v credit=%v writer=%v]",
				sc.name, mbps, elapsed, cwnd, pacing,
				obs.Stats.Retransmits, obs.Send.FastLosses, obs.QualityTotals.Timeouts,
				obs.Send.ParitySends, s.Stats().Recovered,
				blockedCause(obs, "cwnd"), blockedCause(obs, "pacing"),
				blockedCause(obs, "credit"), blockedCause(obs, "writer"))
			if sc.dropEvery == 0 {
				require.Zero(t, obs.Stats.Retransmits, "no spurious RTO retransmits on lossless link")
			} else if sc.dropEvery < 0 {
				require.LessOrEqual(t, obs.Stats.Retransmits, uint64(10), "reverse ACK loss should not trigger spurious RTO storm")
			}
			_ = fmt.Sprintf("")
		})
	}
}
