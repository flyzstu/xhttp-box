//go:build with_udpx

package session

import (
	"sync"
	"testing"
	"time"

	"github.com/sagernet/sing-box/protocol/udpx/internal/contract"
	"github.com/sagernet/sing-box/protocol/udpx/internal/link"

	"github.com/stretchr/testify/require"
)

// Control frames consume and release congestion window, but their delivery
// must never become a bandwidth sample: a direction that is idle except for
// MAX_DATA/PING traffic would otherwise decay BBR's maxBW to near zero and
// leave the next data burst stuck in a slow ProbeBW cycle.
func TestBBRControlAcksDoNotSampleBandwidth(t *testing.T) {
	b := newBBR()
	now := testTime()
	var pn uint64
	sendAck := func(size int, control bool, at time.Time) {
		pn++
		b.OnSent(contract.Sent{Path: 0, PN: pn, Size: size, At: at})
		b.OnAck(contract.Feedback{
			Packet:  contract.Sent{Path: 0, PN: pn, Size: size, At: at},
			Now:     at,
			RTT:     200 * time.Millisecond,
			SRTT:    200 * time.Millisecond,
			Control: control,
		})
	}
	sendAck(1200, false, now)
	for range 100 {
		sendAck(1200, false, now.Add(100*time.Millisecond))
	}
	sendAck(1200, false, now.Add(210*time.Millisecond))
	require.Greater(t, b.maxBW, 400_000.0, "data burst must raise maxBW")
	beforeBW, beforeWindow := b.maxBW, b.WindowBytes()

	at := now.Add(210 * time.Millisecond)
	for range 30 {
		at = at.Add(200 * time.Millisecond)
		sendAck(26, true, at)
	}
	require.Equal(t, beforeBW, b.maxBW, "control-frame ACKs must not replace data bandwidth samples")
	require.Equal(t, beforeWindow, b.WindowBytes(), "control-frame ACKs must not shrink the BBR window")
	require.Equal(t, 0, b.used, "control frames must still release congestion window")
}

// A reverse-direction phase that only produces MAX_DATA/PING control traffic
// must not be counted as data bandwidth. The session must mark feedback for
// control frames (MAX_DATA, PING, stream lifecycle) explicitly while keeping
// STREAM/DATAGRAM feedback as data.
func TestSessionMarksControlFrameFeedback(t *testing.T) {
	clock := link.NewManualClock(testTime())
	a, b := link.NewMockPair(clock, 0)
	env := &testEnv{clock: clock, pair: a.Pair(), a: a, b: b}
	env.client = start(true, a, clock, true)
	env.server = start(false, b, clock, true)
	t.Cleanup(func() {
		env.client.Close()
		env.server.Close()
	})
	require.NoError(t, env.client.SetFEC(0, 0))
	require.NoError(t, env.server.SetFEC(0, 0))
	spy := &feedbackSpy{}
	inject := func(s *session) {
		require.NoError(t, s.configure(func() error {
			s.m2.routes[0].cc = spy
			s.cc = spy
			return nil
		}))
	}
	inject(env.client)
	inject(env.server)

	cs, ss := env.openPair(t)

	// Upload enough bytes for the server reader to cross creditStep and
	// publish a MAX_DATA control frame.
	upload := pattern(270 * 1024)
	writeDone := make(chan error, 1)
	go func() {
		_, err := cs.Write(upload)
		writeDone <- err
	}()
	gotUpload := env.readN(t, ss, len(upload))
	require.NoError(t, env.waitErr(t, "upload write", writeDone))
	require.Equal(t, upload, gotUpload)

	// The MAX_DATA frame must be acknowledged as control.
	env.pump(t, "MAX_DATA ack", func() bool {
		return spy.hasAck(func(f contract.Feedback) bool {
			return f.Control && f.Packet.Size <= 64
		})
	}, 20*time.Millisecond, 200)

	// Reverse STREAM data must be acknowledged as data.
	download := pattern(16 * 1024)
	writeDone = make(chan error, 1)
	go func() {
		_, err := ss.Write(download)
		writeDone <- err
	}()
	gotDownload := env.readN(t, cs, len(download))
	require.NoError(t, env.waitErr(t, "download write", writeDone))
	require.Equal(t, download, gotDownload)
	require.True(t, spy.hasAck(func(f contract.Feedback) bool {
		return !f.Control && f.Packet.Size > 100
	}), "STREAM data must be reported as data feedback")
}

type feedbackSpy struct {
	mu     sync.Mutex
	acks   []contract.Feedback
	losses []contract.Feedback
}

func (s *feedbackSpy) Allow(time.Time, int, int) (bool, time.Duration) { return true, 0 }
func (s *feedbackSpy) OnSent(contract.Sent)                            {}
func (s *feedbackSpy) OnAck(f contract.Feedback) {
	s.mu.Lock()
	s.acks = append(s.acks, f)
	s.mu.Unlock()
}
func (s *feedbackSpy) OnLoss(f contract.Feedback) {
	s.mu.Lock()
	s.losses = append(s.losses, f)
	s.mu.Unlock()
}
func (s *feedbackSpy) hasLoss(match func(contract.Feedback) bool) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, f := range s.losses {
		if match(f) {
			return true
		}
	}
	return false
}
func (s *feedbackSpy) WindowBytes() int                   { return 1 << 20 }
func (s *feedbackSpy) RateBytesPerSecond() (uint64, bool) { return 1 << 20, true }
func (s *feedbackSpy) hasAck(match func(contract.Feedback) bool) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, f := range s.acks {
		if match(f) {
			return true
		}
	}
	return false
}
