//go:build with_udpx

package session

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"math/rand/v2"
	"os"
	"runtime"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/sagernet/sing-box/protocol/udpx/internal/contract"
	"github.com/sagernet/sing-box/protocol/udpx/internal/wire"
)

type labClock struct{}
type labTimer struct{ *time.Timer }

func (labClock) Now() time.Time                          { return time.Now() }
func (labClock) NewTimer(d time.Duration) contract.Timer { return labTimer{time.NewTimer(d)} }
func (t labTimer) C() <-chan time.Time                   { return t.Timer.C }

type labProfile struct {
	name               string
	rtt, loss, streams int
}
type labLink struct {
	rx, tx                   chan contract.Packet
	profile                  labProfile
	rng                      *rand.Rand
	mu                       sync.Mutex
	start, next              time.Time
	packets, lost, wireBytes int
}

func (l *labLink) Close() error { return nil }
func (l *labLink) Receive(ctx context.Context) (contract.Packet, error) {
	select {
	case p := <-l.rx:
		return p, nil
	case <-ctx.Done():
		return contract.Packet{}, ctx.Err()
	}
}
func (l *labLink) Send(ctx context.Context, p contract.Packet) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	delay := time.Duration(l.profile.rtt) * time.Millisecond / 2
	if !l.start.IsZero() {
		l.packets++
		l.wireBytes += len(p.Bytes)
		rate := 10_000_000
		if l.profile.name == "variable" && now.Sub(l.start)/(200*time.Millisecond)%2 == 1 {
			rate = 1_000_000
		}
		if l.next.Before(now) {
			l.next = now
		}
		l.next = l.next.Add(time.Second * time.Duration(len(p.Bytes)*8) / time.Duration(rate))
		delay += l.next.Sub(now)
		if l.profile.name == "reorder" && l.packets%9 == 0 {
			delay += 60 * time.Millisecond
		}
		drop := l.rng.IntN(100) < l.profile.loss
		if l.profile.name == "burst" {
			drop = l.packets%50 < 4
		}
		if l.profile.name == "fin" {
			drop = l.lost == 0 && (wire.Type(p.Bytes[1]) == wire.TypeStream || wire.Type(p.Bytes[1]) == wire.TypeData)
		}
		if drop {
			l.lost++
			return nil
		}
	}
	p.Bytes = bytes.Clone(p.Bytes)
	time.AfterFunc(delay, func() { l.tx <- p })
	return nil
}
func labEndpoints(p labProfile, seed uint64) (*labLink, *labLink) {
	a, b := make(chan contract.Packet, 4096), make(chan contract.Packet, 4096)
	return &labLink{rx: a, tx: b, profile: p, rng: rand.New(rand.NewPCG(seed, 1))}, &labLink{rx: b, tx: a, profile: p, rng: rand.New(rand.NewPCG(seed, 2))}
}
func (l *labLink) begin(at time.Time) { l.mu.Lock(); defer l.mu.Unlock(); l.start = at }

type labResult struct {
	elapsed               time.Duration
	gaps                  []time.Duration
	sent, lost, wireBytes int
	retry, recovered      uint64
	status                string
}

func runLab(t *testing.T, p labProfile, mode string, seed uint64) (result labResult) {
	synctest.Test(t, func(t *testing.T) {
		a, b := labEndpoints(p, seed)
		c, s := start(true, a, labClock{}, mode != "M1"), start(false, b, labClock{}, mode != "M1")
		defer c.Close()
		defer s.Close()
		if mode == "off" {
			if err := c.SetFEC(0, 0); err != nil {
				t.Fatal(err)
			}
		}
		var send, recv []contract.Stream
		for range p.streams {
			x, err := c.OpenStream(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			y, err := s.AcceptStream(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			send = append(send, x)
			recv = append(recv, y)
		}
		synctest.Wait()
		payload := pattern(128 * 1024 / p.streams)
		at := time.Now()
		a.begin(at)
		b.begin(at)
		type readout struct {
			gaps []time.Duration
			err  error
		}
		done := make(chan readout, p.streams)
		for i, x := range send {
			_, err := x.Write(payload)
			if err != nil {
				t.Fatal(err)
			}
			go func(y contract.Stream) {
				out := readout{}
				last := at
				buf := make([]byte, 1024)
				for offset := 0; offset < len(payload); offset += len(buf) {
					if _, out.err = io.ReadFull(y, buf); out.err != nil {
						break
					}
					if !bytes.Equal(buf, payload[offset:offset+len(buf)]) {
						t.Error("payload mismatch")
						break
					}
					now := time.Now()
					out.gaps = append(out.gaps, now.Sub(last))
					last = now
				}
				done <- out
			}(recv[i])
		}
		if p.name == "migration" {
			time.Sleep(150 * time.Millisecond)
			for _, peer := range []*session{s, c} {
				for {
					err := peer.ApplyPath(PathEvent{ID: 1, Generation: 1, Confirmed: true, Validated: true})
					if err == nil {
						break
					}
					if err != ErrBusy {
						t.Fatal(err)
					}
					time.Sleep(time.Millisecond)
				}
			}
		}
		result.status = "ok"
		for range recv {
			select {
			case out := <-done:
				result.gaps = append(result.gaps, out.gaps...)
				if out.err != nil {
					result.status = "read_error"
				}
			case <-time.After(120 * time.Second):
				result.status = "timeout"
				return
			}
		}
		result.elapsed = time.Since(at)
		synctest.Wait()
		result.retry = c.Stats().Retransmits
		result.recovered = s.Stats().Recovered
		a.mu.Lock()
		result.sent, result.lost, result.wireBytes = a.packets, a.lost, a.wireBytes
		a.mu.Unlock()
	})
	return
}

// TestWeakNetwork is opt-in. Each row measures one independent transfer.
func TestWeakNetwork(t *testing.T) {
	if os.Getenv("UDPX_LAB") == "" {
		t.Skip("set UDPX_LAB=1")
	}
	var profiles []labProfile
	for _, rtt := range []int{20, 80, 150, 300} {
		for _, loss := range []int{0, 1, 3, 5, 10, 20} {
			profiles = append(profiles, labProfile{"random", rtt, loss, 1})
		}
	}
	for _, name := range []string{"burst", "reorder", "variable", "multi", "migration"} {
		p := labProfile{name, 80, 0, 1}
		if name == "multi" {
			p.streams = 4
		}
		profiles = append(profiles, p)
	}
	fmt.Println("LAB scenario,rtt_ms,loss_pct,mode,seed,status,mbps,p95_ms,p99_ms,packets,drops,retries,recovered,wire_bytes,alloc_bytes")
	for _, p := range profiles {
		for _, mode := range []string{"M1", "off", "8+1"} {
			if filter := os.Getenv("UDPX_MODE"); filter != "" && mode != filter {
				continue
			}
			if mode == "M1" && p.name == "migration" {
				continue
			}
			for seed := uint64(1); seed <= 3; seed++ {
				var before, after runtime.MemStats
				runtime.ReadMemStats(&before)
				r := runLab(t, p, mode, seed)
				runtime.ReadMemStats(&after)
				slices.Sort(r.gaps)
				q := func(n int) float64 {
					if len(r.gaps) == 0 {
						return 0
					}
					return float64(r.gaps[(len(r.gaps)*n+99)/100-1]) / 1e6
				}
				speed := 0.0
				if r.status == "ok" {
					speed = 128 * 1024 * 8 / r.elapsed.Seconds() / 1e6
				}
				fmt.Printf("LAB %s,%d,%d,%s,%d,%s,%.5f,%.3f,%.3f,%d,%d,%d,%d,%d,%d\n", p.name, p.rtt, p.loss, mode, seed, r.status, speed, q(95), q(99), r.sent, r.lost, r.retry, r.recovered, r.wireBytes, after.TotalAlloc-before.TotalAlloc)
			}
		}
	}
}

func TestAuditPNWrap(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := &session{clock: labClock{}}
		for n := uint64(1); n <= maxRecvPNs; n++ {
			s.markReceived(n)
		}
		s.handleFrame(recvEvent{frame: wire.Frame{PN: maxRecvPNs + 1, Type: wire.TypeDatagram, Body: &wire.DatagramBody{Association: 1, Data: []byte("new")}}})
		if len(s.dgramRecvQ) != 1 {
			t.Errorf("fresh PN dropped: highest=%d, duplicate=%d, ACKs=%d", s.recvHighest, s.statDupFrames.Load(), len(s.ackQ))
		}
	})
}

func TestAuditHalfClose(t *testing.T) {
	for _, mode := range []string{"M1", "off", "8+1"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				a, b := labEndpoints(labProfile{"fin", 20, 0, 1}, 1)
				c, s := start(true, a, labClock{}, mode != "M1"), start(false, b, labClock{}, mode != "M1")
				defer c.Close()
				defer s.Close()
				if mode == "off" {
					if err := c.SetFEC(0, 0); err != nil {
						t.Fatal(err)
					}
				}
				x, err := c.OpenStream(t.Context())
				if err != nil {
					t.Fatal(err)
				}
				y, err := s.AcceptStream(t.Context())
				if err != nil {
					t.Fatal(err)
				}
				a.begin(time.Now())
				if _, err = x.Write(pattern(1500)); err != nil {
					t.Fatal(err)
				}
				if err = x.CloseWrite(); err != nil {
					t.Fatal(err)
				}
				if err = y.CloseWrite(); err != nil {
					t.Fatal(err)
				}
				time.Sleep(3 * time.Second)
				if err = y.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
					t.Fatal(err)
				}
				got, err := io.ReadAll(y)
				if err != nil || !bytes.Equal(got, pattern(1500)) {
					t.Fatalf("read=%d err=%v", len(got), err)
				}
				synctest.Wait()
				if a.lost != 1 || c.Stats().Retransmits == 0 {
					t.Fatal("expected loss and retransmission")
				}
				for _, peer := range []*session{c, s} {
					stats := peer.Stats()
					if stats.ActiveStreams != 0 || stats.SendBudget != 0 || stats.SendSegments != 0 {
						t.Fatalf("stream resources retained: %+v", stats)
					}
				}
			})
		})
	}
}

func TestReceiveWindowCycles(t *testing.T) {
	s := &session{}
	for n := uint64(1); n <= 4*maxRecvPNs; n++ {
		if s.pnReceived(n) || !s.markReceived(n) || !s.pnReceived(n) || s.markReceived(n) {
			t.Fatalf("bad duplicate state at %d", n)
		}
	}
	last := s.recvHighest
	if s.pnReceived(last+2) || !s.pnReceived(last+2-maxRecvPNs) {
		t.Fatal("lookup mutated live window")
	}
	s.markReceived(last + 2)
	if s.pnReceived(last+1) || !s.markReceived(last+1) || !s.pnTooOld(last+2-maxRecvPNs) {
		t.Fatal("gap or late packet misclassified")
	}
	s.markReceived(^uint64(0) - 1)
	if s.pnReceived(last) || !s.markReceived(^uint64(0)) {
		t.Fatal("large jump or maximum PN misclassified")
	}
}

// TestLongTransfer crosses the receive bitmap and both send budgets.
// Keep the expensive sustained transfer in the opt-in lab suite.
func TestLongTransfer(t *testing.T) {
	if os.Getenv("UDPX_LAB") == "" {
		t.Skip("set UDPX_LAB=1")
	}
	for _, mode := range []string{"M1", "off", "8+1"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				a, b := labEndpoints(labProfile{"random", 20, 1, 1}, 1)
				c, s := start(true, a, labClock{}, mode != "M1"), start(false, b, labClock{}, mode != "M1")
				defer c.Close()
				defer s.Close()
				if mode == "off" {
					if err := c.SetFEC(0, 0); err != nil {
						t.Fatal(err)
					}
				}
				x, err := c.OpenStream(t.Context())
				if err != nil {
					t.Fatal(err)
				}
				y, err := s.AcceptStream(t.Context())
				if err != nil {
					t.Fatal(err)
				}
				a.begin(time.Now())
				b.begin(time.Now())
				data := make([]byte, 5<<20)
				rng := rand.New(rand.NewPCG(42, 43))
				for i := range data {
					data[i] = byte(rng.Uint64())
				}
				done := make(chan error, 1)
				go func() {
					_, err := x.Write(data)
					if err == nil {
						err = x.CloseWrite()
					}
					done <- err
				}()
				if err = y.SetReadDeadline(time.Now().Add(5 * time.Minute)); err != nil {
					t.Fatal(err)
				}
				got, err := io.ReadAll(y)
				if err != nil || !bytes.Equal(got, data) {
					t.Fatalf("read %d bytes, err=%v", len(got), err)
				}
				if err = <-done; err != nil {
					t.Fatal(err)
				}
			})
		})
	}
}
