package dns

import (
	"context"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"

	mDNS "github.com/miekg/dns"
)

type socketDNSTransport struct {
	benchDNSTransport
	address string
	active  atomic.Int64
	peak    atomic.Int64
}

func (s *socketDNSTransport) Exchange(ctx context.Context, q *mDNS.Msg) (*mDNS.Msg, error) {
	s.calls.Add(1)
	active := s.active.Add(1)
	defer s.active.Add(-1)
	for previous := s.peak.Load(); active > previous; previous = s.peak.Load() {
		if s.peak.CompareAndSwap(previous, active) {
			break
		}
	}
	response, _, err := (&mDNS.Client{Net: "udp", Timeout: time.Second}).ExchangeContext(ctx, q, s.address)
	return response, err
}

func (s *socketDNSTransport) ExchangeAsync(ctx context.Context, q *mDNS.Msg, callback func(*mDNS.Msg, error)) {
	go func() { response, err := s.Exchange(ctx, q); callback(response, err) }()
}

func TestSocketDNSDedup(t *testing.T) {
	for _, firstFailure := range []bool{false, true} {
		name := "ColdSuccess"
		if firstFailure {
			name = "RetryAfterFailure"
		}
		t.Run(name, func(t *testing.T) {
			incoming, err := net.ListenPacket("udp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			entered := make(chan struct{})
			release := make(chan struct{})
			var sequence atomic.Int64
			server := &mDNS.Server{PacketConn: incoming, Handler: mDNS.HandlerFunc(func(w mDNS.ResponseWriter, q *mDNS.Msg) {
				n := sequence.Add(1)
				if n == 1 {
					close(entered)
					<-release
				}
				response := new(mDNS.Msg)
				response.SetReply(q)
				if firstFailure && n == 1 {
					response.Rcode = mDNS.RcodeServerFailure
				} else {
					response.Answer = []mDNS.RR{&mDNS.A{Hdr: mDNS.RR_Header{Name: q.Question[0].Name, Rrtype: mDNS.TypeA, Class: mDNS.ClassINET, Ttl: 60}, A: net.IPv4(127, 0, 0, 1)}}
				}
				_ = w.WriteMsg(response)
			})}
			ready := make(chan struct{})
			done := make(chan error, 1)
			server.NotifyStartedFunc = func() { close(ready) }
			go func() { done <- server.ActivateAndServe() }()
			<-ready
			var releaseOnce sync.Once
			t.Cleanup(func() {
				releaseOnce.Do(func() { close(release) })
				_ = server.Shutdown()
				if err := <-done; err != nil {
					t.Error(err)
				}
			})
			transport := &socketDNSTransport{address: incoming.LocalAddr().String()}
			client := newBenchClient(t, nil, false)
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			exchange := func(id uint16) error {
				query := new(mDNS.Msg)
				query.SetQuestion("cold.local.test.", mDNS.TypeA)
				query.Id = id
				response, err := client.Exchange(ctx, transport, query, adapter.DNSQueryOptions{}, nil)
				if err != nil {
					return err
				}
				if response.Id != id {
					return &socketDNSMismatch{}
				}
				if response.Rcode == mDNS.RcodeServerFailure && id == 1 {
					return nil
				}
				if len(response.Answer) != 1 {
					return &socketDNSMismatch{}
				}
				return nil
			}
			results := make(chan error, 25)
			go func() { results <- exchange(1) }()
			select {
			case <-entered:
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
			var waiting sync.WaitGroup
			waiting.Add(24)
			for i := range 24 {
				go func() { waiting.Done(); results <- exchange(uint16(i + 2)) }()
			}
			waiting.Wait()
			// A bounded delay lets real socket clients reach in-flight waiting;
			// the first DNS handler owns a channel gate instead of a slow server.
			timer := time.AfterFunc(5*time.Millisecond, func() { releaseOnce.Do(func() { close(release) }) })
			defer timer.Stop()
			for range 25 {
				if err := <-results; err != nil {
					t.Fatal(err)
				}
			}
			want := int64(1)
			if firstFailure {
				want = 2
			}
			t.Logf("DNS_SOCKET_METRIC case=%s clients=25 upstream=%d peak=%d", name, transport.calls.Load(), transport.peak.Load())
			if os.Getenv("PERF_SOCKET_LEGACY") != "1" && (transport.calls.Load() != want || transport.peak.Load() != 1) {
				t.Fatalf("DNS stampede: calls=%d peak=%d", transport.calls.Load(), transport.peak.Load())
			}
			before := transport.calls.Load()
			if err := exchange(200); err != nil {
				t.Fatal(err)
			}
			if transport.calls.Load() != before {
				t.Fatal("hot hit reached DNS server")
			}
			query := new(mDNS.Msg)
			query.SetQuestion("cold.local.test.", mDNS.TypeA)
			if _, err := client.Exchange(ctx, transport, query, adapter.DNSQueryOptions{DisableCache: true}, nil); err != nil {
				t.Fatal(err)
			}
			if transport.calls.Load() != before+1 {
				t.Fatal("cache bypass did not reach DNS server")
			}
		})
	}
}

type socketDNSMismatch struct{}

func (*socketDNSMismatch) Error() string { return "DNS socket response or message ID changed" }
