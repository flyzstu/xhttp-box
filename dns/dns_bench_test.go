package dns

import (
	"context"
	"net"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"

	mDNS "github.com/miekg/dns"
)

// Reproducible DNS benchmarks at the client level (cache + in-flight dedup):
// hot cache, cold cache, cache bypass, and concurrent same-domain lookups
// which exercise in-flight exchange deduplication.
//
//	go test ./dns -run '^$' -bench . -benchmem -count 5

type benchDNSTransport struct {
	delay time.Duration
	calls atomic.Int64
}

func (t *benchDNSTransport) Start(adapter.StartStage, *adapter.Scope) error { return nil }
func (t *benchDNSTransport) Type() string                                   { return "bench" }
func (t *benchDNSTransport) Tag() string                                    { return "bench" }
func (t *benchDNSTransport) Dependencies() []string                         { return nil }
func (t *benchDNSTransport) Reset()                                         {}

func (t *benchDNSTransport) Exchange(_ context.Context, message *mDNS.Msg) (*mDNS.Msg, error) {
	t.calls.Add(1)
	if t.delay > 0 {
		time.Sleep(t.delay)
	}
	response := new(mDNS.Msg)
	response.SetReply(message)
	for _, question := range message.Question {
		if question.Qtype == mDNS.TypeA {
			response.Answer = append(response.Answer, &mDNS.A{
				Hdr: mDNS.RR_Header{Name: question.Name, Rrtype: mDNS.TypeA, Class: mDNS.ClassINET, Ttl: 600},
				A:   net.IPv4(1, 2, 3, 4),
			})
		}
	}
	return response, nil
}

func (t *benchDNSTransport) ExchangeAsync(ctx context.Context, message *mDNS.Msg, callback func(response *mDNS.Msg, err error)) {
	response, err := t.Exchange(ctx, message)
	callback(response, err)
}

func newBenchClient(tb testing.TB, transport *benchDNSTransport, disableCache bool) *Client {
	tb.Helper()
	ctx := context.Background()
	return NewClient(ClientOptions{
		Context:       ctx,
		Timeout:       3 * time.Second,
		DisableCache:  disableCache,
		CacheCapacity: 4096,
		Logger:        log.NewNOPFactory().NewLogger("dns"),
	})
}

func benchLookup(tb testing.TB, client *Client, transport *benchDNSTransport, domain string, options adapter.DNSQueryOptions) {
	tb.Helper()
	addrs, err := client.Lookup(context.Background(), transport, domain, options, nil)
	if err != nil {
		tb.Fatal(err)
	}
	if len(addrs) != 1 || addrs[0].Unmap().String() != "1.2.3.4" {
		tb.Fatal("unexpected addresses: ", addrs)
	}
}

func benchDomain(i int) string {
	return "d" + strconv.Itoa(i) + ".bench.test"
}

func BenchmarkDNSClient(b *testing.B) {
	benchOptions := adapter.DNSQueryOptions{Strategy: C.DomainStrategyIPv4Only}

	b.Run("HotCache", func(b *testing.B) {
		transport := &benchDNSTransport{}
		client := newBenchClient(b, transport, false)
		benchLookup(b, client, transport, benchDomain(0), benchOptions) // warm
		b.ReportAllocs()
		b.ResetTimer()
		for b.Loop() {
			benchLookup(b, client, transport, benchDomain(0), benchOptions)
		}
	})

	b.Run("ColdCache", func(b *testing.B) {
		transport := &benchDNSTransport{}
		client := newBenchClient(b, transport, false)
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; b.Loop(); i++ {
			b.StopTimer()
			client.ClearCache()
			b.StartTimer()
			benchLookup(b, client, transport, benchDomain(i), benchOptions)
		}
	})

	b.Run("ColdCacheDisabled", func(b *testing.B) {
		transport := &benchDNSTransport{}
		client := newBenchClient(b, transport, true)
		b.ReportAllocs()
		b.ResetTimer()
		for b.Loop() {
			benchLookup(b, client, transport, benchDomain(0), benchOptions)
		}
	})

	// Concurrent lookups for the same domain: in-flight exchange dedup should
	// collapse them into one transport call. Transport delay models upstream RTT.
	b.Run("ParallelSameDomain", func(b *testing.B) {
		transport := &benchDNSTransport{delay: time.Millisecond}
		client := newBenchClient(b, transport, false)
		b.ReportAllocs()
		b.ResetTimer()
		b.RunParallel(func(pb *testing.PB) {
			for pb.Next() {
				benchLookup(b, client, transport, benchDomain(0), benchOptions)
			}
		})
		b.StopTimer()
		b.ReportMetric(float64(transport.calls.Load())/float64(b.N), "transport-calls/op")
	})

	b.Run("ParallelHotCache", func(b *testing.B) {
		transport := &benchDNSTransport{delay: time.Millisecond}
		client := newBenchClient(b, transport, false)
		benchLookup(b, client, transport, benchDomain(0), benchOptions) // warm
		b.ReportAllocs()
		b.ResetTimer()
		b.RunParallel(func(pb *testing.PB) {
			for pb.Next() {
				benchLookup(b, client, transport, benchDomain(0), benchOptions)
			}
		})
		b.StopTimer()
		b.ReportMetric(float64(transport.calls.Load())/float64(b.N), "transport-calls/op")
	})
}
