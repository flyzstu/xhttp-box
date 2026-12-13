package dns

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"

	mDNS "github.com/miekg/dns"
)

func TestExchangeRetryOwnership(t *testing.T) {
	transport := &benchDNSTransport{}
	client := newBenchClient(t, transport, false)
	message := new(mDNS.Msg)
	message.SetQuestion("retry.test.", mDNS.TypeA)
	options := adapter.DNSQueryOptions{Timeout: time.Second}
	first, _, status, err := client.beginExchange(context.Background(), transport, message, options, nil, false)
	if err != nil || status != exchangeReady {
		t.Fatal(status, err)
	}
	defer first.release()
	_, _, status, err = client.beginExchange(context.Background(), transport, message, options, nil, false)
	if err != nil || status != exchangeWait {
		t.Fatal("concurrent cold query did not wait", status, err)
	}
	// An upstream failure releases ownership without populating the cache.
	first.release()
	second, _, status, err := client.beginExchange(context.Background(), transport, message, options, nil, false)
	if err != nil || status != exchangeReady {
		t.Fatal("retry did not acquire ownership", status, err)
	}
	defer second.release()
	_, _, status, err = client.beginExchange(context.Background(), transport, message, options, nil, false)
	if err != nil || status != exchangeWait {
		t.Fatal("retry stampede", status, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, _, status, err = client.beginExchange(ctx, transport, message, options, nil, true)
	if status != exchangeDone || !errors.Is(err, context.Canceled) {
		t.Fatal("cancellation lost", status, err)
	}
}

func TestExchangeCacheBoundaries(t *testing.T) {
	transport := &benchDNSTransport{}
	client := newBenchClient(t, transport, false)
	message := new(mDNS.Msg)
	message.SetQuestion("cache.test.", mDNS.TypeA)
	_, err := client.Exchange(context.Background(), transport, message, adapter.DNSQueryOptions{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	message.Id++
	response, err := client.Exchange(context.Background(), transport, message, adapter.DNSQueryOptions{}, nil)
	if err != nil || response.Id != message.Id || transport.calls.Load() != 1 {
		t.Fatal("cache ID or hot path changed", response, err, transport.calls.Load())
	}
	response.Answer = nil
	_, err = client.Exchange(context.Background(), transport, message, adapter.DNSQueryOptions{}, func(response *mDNS.Msg) bool {
		return len(response.Answer) == 0
	})
	if !errors.Is(err, ErrResponseRejectedCached) || transport.calls.Load() != 1 {
		t.Fatal("cached response checker bypassed", err)
	}
	options := adapter.DNSQueryOptions{ClientSubnet: netip.MustParsePrefix("192.0.2.0/24")}
	_, err = client.Exchange(context.Background(), transport, message, options, nil)
	if err != nil || transport.calls.Load() != 2 {
		t.Fatal("subnet cache isolation lost", err)
	}
	options.DisableCache = true
	_, err = client.Exchange(context.Background(), transport, message, options, nil)
	if err != nil || transport.calls.Load() != 3 {
		t.Fatal("explicit bypass ignored", err)
	}
	key := client.newCacheKey(transport, message.Question[0], message, adapter.DNSQueryOptions{})
	// Expire deterministically without a wall-clock sleep.
	client.cache.AddWithLifetime(key, response, -time.Second)
	_, err = client.Exchange(context.Background(), transport, message, adapter.DNSQueryOptions{}, nil)
	if err != nil || transport.calls.Load() != 4 {
		t.Fatal("expired answer reused", err)
	}
}

func TestExchangeAsyncWait(t *testing.T) {
	transport := &benchDNSTransport{}
	client := newBenchClient(t, transport, false)
	message := new(mDNS.Msg)
	message.SetQuestion("async.test.", mDNS.TypeA)
	options := adapter.DNSQueryOptions{Timeout: time.Second}
	operation, _, status, err := client.beginExchange(context.Background(), transport, message, options, nil, false)
	if err != nil || status != exchangeReady {
		t.Fatal(status, err)
	}
	defer operation.release()
	done := make(chan error, 1)
	client.ExchangeAsync(context.Background(), transport, message.Copy(), options, nil, func(response *mDNS.Msg, err error) {
		if err == nil && (response == nil || len(response.Answer) != 1) {
			err = ErrNotCached
		}
		done <- err
	})
	response, err := transport.Exchange(context.Background(), message)
	if err != nil {
		t.Fatal(err)
	}
	_, err = client.finishExchange(transport, operation, response)
	operation.release()
	if err != nil {
		t.Fatal(err)
	}
	select {
	case err = <-done:
		if err != nil || transport.calls.Load() != 1 {
			t.Fatal("async waiter repeated upstream query", err, transport.calls.Load())
		}
	case <-time.After(2 * time.Second):
		t.Fatal("async waiter did not finish")
	}
}

func BenchmarkDNSExchangeHotCache(b *testing.B) {
	transport := &benchDNSTransport{}
	client := newBenchClient(b, transport, false)
	message := new(mDNS.Msg)
	message.SetQuestion("hot.test.", mDNS.TypeA)
	if _, err := client.Exchange(context.Background(), transport, message, adapter.DNSQueryOptions{}, nil); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	for b.Loop() {
		if _, err := client.Exchange(context.Background(), transport, message, adapter.DNSQueryOptions{}, nil); err != nil {
			b.Fatal(err)
		}
	}
}
