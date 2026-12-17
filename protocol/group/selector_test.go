package group

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/urltest"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json/badoption"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"

	"github.com/stretchr/testify/require"
)

type stubOutbound struct {
	outbound.Adapter
	dialFn func(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error)
}

func (s *stubOutbound) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	if s.dialFn != nil {
		return s.dialFn(ctx, network, destination)
	}
	var d net.Dialer
	return d.DialContext(ctx, network, destination.String())
}

func (s *stubOutbound) ListenPacket(context.Context, M.Socksaddr) (net.PacketConn, error) {
	return nil, net.ErrClosed
}

type stubOutboundManager struct {
	adapter.OutboundManager
	items map[string]adapter.Outbound
}

func (m *stubOutboundManager) Outbound(tag string) (adapter.Outbound, bool) {
	o, ok := m.items[tag]
	return o, ok
}

func newSelectorTestContext(mgr adapter.OutboundManager, history *urltest.HistoryStorage) context.Context {
	ctx := context.Background()
	ctx = service.ContextWith[adapter.OutboundManager](ctx, mgr)
	if history != nil {
		ctx = service.ContextWithPtr(ctx, history)
	}
	return ctx
}

func TestSelectorHealthCheckValidation(t *testing.T) {
	history := urltest.NewHistoryStorage()
	mgr := &stubOutboundManager{items: map[string]adapter.Outbound{}}
	ctx := newSelectorTestContext(mgr, history)
	logger := log.NewNOPFactory().Logger()

	// Unconfigured & disabled work without history.
	ctxNoHist := newSelectorTestContext(mgr, nil)
	_, err := NewSelector(ctxNoHist, nil, logger, "sel", option.SelectorOutboundOptions{
		Outbounds: []string{"a"},
	})
	require.NoError(t, err)

	_, err = NewSelector(ctxNoHist, nil, logger, "sel", option.SelectorOutboundOptions{
		Outbounds:   []string{"a"},
		HealthCheck: &option.SelectorHealthCheckOptions{Enabled: false},
	})
	require.NoError(t, err)

	// Enabled with defaults.
	raw, err := NewSelector(ctx, nil, logger, "sel", option.SelectorOutboundOptions{
		Outbounds:   []string{"a"},
		HealthCheck: &option.SelectorHealthCheckOptions{Enabled: true},
	})
	require.NoError(t, err)
	sel := raw.(*Selector)
	require.Equal(t, C.DefaultURLTestInterval, sel.healthInterval)
	require.Equal(t, C.TCPTimeout, sel.healthTimeout)

	// Invalid URLs (including missing hostname and out-of-range port).
	for _, badURL := range []string{
		"ftp://example.com",
		"http://:8080",
		"https://example.com:99999",
		"://broken",
	} {
		_, err = NewSelector(ctx, nil, logger, "sel", option.SelectorOutboundOptions{
			Outbounds:   []string{"a"},
			HealthCheck: &option.SelectorHealthCheckOptions{Enabled: true, URL: badURL},
		})
		require.Error(t, err, "url=%q", badURL)
	}

	// Negative durations and timeout > uint16 ms.
	_, err = NewSelector(ctx, nil, logger, "sel", option.SelectorOutboundOptions{
		Outbounds: []string{"a"},
		HealthCheck: &option.SelectorHealthCheckOptions{
			Enabled:  true,
			Interval: badoption.Duration(-time.Second),
		},
	})
	require.Error(t, err)

	_, err = NewSelector(ctx, nil, logger, "sel", option.SelectorOutboundOptions{
		Outbounds: []string{"a"},
		HealthCheck: &option.SelectorHealthCheckOptions{
			Enabled: true,
			Timeout: badoption.Duration(70 * time.Second),
		},
	})
	require.Error(t, err)
}

func TestSelectorHealthCheckIsolationAndTargets(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	history := urltest.NewHistoryStorage()
	// Pre-populate a public-URL entry for node-a as if URLTestGroup probed it.
	history.StoreURLTestHistoryForURL("node-a", urltest.DefaultURLTestLink, &adapter.URLTestHistory{
		Time:  time.Now(),
		Delay: 42,
	}, true)

	nodeA := &stubOutbound{Adapter: outbound.NewAdapter("direct", "node-a", []string{N.NetworkTCP}, nil)}
	nodeFail := &stubOutbound{
		Adapter: outbound.NewAdapter("direct", "node-fail", []string{N.NetworkTCP}, nil),
		dialFn: func(context.Context, string, M.Socksaddr) (net.Conn, error) {
			return nil, net.ErrClosed
		},
	}
	udpOnly := &stubOutbound{Adapter: outbound.NewAdapter("direct", "udp-only", []string{N.NetworkUDP}, nil)}
	mgr := &stubOutboundManager{
		items: map[string]adapter.Outbound{
			"node-a":    nodeA,
			"node-fail": nodeFail,
			"udp-only":  udpOnly,
		},
	}
	ctx := newSelectorTestContext(mgr, history)
	logger := log.NewNOPFactory().Logger()

	// Seed node-fail with a healthy public-URL entry too: selector failing on a
	// different custom URL must NOT delete the public-URL history!
	history.StoreURLTestHistoryForURL("node-fail", urltest.DefaultURLTestLink, &adapter.URLTestHistory{
		Time:  time.Now(),
		Delay: 55,
	}, true)

	raw, err := NewSelector(ctx, nil, logger, "sel", option.SelectorOutboundOptions{
		Outbounds: []string{"node-a", "node-fail", "udp-only"},
		HealthCheck: &option.SelectorHealthCheckOptions{
			Enabled:  true,
			URL:      srv.URL,
			Interval: badoption.Duration(time.Minute),
			Timeout:  badoption.Duration(2 * time.Second),
		},
	})
	require.NoError(t, err)
	sel := raw.(*Selector)
	require.NoError(t, sel.Start(adapter.StartStateStart, nil))

	targets := sel.collectHealthTargets()
	require.Len(t, targets, 2) // udp-only filtered out

	sel.checkOutbounds(context.Background(), true)

	// Custom-URL history recorded for node-a, absent for node-fail.
	require.NotNil(t, history.LoadURLTestHistoryForURL("node-a", srv.URL))
	require.Nil(t, history.LoadURLTestHistoryForURL("node-fail", srv.URL))

	// Public-URL history for BOTH node-a and node-fail remains untouched!
	pubA := history.LoadURLTestHistoryForURL("node-a", urltest.DefaultURLTestLink)
	require.NotNil(t, pubA)
	require.Equal(t, uint16(42), pubA.Delay)

	pubFail := history.LoadURLTestHistoryForURL("node-fail", urltest.DefaultURLTestLink)
	require.NotNil(t, pubFail)
	require.Equal(t, uint16(55), pubFail.Delay)

	// Global Clash API history for node-fail was NOT wiped by custom-URL failure.
	globalFail := history.LoadURLTestHistory("node-fail")
	require.NotNil(t, globalFail)
	require.Equal(t, uint16(55), globalFail.Delay)
}

func TestSelectorForceCheckCoalescesAndClosePreventsLateWrite(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	var attempts atomic.Int32
	firstStarted := make(chan struct{})
	var firstOnce sync.Once
	node := &stubOutbound{
		Adapter: outbound.NewAdapter("direct", "node-1", []string{N.NetworkTCP}, nil),
		dialFn: func(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
			n := attempts.Add(1)
			if n == 1 {
				firstOnce.Do(func() { close(firstStarted) })
				<-ctx.Done()
				return nil, ctx.Err()
			}
			var d net.Dialer
			return d.DialContext(ctx, network, destination.String())
		},
	}

	history := urltest.NewHistoryStorage()
	mgr := &stubOutboundManager{items: map[string]adapter.Outbound{"node-1": node}}
	ctx := newSelectorTestContext(mgr, history)
	raw, err := NewSelector(ctx, nil, log.NewNOPFactory().Logger(), "sel", option.SelectorOutboundOptions{
		Outbounds: []string{"node-1"},
		HealthCheck: &option.SelectorHealthCheckOptions{
			Enabled:  true,
			URL:      srv.URL,
			Interval: badoption.Duration(time.Minute),
			Timeout:  badoption.Duration(2 * time.Second),
		},
	})
	require.NoError(t, err)
	sel := raw.(*Selector)
	require.NoError(t, sel.Start(adapter.StartStateStart, nil))

	done := make(chan struct{})
	go func() {
		defer close(done)
		sel.checkOutbounds(context.Background(), false)
	}()
	<-firstStarted

	// Trigger overlapping force=true check (simulating network change): cancels
	// stale round 1 and coalesces into round 2, which succeeds.
	sel.checkOutbounds(context.Background(), true)
	<-done
	require.GreaterOrEqual(t, attempts.Load(), int32(2))
	require.NotNil(t, history.LoadURLTestHistoryForURL("node-1", srv.URL))

	// Close() prevents any late commitHealthResult from mutating history.
	history.DeleteURLTestHistoryForURL("node-1", srv.URL, true)
	require.NoError(t, sel.Close())
	sel.commitHealthResult(context.Background(), "node-1", 10, nil)
	require.Nil(t, history.LoadURLTestHistoryForURL("node-1", srv.URL))
}
