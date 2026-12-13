package route

import (
	"context"
	"strconv"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	R "github.com/sagernet/sing-box/route/rule"
)

func decisionRouter(tb testing.TB) *Router {
	tb.Helper()
	router, _ := newBenchRouter(tb, benchRouterOptions{ruleCount: 29})
	router.rules = nil
	for i := range 64 {
		rule, err := R.NewDefaultRule(router.ctx, router.logger, option.DefaultRule{
			RawDefaultRule: option.RawDefaultRule{Domain: []string{"d" + strconv.Itoa(i) + ".test"}},
			RuleAction: option.RuleAction{
				Action:       C.RuleActionTypeRoute,
				RouteOptions: option.RouteActionOptions{Outbound: "direct"},
			},
		})
		if err != nil {
			tb.Fatal(err)
		}
		router.rules = append(router.rules, rule)
	}
	router.decisionCache = newRouteDecisionCache(router.rules)
	return router
}

func TestRouteDecisionCacheOptIn(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		fixture := decisionRouter(t)
		options := make([]option.Rule, 8)
		for i := range options {
			options[i] = option.Rule{DefaultOptions: option.DefaultRule{
				RawDefaultRule: option.RawDefaultRule{Domain: []string{"d.test"}},
				RuleAction:     benchRouteAction("direct"),
			}}
		}
		fixture.rules, fixture.decisionCache = nil, nil
		fixture.cacheStaticDecisions = enabled
		if err := fixture.Initialize(options, nil); err != nil {
			t.Fatal(err)
		}
		if (fixture.decisionCache != nil) != enabled {
			t.Fatalf("opt-in=%v: unexpected cache state", enabled)
		}
	}
}

func TestRouteDecisionCacheParity(t *testing.T) {
	router := decisionRouter(t)
	cache := router.decisionCache
	if cache == nil {
		t.Fatal("static domain segment is not cacheable")
	}
	variants := []func(*adapter.InboundContext){
		func(m *adapter.InboundContext) { m.Domain = "d63.test" },
		func(m *adapter.InboundContext) { m.Destination.Port++ },
		func(m *adapter.InboundContext) { m.Source.Port++ },
		func(m *adapter.InboundContext) { m.Network = "udp" },
		func(m *adapter.InboundContext) { m.Inbound = "other" },
		func(m *adapter.InboundContext) { m.User = "other" },
		func(m *adapter.InboundContext) { m.Protocol = "tls" },
		func(m *adapter.InboundContext) { m.Client = "other" },
		func(m *adapter.InboundContext) { m.IPVersion = 6 },
		func(m *adapter.InboundContext) { m.Destination = benchIPMetadata("203.0.113.8:53").Destination },
		func(m *adapter.InboundContext) { m.Source = benchIPMetadata("203.0.113.8:53").Destination },
	}
	for _, domain := range []string{"d0.test", "d31.test", "d63.test", "miss.test"} {
		for _, mutate := range variants {
			for range 2 {
				metadata := benchDomainMetadata(domain, 443)
				mutate(metadata)
				wantMetadata := *metadata
				router.decisionCache = nil
				want, wantIndex, _, _, err := router.matchRule(context.Background(), &wantMetadata, nil, nil)
				if err != nil {
					t.Fatal(err)
				}
				router.decisionCache = cache
				got, gotIndex, _, _, err := router.matchRule(context.Background(), metadata, nil, nil)
				if err != nil || got != want || gotIndex != wantIndex || metadata.Destination != wantMetadata.Destination {
					t.Fatalf("domain=%s: selected %d want %d: %v", domain, gotIndex, wantIndex, err)
				}
			}
		}
	}
	base := benchDomainMetadata("d63.test", 443)
	// Reload builds a new cache; no index from the old rule ordering survives.
	router.rules[0], router.rules[63] = router.rules[63], router.rules[0]
	router.decisionCache = newRouteDecisionCache(router.rules)
	_, index, _, _, err := router.matchRule(context.Background(), base, nil, nil)
	if err != nil || index != 0 {
		t.Fatalf("reload reused stale rule index: %d, %v", index, err)
	}
}

func TestRouteDecisionCacheDynamicBoundary(t *testing.T) {
	router, _ := newBenchRouter(t, benchRouterOptions{ruleCount: 29, withProcess: true})
	for _, rule := range router.rules {
		if _, ok := rule.Action().(*R.RuleActionSniff); ok && staticTerminalRule(rule) {
			t.Fatal("sniff action was cached")
		}
	}
	for _, conditions := range []option.RawDefaultRule{
		{ProcessName: []string{"app"}},
		{IPCIDR: []string{"203.0.113.0/24"}},
		{SourceIPCIDR: []string{"127.0.0.0/8"}},
		{NetworkIsExpensive: true},
		{SourcePort: []uint16{1234}},
		{SourcePortRange: []string{"1000:2000"}},
		{IPVersion: 4},
	} {
		rule, err := R.NewDefaultRule(router.ctx, router.logger, option.DefaultRule{
			RawDefaultRule: conditions,
			RuleAction: option.RuleAction{
				Action:       C.RuleActionTypeRoute,
				RouteOptions: option.RouteActionOptions{Outbound: "direct"},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		if staticTerminalRule(rule) {
			t.Fatalf("dynamic dependency cached: %+v", conditions)
		}
	}
	if newRouteDecisionCache(router.rules) != nil {
		t.Fatal("mixed dynamic fixture must use ordinary matching")
	}
}

func TestRouteDecisionCacheDependencies(t *testing.T) {
	for _, conditions := range []option.RawDefaultRule{
		{Inbound: []string{"in"}},
		{Network: []string{"udp"}},
		{AuthUser: []string{"user"}},
		{Protocol: []string{"tls"}},
		{Client: []string{"client"}},
		{Port: []uint16{53}},
		{Domain: []string{"other.test"}},
	} {
		router := decisionRouter(t)
		first, err := R.NewDefaultRule(router.ctx, router.logger, option.DefaultRule{
			RawDefaultRule: conditions,
			RuleAction: option.RuleAction{
				Action:       C.RuleActionTypeRoute,
				RouteOptions: option.RouteActionOptions{Outbound: "first"},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		router.rules[0] = first
		router.decisionCache = newRouteDecisionCache(router.rules)
		metadata := benchDomainMetadata("miss.test", 443)
		router.decisionCache.next(router.rules, 0, metadata)
		metadata.Inbound, metadata.Network, metadata.User = "in", "udp", "user"
		metadata.Protocol, metadata.Client, metadata.Domain = "tls", "client", "other.test"
		metadata.Destination.Port = 53
		selected, index, _, _, err := router.matchRule(context.Background(), metadata, nil, nil)
		if err != nil || selected != first || index != 0 {
			t.Fatalf("dependency omitted for %+v: index=%d, %v", conditions, index, err)
		}
	}
	router := decisionRouter(t)
	for i := range routeDecisionCacheCapacity + 100 {
		metadata := benchDomainMetadata("miss"+strconv.Itoa(i)+".test", 443)
		router.decisionCache.next(router.rules, 0, metadata)
	}
	if router.decisionCache.cache.Len() > routeDecisionCacheCapacity {
		t.Fatal("unbounded decision cache")
	}
}

func BenchmarkRouteDecisionCacheCold(b *testing.B) {
	for _, enabled := range []bool{false, true} {
		b.Run(strconv.FormatBool(enabled), func(b *testing.B) {
			router := decisionRouter(b)
			if !enabled {
				router.decisionCache = nil
			}
			b.ReportAllocs()
			for i := 0; b.Loop(); i++ {
				metadata := benchDomainMetadata("miss"+strconv.Itoa(i)+".test", 443)
				selected, _, _, _, err := router.matchRule(context.Background(), metadata, nil, nil)
				if err != nil || selected != nil {
					b.Fatal(selected, err)
				}
			}
		})
	}
}

func BenchmarkRouteDecisionCache(b *testing.B) {
	for _, enabled := range []bool{false, true} {
		b.Run(strconv.FormatBool(enabled), func(b *testing.B) {
			router := decisionRouter(b)
			if !enabled {
				router.decisionCache = nil
			}
			b.ReportAllocs()
			for b.Loop() {
				metadata := benchDomainMetadata("d63.test", 443)
				_, index, _, _, err := router.matchRule(context.Background(), metadata, nil, nil)
				if err != nil || index != 63 {
					b.Fatal(index, err)
				}
			}
		})
	}
}
