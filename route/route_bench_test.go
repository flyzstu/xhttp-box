package route

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	R "github.com/sagernet/sing-box/route/rule"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/x/list"
	"github.com/sagernet/sing/contrab/freelru"
	"github.com/sagernet/sing/contrab/maphash"
	"github.com/sagernet/sing/service"

	mDNS "github.com/miekg/dns"
	"go4.org/netipx"
)

// Reproducible routing benchmarks on a synthetic configuration close to a real
// deployment: 29 rules backed by 19 rule sets (plus plain domain/IP/port/
// process rules), measured at hit-first / hit-middle / hit-last / miss.
//
//	go test ./route -run '^$' -bench . -benchmem -count 5

// -- service stubs ----------------------------------------------------------

type benchDNSRouter struct{}

func (benchDNSRouter) Start(adapter.StartStage, *adapter.Scope) error { return nil }
func (benchDNSRouter) Exchange(context.Context, *mDNS.Msg, adapter.DNSQueryOptions) (*mDNS.Msg, error) {
	return nil, nil
}

func (benchDNSRouter) ExchangeAsync(context.Context, *mDNS.Msg, adapter.DNSQueryOptions, func(*mDNS.Msg, error)) {
}

func (benchDNSRouter) Lookup(context.Context, string, adapter.DNSQueryOptions) ([]netip.Addr, error) {
	return nil, nil
}
func (benchDNSRouter) ClearCache()                                    {}
func (benchDNSRouter) LookupReverseMapping(netip.Addr) (string, bool) { return "", false }
func (benchDNSRouter) ResetNetwork()                                  {}

type benchDNSTransportManager struct{}

func (benchDNSTransportManager) Start(adapter.StartStage, *adapter.Scope) error { return nil }
func (benchDNSTransportManager) Transports() []adapter.DNSTransport             { return nil }
func (benchDNSTransportManager) Transport(string) (adapter.DNSTransport, bool)  { return nil, false }
func (benchDNSTransportManager) Default() adapter.DNSTransport                  { return nil }
func (benchDNSTransportManager) FakeIP() adapter.FakeIPTransport                { return nil }
func (benchDNSTransportManager) Create(context.Context, log.ContextLogger, string, string, any) error {
	return nil
}

type benchProcessSearcher struct {
	owner adapter.ConnectionOwner
	calls atomic.Int64
}

func (s *benchProcessSearcher) FindProcessInfo(context.Context, string, netip.AddrPort, netip.AddrPort) (*adapter.ConnectionOwner, error) {
	s.calls.Add(1)
	owner := s.owner
	return &owner, nil
}
func (s *benchProcessSearcher) ResetCache()  {}
func (s *benchProcessSearcher) Close() error { return nil }

type benchRuleSet struct {
	name string
	rule adapter.HeadlessRule
}

func (s *benchRuleSet) Name() string                                                  { return s.name }
func (s *benchRuleSet) StartContext(context.Context, *adapter.HTTPStartContext) error { return nil }
func (s *benchRuleSet) Metadata() adapter.RuleSetMetadata                             { return adapter.RuleSetMetadata{} }
func (s *benchRuleSet) ExtractIPSet() []*netipx.IPSet                                 { return nil }
func (s *benchRuleSet) IncRef()                                                       {}
func (s *benchRuleSet) DecRef()                                                       {}
func (s *benchRuleSet) Cleanup()                                                      {}
func (s *benchRuleSet) RegisterCallback(adapter.RuleSetUpdateCallback) *list.Element[adapter.RuleSetUpdateCallback] {
	return nil
}
func (s *benchRuleSet) UnregisterCallback(*list.Element[adapter.RuleSetUpdateCallback]) {}
func (s *benchRuleSet) Close() error                                                    { return nil }
func (s *benchRuleSet) Match(metadata *adapter.InboundContext) bool                     { return s.rule.Match(metadata) }
func (s *benchRuleSet) String() string                                                  { return "rule_set=" + s.name }

// -- synthetic configuration ------------------------------------------------

// benchRuleSetContent generates deterministic rule-set content: each set holds
// domainSuffixCount domain suffixes and ipCIDRCount IP prefixes, like a real
// geosite/srs payload.
func benchRuleSetContent(tag string, domainSuffixCount int, ipCIDRCount int) option.HeadlessRule {
	suffixes := make([]string, 0, domainSuffixCount)
	for i := range domainSuffixCount {
		suffixes = append(suffixes, strconv.Itoa(i)+".content."+tag)
	}
	if tag == "rs-08" {
		// hit-middle rule set entry
		suffixes = append(suffixes, "hit-mid-rs.test")
	}
	octet := 99
	if tag != "rs-ads" {
		tagIndex, err := strconv.Atoi(tag[len("rs-"):])
		if err != nil {
			panic(err)
		}
		octet = 100 + tagIndex
	}
	cidrs := make([]string, 0, ipCIDRCount)
	for i := range ipCIDRCount {
		// disjoint per rule set so rule-set IP hits target a known rule index
		cidrs = append(cidrs, "172."+strconv.Itoa(octet)+"."+strconv.Itoa(i%250)+".0/24")
	}
	return option.HeadlessRule{DefaultOptions: option.DefaultHeadlessRule{
		DomainSuffix: suffixes,
		IPCIDR:       cidrs,
	}}
}

func benchRouteAction(outbound string) option.RuleAction {
	return option.RuleAction{
		Action:       C.RuleActionTypeRoute,
		RouteOptions: option.RouteActionOptions{Outbound: outbound},
	}
}

// benchRuleOptions29 builds a synthetic 29-rule configuration referencing 19
// rule sets (rs-ads + rs-00..rs-17), modeled on a real routing config.
func benchRuleOptions29() []option.Rule {
	var rules []option.Rule
	// 0: sniff
	rules = append(rules, option.Rule{DefaultOptions: option.DefaultRule{
		RuleAction: option.RuleAction{
			Action:       C.RuleActionTypeSniff,
			SniffOptions: option.RouteActionSniff{Sniffer: []string{"tls", "http", "quic", "dns", "bittorrent", "ssh"}},
		},
	}})
	// 1: route-options
	rules = append(rules, option.Rule{DefaultOptions: option.DefaultRule{
		RuleAction: option.RuleAction{
			Action:              C.RuleActionTypeRouteOptions,
			RouteOptionsOptions: option.RouteOptionsActionOptions{UDPTimeout: 30},
		},
	}})
	// 2: reject ads rule set (hit-first)
	rules = append(rules, option.Rule{DefaultOptions: option.DefaultRule{
		RawDefaultRule: option.RawDefaultRule{RuleSet: []string{"rs-ads"}},
		RuleAction: option.RuleAction{
			Action:        C.RuleActionTypeReject,
			RejectOptions: option.RejectActionOptions{},
		},
	}})
	// 3..20: 18 rule-set route rules
	for i := range 18 {
		tag := "rs-" + fmt.Sprintf("%02d", i)
		outbound := "direct"
		if i%2 == 1 {
			outbound = "proxy-a"
		}
		rules = append(rules, option.Rule{DefaultOptions: option.DefaultRule{
			RawDefaultRule: option.RawDefaultRule{RuleSet: []string{tag}},
			RuleAction:     benchRouteAction(outbound),
		}})
	}
	// 21: exact domain (hit-first among plain rules)
	rules = append(rules, option.Rule{DefaultOptions: option.DefaultRule{
		RawDefaultRule: option.RawDefaultRule{Domain: []string{"hit-first.test"}},
		RuleAction:     benchRouteAction("direct"),
	}})
	// 22: domain suffix
	rules = append(rules, option.Rule{DefaultOptions: option.DefaultRule{
		RawDefaultRule: option.RawDefaultRule{DomainSuffix: []string{".hit-suffix.test"}},
		RuleAction:     benchRouteAction("proxy-a"),
	}})
	// 23: domain keyword
	rules = append(rules, option.Rule{DefaultOptions: option.DefaultRule{
		RawDefaultRule: option.RawDefaultRule{DomainKeyword: []string{"hit-keyword"}},
		RuleAction:     benchRouteAction("proxy-b"),
	}})
	// 24: network + port
	rules = append(rules, option.Rule{DefaultOptions: option.DefaultRule{
		RawDefaultRule: option.RawDefaultRule{Network: []string{"udp"}, Port: []uint16{53}},
		RuleAction:     benchRouteAction("direct"),
	}})
	// 25: ip_cidr
	rules = append(rules, option.Rule{DefaultOptions: option.DefaultRule{
		RawDefaultRule: option.RawDefaultRule{IPCIDR: []string{"10.0.0.0/8", "192.168.0.0/16"}},
		RuleAction:     benchRouteAction("direct"),
	}})
	// 26: process_name
	rules = append(rules, option.Rule{DefaultOptions: option.DefaultRule{
		RawDefaultRule: option.RawDefaultRule{ProcessName: []string{"bench-proc"}},
		RuleAction:     benchRouteAction("proxy-a"),
	}})
	// 27: protocol
	rules = append(rules, option.Rule{DefaultOptions: option.DefaultRule{
		RawDefaultRule: option.RawDefaultRule{Protocol: []string{"bittorrent"}},
		RuleAction: option.RuleAction{
			Action:        C.RuleActionTypeReject,
			RejectOptions: option.RejectActionOptions{},
		},
	}})
	// 28: exact domain (hit-last)
	rules = append(rules, option.Rule{DefaultOptions: option.DefaultRule{
		RawDefaultRule: option.RawDefaultRule{Domain: []string{"hit-last.test"}},
		RuleAction:     benchRouteAction("proxy-b"),
	}})
	return rules
}

type benchRouterOptions struct {
	ruleCount   int
	withProcess bool
}

func newBenchRouter(tb testing.TB, options benchRouterOptions) (*Router, *benchProcessSearcher) {
	tb.Helper()
	ctx := service.ContextWithDefaultRegistry(context.Background())
	logger := log.NewNOPFactory().NewLogger("router")
	router := &Router{
		ctx:             ctx,
		logger:          logger,
		rules:           nil,
		ruleSetMap:      make(map[string]adapter.RuleSet),
		dns:             benchDNSRouter{},
		dnsTransport:    benchDNSTransportManager{},
		processSearcher: nil,
	}
	service.MustRegister[adapter.Router](ctx, router)

	// 19 rule sets with realistic content volume
	ruleSetMap := map[string]option.HeadlessRule{
		"rs-ads": benchRuleSetContent("rs-ads", 256, 32),
	}
	for i := range 18 {
		tag := "rs-" + fmt.Sprintf("%02d", i)
		ruleSetMap[tag] = benchRuleSetContent(tag, 256, 64)
	}
	for tag, content := range ruleSetMap {
		headlessRule, err := R.NewHeadlessRule(ctx, content)
		if err != nil {
			tb.Fatal(err)
		}
		router.ruleSetMap[tag] = &benchRuleSet{name: tag, rule: headlessRule}
	}

	ruleOptions := benchRuleOptions29()
	if options.ruleCount > len(ruleOptions) {
		tb.Fatal("ruleCount out of range")
	}
	ruleOptions = ruleOptions[:options.ruleCount]
	for i, ruleOption := range ruleOptions {
		rule, err := R.NewRule(ctx, logger, ruleOption, false)
		if err != nil {
			tb.Fatal("parse rule[", i, "]: ", err)
		}
		if err := rule.Start(); err != nil {
			tb.Fatal("start rule[", i, "]: ", err)
		}
		router.rules = append(router.rules, rule)
	}

	var searcher *benchProcessSearcher
	if options.withProcess {
		searcher = &benchProcessSearcher{owner: adapter.ConnectionOwner{
			UserId:      1000,
			UserName:    "bench",
			ProcessPath: "/usr/bin/other-proc",
		}}
		router.processSearcher = searcher
		processCache := common.Must1(freelru.New[processCacheKey, processCacheEntry](256, maphash.NewHasher[processCacheKey]().Hash32, true))
		processCache.SetLifetime(200 * time.Millisecond)
		router.processCache = processCache
	}
	return router, searcher
}

func benchDomainMetadata(host string, port uint16) *adapter.InboundContext {
	return &adapter.InboundContext{
		Network:     N.NetworkTCP,
		Source:      M.SocksaddrFromNetIP(netip.MustParseAddrPort("127.0.0.1:51234")),
		Destination: M.Socksaddr{Fqdn: host, Port: port},
	}
}

func benchIPMetadata(addrPort string) *adapter.InboundContext {
	return &adapter.InboundContext{
		Network:     N.NetworkTCP,
		Source:      M.SocksaddrFromNetIP(netip.MustParseAddrPort("127.0.0.1:51234")),
		Destination: M.SocksaddrFromNetIP(netip.MustParseAddrPort(addrPort)),
	}
}

type benchCase struct {
	name     string
	metadata *adapter.InboundContext
	// expectedRule is the 1-based expected selected rule index in the 29-rule
	// configuration; 0 means the default outbound must be selected.
	expectedRule int
}

func benchCases() []benchCase {
	return []benchCase{
		{name: "HitAdsSet", metadata: benchDomainMetadata("x.0.content.rs-ads", 443), expectedRule: 3},
		{name: "HitFirstSet", metadata: benchDomainMetadata("x.0.content.rs-00", 443), expectedRule: 4},
		{name: "HitFirst", metadata: benchDomainMetadata("hit-first.test", 443), expectedRule: 22},
		{name: "HitMiddle", metadata: benchDomainMetadata("x.hit-mid-rs.test", 443), expectedRule: 12},
		{name: "HitRuleSetIP", metadata: benchIPMetadata("172.108.5.1:443"), expectedRule: 12},
		{name: "HitLast", metadata: benchDomainMetadata("hit-last.test", 443), expectedRule: 29},
		{name: "HitIP", metadata: benchIPMetadata("10.1.2.3:443"), expectedRule: 26},
		{name: "HitKeyword", metadata: benchDomainMetadata("www.hit-keyword-site.net", 443), expectedRule: 24},
		{name: "Miss", metadata: benchDomainMetadata("nomatch.example.net", 443), expectedRule: 0},
		{name: "MissIP", metadata: benchIPMetadata("203.0.113.7:443"), expectedRule: 0},
	}
}

func benchmarkMatch(b *testing.B, router *Router, metadata *adapter.InboundContext, expectedRule int) {
	b.Helper()
	ctx := context.Background()
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		metadata.ResetRuleCache()
		selectedRule, selectedRuleIndex, buffers, _, err := router.matchRule(ctx, metadata, nil, nil)
		if err != nil {
			b.Fatal(err)
		}
		if expectedRule == 0 {
			if selectedRule != nil {
				b.Fatal("expected default outbound, matched rule ", selectedRuleIndex)
			}
		} else {
			if selectedRule == nil {
				b.Fatal("expected rule ", expectedRule-1, ", matched default outbound")
			}
			if selectedRuleIndex != expectedRule-1 {
				b.Fatal("expected rule ", expectedRule-1, ", matched rule ", selectedRuleIndex)
			}
		}
		buf.ReleaseMulti(buffers)
	}
}

func BenchmarkMatchRule(b *testing.B) {
	for _, ruleCount := range []int{5, 15, 29} {
		b.Run("Rules"+strconv.Itoa(ruleCount), func(b *testing.B) {
			router, _ := newBenchRouter(b, benchRouterOptions{ruleCount: ruleCount})
			for _, tc := range benchCases() {
				if tc.expectedRule > ruleCount {
					continue
				}
				b.Run(tc.name, func(b *testing.B) {
					benchmarkMatch(b, router, tc.metadata, tc.expectedRule)
				})
			}
		})
	}
	b.Run("Rules29WithProcess", func(b *testing.B) {
		router, searcher := newBenchRouter(b, benchRouterOptions{ruleCount: 29, withProcess: true})
		for _, tc := range benchCases() {
			b.Run(tc.name, func(b *testing.B) {
				benchmarkMatch(b, router, tc.metadata, tc.expectedRule)
			})
		}
		_ = searcher
	})
	b.Run("Rules29ProcessCold", func(b *testing.B) {
		router, _ := newBenchRouter(b, benchRouterOptions{ruleCount: 29, withProcess: true})
		ctx := context.Background()
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; b.Loop(); i++ {
			metadata := benchDomainMetadata("nomatch.example.net", 443)
			// unique source port defeats the 200ms process cache
			metadata.Source = M.SocksaddrFromNetIP(netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(20000+i%40000)))
			metadata.ResetRuleCache()
			_, _, buffers, _, err := router.matchRule(ctx, metadata, nil, nil)
			if err != nil {
				b.Fatal(err)
			}
			buf.ReleaseMulti(buffers)
		}
	})
}

// BenchmarkRouteConnectionSniffThenRoute measures the full per-connection
// decision path: sniff action consuming a real TLS ClientHello from the
// connection, then rule matching over the synthetic 29-rule configuration.
func BenchmarkRouteConnectionSniffThenRoute(b *testing.B) {
	router, _ := newBenchRouter(b, benchRouterOptions{ruleCount: 29})
	conn := newBenchStreamConn(tlsClientHelloPayload(b))
	ctx := context.Background()
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		conn.reset()
		metadata := benchDomainMetadata("www.example.org", 443)
		_, _, buffers, _, err := router.matchRule(ctx, metadata, conn, nil)
		if err != nil {
			b.Fatal(err)
		}
		buf.ReleaseMulti(buffers)
	}
}

// -- bench stream connection ------------------------------------------------

type benchAddr struct{}

func (benchAddr) Network() string { return "bench" }
func (benchAddr) String() string  { return "bench" }

type benchStreamConn struct {
	chunks    [][]byte
	readIndex int
	remaining []byte
}

func newBenchStreamConn(payload []byte) *benchStreamConn {
	return &benchStreamConn{chunks: [][]byte{payload}}
}

func (c *benchStreamConn) Read(p []byte) (int, error) {
	for len(c.remaining) == 0 {
		if c.readIndex >= len(c.chunks) {
			return 0, net.ErrClosed
		}
		c.remaining = c.chunks[c.readIndex]
		c.readIndex++
	}
	n := copy(p, c.remaining)
	c.remaining = c.remaining[n:]
	return n, nil
}

func (c *benchStreamConn) Write(p []byte) (int, error)      { return len(p), nil }
func (c *benchStreamConn) Close() error                     { return nil }
func (c *benchStreamConn) LocalAddr() net.Addr              { return benchAddr{} }
func (c *benchStreamConn) RemoteAddr() net.Addr             { return benchAddr{} }
func (c *benchStreamConn) SetDeadline(time.Time) error      { return nil }
func (c *benchStreamConn) SetReadDeadline(time.Time) error  { return nil }
func (c *benchStreamConn) SetWriteDeadline(time.Time) error { return nil }
func (c *benchStreamConn) reset()                           { c.readIndex = 0; c.remaining = nil }

var (
	tlsHelloOnce sync.Once
	tlsHello     []byte
)

func tlsClientHelloPayload(tb testing.TB) []byte {
	tlsHelloOnce.Do(func() {
		tlsHello = captureTLSClientHello("www.example.org")
	})
	return tlsHello
}

func captureTLSClientHello(sni string) []byte {
	clientConn, serverConn := net.Pipe()
	defer clientConn.Close()
	defer serverConn.Close()
	errCh := make(chan error, 1)
	go func() {
		client := tls.Client(clientConn, &tls.Config{ServerName: sni, InsecureSkipVerify: true})
		errCh <- client.Handshake()
	}()
	var helloBuf [1]byte
	var hello []byte
	for {
		n, err := serverConn.Read(helloBuf[:])
		if err != nil {
			<-errCh
			panic(err)
		}
		hello = append(hello, helloBuf[:n]...)
		if len(hello) >= 5 {
			recordLen := binary.BigEndian.Uint16(hello[3:5])
			if len(hello) == 5+int(recordLen) {
				break
			}
		}
	}
	return hello
}
