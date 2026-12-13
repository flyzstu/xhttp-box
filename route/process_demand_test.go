package route

import (
	"context"
	"net/netip"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	R "github.com/sagernet/sing-box/route/rule"
)

func TestPreMatchProcessDemand(t *testing.T) {
	for _, process := range []bool{false, true} {
		for _, invert := range []bool{false, true} {
			router, searcher := newBenchRouter(t, benchRouterOptions{ruleCount: 29, withProcess: true})
			conditions := option.RawDefaultRule{Invert: invert}
			if process {
				conditions.ProcessName = []string{"other-proc"}
			}
			rule, err := R.NewRule(router.ctx, router.logger, option.Rule{DefaultOptions: option.DefaultRule{
				RawDefaultRule: conditions,
				RuleAction: option.RuleAction{
					Action:        C.RuleActionTypeReject,
					RejectOptions: option.RejectActionOptions{Method: C.RuleActionRejectMethodDefault},
				},
			}}, false)
			if err != nil {
				t.Fatal(err)
			}
			// The following sniff returns Continue without exposing metadata.
			router.rules = []adapter.Rule{rule, router.rules[0]}
			metadata := benchIPMetadata("203.0.113.7:443")
			result := router.PreMatch(*metadata, nil)
			wantCalls := int64(0)
			if process {
				wantCalls = 1
			}
			if searcher.calls.Load() != wantCalls {
				t.Fatalf("process=%v invert=%v: calls=%d want=%d", process, invert, searcher.calls.Load(), wantCalls)
			}
			if !invert && result.Action != adapter.PreMatchReject {
				t.Fatalf("process=%v: selected action %v", process, result.Action)
			}
			// Full connections must retain attribution even for process-free rejection.
			_, _, _, _, err = router.matchRule(context.Background(), metadata, nil, nil)
			if err != nil || metadata.ProcessInfo == nil || metadata.ProcessInfo.ProcessPath != "/usr/bin/other-proc" {
				t.Fatalf("full connection lost process attribution: %v, %v", metadata.ProcessInfo, err)
			}
		}
	}
}

func BenchmarkPreMatchProcessDemand(b *testing.B) {
	router, searcher := newBenchRouter(b, benchRouterOptions{ruleCount: 29, withProcess: true})
	metadata := benchIPMetadata("203.0.113.7:443")
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; b.Loop(); i++ {
		metadata.Source.Port = uint16(20000 + i%40000)
		metadata.Source.Addr = netip.MustParseAddr("127.0.0.1")
		if router.PreMatch(*metadata, nil).Action != adapter.PreMatchContinue {
			b.Fatal("unexpected action")
		}
	}
	b.StopTimer()
	b.ReportMetric(float64(searcher.calls.Load())/float64(b.N), "process-lookups/op")
}
