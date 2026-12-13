package rule

import (
	"context"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
)

type demandRuleSet struct {
	fakeRuleSet
	process bool
}

func (r *demandRuleSet) Metadata() adapter.RuleSetMetadata {
	return adapter.RuleSetMetadata{ContainsProcessRule: r.process}
}

func TestMatchCandidateParity(t *testing.T) {
	for _, invert := range []bool{false, true} {
		for _, networks := range [][]string{nil, {"tcp"}, {"udp"}, {"tcp", "udp"}, {"custom"}} {
			rule, err := NewDefaultRule(context.Background(), log.NewNOPFactory().NewLogger("test"), option.DefaultRule{
				RawDefaultRule: option.RawDefaultRule{Network: networks, Invert: invert, Domain: []string{"example.org"}},
			})
			if err != nil {
				t.Fatal(err)
			}
			for _, network := range []string{"", "tcp", "udp", "icmp", "custom"} {
				for _, domain := range []string{"", "example.org", "other.test"} {
					metadata := adapter.InboundContext{Network: network, Domain: domain}
					want := rule.Match(&metadata)
					metadata.ResetRuleCache()
					got := MatchCandidate(rule, &metadata) && rule.Match(&metadata)
					if got != want {
						t.Fatalf("invert=%v networks=%v network=%s domain=%s: got %v want %v", invert, networks, network, domain, got, want)
					}
					for _, mode := range []string{C.LogicalTypeAnd, C.LogicalTypeOr} {
						logical := &LogicalRule{abstractLogicalRule: abstractLogicalRule{rules: []adapter.HeadlessRule{rule}, mode: mode, invert: invert}}
						metadata.ResetRuleCache()
						want = logical.Match(&metadata)
						metadata.ResetRuleCache()
						if (MatchCandidate(logical, &metadata) && logical.Match(&metadata)) != want {
							t.Fatalf("logical candidate changed result: mode=%s invert=%v", mode, invert)
						}
					}
				}
			}
		}
	}
}

func TestProcessDemand(t *testing.T) {
	network := NewNetworkItem([]string{"udp"})
	process := NewProcessItem([]string{"app"})
	for _, invert := range []bool{false, true} {
		rule := &DefaultRule{abstractDefaultRule: abstractDefaultRule{
			items: []RuleItem{process, network}, allItems: []RuleItem{process, network}, invert: invert,
		}}
		if NeedsProcess(rule, &adapter.InboundContext{Network: "tcp"}) {
			t.Fatal("network mismatch must not require process, including inverted rules")
		}
		if !NeedsProcess(rule, &adapter.InboundContext{Network: "udp"}) {
			t.Fatal("process candidate was lost")
		}
		for _, mode := range []string{C.LogicalTypeAnd, C.LogicalTypeOr} {
			logical := &LogicalRule{abstractLogicalRule: abstractLogicalRule{rules: []adapter.HeadlessRule{rule}, mode: mode, invert: invert}}
			if !NeedsProcess(logical, &adapter.InboundContext{Network: "udp"}) {
				t.Fatal("nested process candidate was lost")
			}
		}
	}
	set := &demandRuleSet{}
	rule := &DefaultRule{abstractDefaultRule: abstractDefaultRule{ruleSetItem: &RuleSetItem{setList: []adapter.RuleSet{set}}}}
	metadata := &adapter.InboundContext{}
	if NeedsProcess(rule, metadata) {
		t.Fatal("pure rule set requires process")
	}
	set.process = true
	if !NeedsProcess(rule, metadata) {
		t.Fatal("rule-set update introducing a process condition was ignored")
	}
	for _, networks := range [][]string{nil, {"tcp"}, {"tcp", "udp"}, {"custom"}, {"tcp", "tcp"}} {
		item := NewNetworkItem(networks)
		for _, value := range []string{"", "tcp", "udp", "icmp", "custom"} {
			want := false
			for _, network := range networks {
				want = want || network == value
			}
			if item.Match(&adapter.InboundContext{Network: value}) != want {
				t.Fatalf("network membership changed: %v / %q", networks, value)
			}
		}
	}
}
