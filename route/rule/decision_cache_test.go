package rule

import (
	"context"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
)

func TestStaticDecisionRuleSetReload(t *testing.T) {
	ctx := context.Background()
	logger := log.NewNOPFactory().NewLogger("test")
	headless := func(domain string) []option.HeadlessRule {
		return []option.HeadlessRule{{DefaultOptions: option.DefaultHeadlessRule{Domain: []string{domain}}}}
	}
	set, err := NewLocalRuleSet(ctx, logger, "changing", option.RuleSet{
		Type:          C.RuleSetTypeInline,
		InlineOptions: option.PlainRuleSet{Rules: headless("before.test")},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = set.Close() })
	item := &RuleSetItem{setList: []adapter.RuleSet{set}}
	rule := &DefaultRule{abstractDefaultRule: abstractDefaultRule{ruleSetItem: item, allItems: []RuleItem{item}}}
	if IsStaticDecision(rule) {
		t.Fatal("rule-set dependency was cacheable")
	}
	metadata := adapter.InboundContext{Domain: "before.test"}
	if !rule.Match(&metadata) {
		t.Fatal("initial rule-set did not match")
	}
	if err = set.reloadRules(headless("after.test")); err != nil {
		t.Fatal(err)
	}
	metadata.ResetRuleCache()
	if rule.Match(&metadata) {
		t.Fatal("old rule-set decision survived update")
	}
	metadata.Domain = "after.test"
	metadata.ResetRuleCache()
	if !rule.Match(&metadata) {
		t.Fatal("updated rule-set did not match")
	}
}
