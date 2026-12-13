package rule

import (
	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
)

// MatchCandidate rejects only impossible, non-inverted network conjunctions.
// Unknown implementations and live rule sets always retain the normal matcher.
func MatchCandidate(rule adapter.HeadlessRule, metadata *adapter.InboundContext) bool {
	switch rule := rule.(type) {
	case *DefaultRule:
		return rule.invert || rule.networkItem == nil || rule.networkItem.Match(metadata)
	case *LogicalRule:
		if rule.invert || len(rule.rules) == 0 || rule.mode != C.LogicalTypeAnd && rule.mode != C.LogicalTypeOr {
			return true
		}
		for _, child := range rule.rules {
			candidate := MatchCandidate(child, metadata)
			if rule.mode == C.LogicalTypeAnd && !candidate {
				return false
			}
			if rule.mode != C.LogicalTypeAnd && candidate {
				return true
			}
		}
		return rule.mode == C.LogicalTypeAnd
	default:
		return true
	}
}

// NeedsProcess conservatively identifies process-dependent pre-match candidates.
// It reads live rule-set metadata so an update can introduce process conditions.
// Full connection routing still collects process attribution for other consumers.
func NeedsProcess(rule adapter.HeadlessRule, metadata *adapter.InboundContext) bool {
	switch rule := rule.(type) {
	case *DefaultRule:
		return rule.abstractDefaultRule.needsProcess(metadata)
	case *LogicalRule:
		for _, child := range rule.rules {
			if NeedsProcess(child, metadata) {
				return true
			}
		}
		return false
	case *DefaultHeadlessRule:
		return rule.abstractDefaultRule.needsProcess(metadata)
	case *LogicalHeadlessRule:
		for _, child := range rule.rules {
			if NeedsProcess(child, metadata) {
				return true
			}
		}
		return false
	default:
		return true
	}
}

func (r *abstractDefaultRule) needsProcess(metadata *adapter.InboundContext) bool {
	needsProcess := false
	for _, item := range r.items {
		switch item := item.(type) {
		case *NetworkItem:
			if !item.Match(metadata) {
				// Even inversion is independent of process once an AND term fails.
				return false
			}
		case *ProcessItem, *ProcessPathItem, *ProcessPathRegexItem,
			*PackageNameItem, *PackageNameRegexItem, *UserItem, *UserIdItem:
			needsProcess = true
		}
	}
	if r.ruleSetItem != nil {
		for _, ruleSet := range r.ruleSetItem.setList {
			if ruleSet.Metadata().ContainsProcessRule {
				return true
			}
		}
	}
	return needsProcess
}
