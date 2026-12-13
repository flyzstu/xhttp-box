package rule

import (
	"github.com/sagernet/sing-box/adapter"
)

// IsStaticDecision reports whether matching depends only on the fields in the
// route decision key. Unknown, IP/DNS, process and externally mutable items must
// remain on the ordinary matching path.
func IsStaticDecision(headless adapter.HeadlessRule) bool {
	rule, ok := headless.(*DefaultRule)
	if !ok || rule.ruleSetItem != nil {
		return false
	}
	for _, item := range rule.allItems {
		switch item := item.(type) {
		case *InboundItem, *NetworkItem, *AuthUserItem,
			*ProtocolItem, *ClientItem, *DomainItem, *DomainKeywordItem,
			*DomainRegexItem:
		case *PortItem:
			if item.isSource {
				return false
			}
		case *PortRangeItem:
			if item.isSource {
				return false
			}
		default:
			return false
		}
	}
	return true
}
