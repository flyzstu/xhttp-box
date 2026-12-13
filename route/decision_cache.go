package route

import (
	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	R "github.com/sagernet/sing-box/route/rule"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/contrab/freelru"
	"github.com/sagernet/sing/contrab/maphash"
)

const routeDecisionCacheCapacity = 4096

// Each entry skips a contiguous sequence of static terminal rules. Actions are
// never cached: the selected rule is matched and executed by matchRule as usual.
// A dynamic condition or a continuing action is a hard segment boundary.
type routeDecisionCache struct {
	ends  []int
	cache *freelru.Cache[routeDecisionKey, int]
}

type routeDecisionKey struct {
	start           int
	inbound         string
	network         string
	user            string
	protocol        string
	client          string
	domain          string
	ipVersion       uint8
	destinationPort uint16
}

func newRouteDecisionCache(rules []adapter.Rule) *routeDecisionCache {
	var ends []int
	for start := 0; start < len(rules); {
		end := start
		for end < len(rules) && staticTerminalRule(rules[end]) {
			end++
		}
		// Hashing and synchronization are not worthwhile for short sequences.
		if end-start >= 8 {
			if ends == nil {
				ends = make([]int, len(rules))
			}
			ends[start] = end
		}
		start = end + 1
	}
	if ends == nil {
		return nil
	}
	return &routeDecisionCache{
		ends: ends,
		cache: common.Must1(freelru.New[routeDecisionKey, int](routeDecisionCacheCapacity,
			maphash.NewHasher[routeDecisionKey]().Hash32, true)),
	}
}

func staticTerminalRule(rule adapter.Rule) bool {
	if !R.IsStaticDecision(rule) {
		return false
	}
	switch rule.Action().Type() {
	case C.RuleActionTypeRoute, C.RuleActionTypeReject, C.RuleActionTypeHijackDNS:
		return true
	case C.RuleActionTypeBypass:
		return rule.Action().(*R.RuleActionBypass).Outbound != ""
	default:
		return false
	}
}

func (c *routeDecisionCache) next(rules []adapter.Rule, start int, metadata *adapter.InboundContext) int {
	end := c.ends[start]
	if end == 0 {
		return start
	}
	key := routeDecisionKey{
		start: start, inbound: metadata.Inbound, network: metadata.Network,
		user: metadata.User, protocol: metadata.Protocol, client: metadata.Client,
		domain: metadata.DomainHost(), ipVersion: metadata.IPVersion,
		destinationPort: metadata.Destination.Port,
	}
	if index, loaded := c.cache.Get(key); loaded {
		return index
	}
	index := start
	for index < end {
		metadata.ResetRuleCache()
		if rules[index].Match(metadata) {
			break
		}
		index++
	}
	c.cache.Add(key, index)
	return index
}
