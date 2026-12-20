package fakeipredis

import (
	"context"
	"errors"
	"net/netip"

	"github.com/sagernet/sing-box/adapter"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"

	"github.com/redis/go-redis/v9"
)

var _ adapter.FakeIPStore = (*Store)(nil)

// allocScript is the single source of truth for FakeIP allocation. It runs
// atomically in Redis so concurrent instances sharing a prefix/range cannot
// hand out the same address or observe a half-committed mapping.
//
// Keys:   1 domain hash (domain -> 16-byte addr), 2 addr hash (16-byte addr ->
// domain), 3 cursor (last handed-out address, 16-byte binary).
// Args:   1 domain, 2 network (reserved base), 3 first (initial cursor),
//
//	4 last (reserved broadcast), 5 wrap (first address after a wrap).
//
// Returns: {address-binary, "ok"} or {"", "conflict"}. No TTL is ever set.
const allocScript = `
local domainKey = KEYS[1]
local addrKey   = KEYS[2]
local cursorKey = KEYS[3]

local domain  = ARGV[1]
local network = ARGV[2]
local first   = ARGV[3]
local last    = ARGV[4]
local wrap    = ARGV[5]

local function inc16(addr)
  local t = {}
  for i = 1, 16 do t[i] = string.byte(addr, i) end
  local i = 16
  while i >= 1 do
    if t[i] < 255 then
      t[i] = t[i] + 1
      break
    end
    t[i] = 0
    i = i - 1
  end
  local out = {}
  for j = 1, 16 do out[j] = string.char(t[j]) end
  return table.concat(out)
end

-- 1) A domain keeps its existing mapping (also provides cross-instance dedup).
local existing = redis.call('HGET', domainKey, domain)
if existing then
  if redis.call('HGET', addrKey, existing) == domain then
    return { existing, 'ok' }
  end
  -- Forward/reverse disagree: refuse to return a conflicting mapping.
  return { '', 'conflict' }
end

-- 2) Advance the cursor by one address. The network base and the broadcast
-- address are reserved and never handed out.
local cursor = redis.call('GET', cursorKey)
if cursor and (#cursor ~= 16 or cursor < first or cursor >= last) then
  return { '', 'conflict' }
end
if not cursor then
  cursor = first
end
local next = inc16(cursor)
if next >= last then
  -- Skip the reserved broadcast address and reuse from the first allocatable
  -- address again.
  next = wrap
end

-- 3) The cursor may land on an address owned by an older domain after a full
-- cycle. Retire that mapping (forward + reverse) before reusing the address.
-- An inconsistent forward/reverse pair is a conflict: refuse to guess.
local occupied = redis.call('HGET', addrKey, next)
if occupied then
  if occupied == domain then
    -- Reverse exists but forward is missing: restore it without moving cursor.
    redis.call('HSET', domainKey, domain, next)
    return { next, 'ok' }
  end
  local oldForward = redis.call('HGET', domainKey, occupied)
  if oldForward and oldForward ~= next then
    return { '', 'conflict' }
  end
  redis.call('HDEL', domainKey, occupied)
end

-- 4) Commit forward + reverse + cursor atomically. No EXPIRE / no TTL.
redis.call('HSET', addrKey, next, domain)
redis.call('HSET', domainKey, domain, next)
redis.call('SET', cursorKey, next)

return { next, 'ok' }
`

type namespace struct {
	domain  string
	addr    string
	cursor  string
	network string
	first   string
	last    string
	wrap    string
}

// Store implements adapter.FakeIPStore on top of Redis. All allocation state
// lives in Redis; the instance keeps no mutable per-domain cache.
type Store struct {
	ctx        context.Context
	client     *Client
	logger     logger.Logger
	inet4Range netip.Prefix
	inet6Range netip.Prefix
	ns4        namespace
	ns6        namespace
}

// NewStore creates a Redis-backed store for the given ranges. The Redis client
// must already be present in ctx (registered by box.New).
func NewStore(ctx context.Context, log logger.Logger, client *Client, inet4Range netip.Prefix, inet6Range netip.Prefix) *Store {
	store := &Store{
		ctx:        ctx,
		client:     client,
		logger:     log,
		inet4Range: inet4Range,
		inet6Range: inet6Range,
	}
	base := "{" + client.Prefix() + ":"
	if validPool(inet4Range, false) {
		store.ns4 = buildNamespace(base+inet4Range.String()+"}", "4", inet4Range)
	}
	if validPool(inet6Range, true) {
		store.ns6 = buildNamespace(base+inet6Range.String()+"}", "6", inet6Range)
	}
	return store
}

func validPool(p netip.Prefix, ipv6 bool) bool {
	return p.IsValid() && p.Addr().Is6() == ipv6 && !p.Addr().Is4In6() && p == p.Masked() && p.Addr().BitLen()-p.Bits() >= 2
}

func buildNamespace(base, family string, prefix netip.Prefix) namespace {
	network := prefix.Addr()
	first := network.Next()
	wrap := first.Next()
	last := broadcastAddress(prefix)
	return namespace{
		domain:  base + ":d" + family,
		addr:    base + ":a" + family,
		cursor:  base + ":c" + family,
		network: addrBytes(network),
		first:   addrBytes(first),
		last:    addrBytes(last),
		wrap:    addrBytes(wrap),
	}
}

// broadcastAddress returns the last address of the prefix (all host bits set).
func broadcastAddress(prefix netip.Prefix) netip.Addr {
	addr := prefix.Addr()
	raw := addr.As16()
	bits := prefix.Bits()
	if addr.Is4() {
		bits += 96
	}
	for i := bits; i < 128; i++ {
		raw[i/8] |= 1 << (7 - i%8)
	}
	if addr.Is4() {
		return netip.AddrFrom4([4]byte(raw[12:]))
	}
	return netip.AddrFrom16(raw)
}

func addrBytes(addr netip.Addr) string {
	b := addr.As16()
	return string(b[:])
}

func bytesToAddr(value string) (netip.Addr, bool) {
	if len(value) != 16 {
		return netip.Addr{}, false
	}
	var raw [16]byte
	copy(raw[:], value)
	addr := netip.AddrFrom16(raw).Unmap()
	return addr, addr.IsValid()
}

func (s *Store) namespaceFor(isIPv6 bool) namespace {
	if isIPv6 {
		return s.ns6
	}
	return s.ns4
}

// Start seeds the cursor for each configured range. SETNX keeps an existing
// (possibly migrated) cursor intact. A failure is returned to the caller, not
// swallowed: we never fall back to local allocation.
func (s *Store) Start() error {
	if (s.inet4Range.IsValid() && s.ns4.cursor == "") || (s.inet6Range.IsValid() && s.ns6.cursor == "") {
		return E.New("invalid or too small Redis FakeIP range")
	}
	rdb := s.client.Redis()
	for _, ns := range []namespace{s.ns4, s.ns6} {
		if ns.cursor == "" {
			continue
		}
		ctx, cancel := s.client.commandContext(s.ctx)
		err := rdb.SetNX(ctx, ns.cursor, ns.first, 0).Err()
		cancel()
		if err != nil {
			return E.Cause(err, "initialize fakeip redis cursor")
		}
	}
	return nil
}

func (s *Store) Contains(address netip.Addr) bool {
	address = address.Unmap()
	return s.inet4Range.Contains(address) || s.inet6Range.Contains(address)
}

// Create allocates (or reuses) an address. The address is returned only after
// the Lua script has committed forward, reverse and cursor in Redis.
func (s *Store) Create(domain string, isIPv6 bool) (netip.Addr, error) {
	if domain == "" {
		return netip.Addr{}, E.New("empty fakeip domain")
	}
	ns := s.namespaceFor(isIPv6)
	if ns.cursor == "" {
		if isIPv6 {
			return netip.Addr{}, E.New("missing IPv6 fakeip address range")
		}
		return netip.Addr{}, E.New("missing IPv4 fakeip address range")
	}
	ctx, cancel := s.client.commandContext(s.ctx)
	defer cancel()
	result, err := s.client.Redis().Eval(ctx, allocScript,
		[]string{ns.domain, ns.addr, ns.cursor},
		domain, ns.network, ns.first, ns.last, ns.wrap,
	).Result()
	if err != nil {
		return netip.Addr{}, E.Cause(err, "allocate fakeip from redis")
	}
	parts, ok := result.([]any)
	if !ok || len(parts) != 2 {
		return netip.Addr{}, E.New("unexpected fakeip redis response")
	}
	status, _ := parts[1].(string)
	if status != "ok" {
		return netip.Addr{}, E.New("fakeip mapping conflict for domain: ", domain)
	}
	value, _ := parts[0].(string)
	address, valid := bytesToAddr(value)
	if !valid || address.Is6() != isIPv6 || value < ns.wrap || value >= ns.last {
		return netip.Addr{}, E.New("invalid fakeip address from redis")
	}
	return address, nil
}

// Lookup resolves an address back to its domain. Redis failures are logged and
// reported as a miss because the FakeIPStore interface has no error channel.
func (s *Store) Lookup(address netip.Addr) (string, bool) {
	address = address.Unmap()
	isIPv6 := address.Is6()
	ns := s.namespaceFor(isIPv6)
	if ns.addr == "" {
		return "", false
	}
	ctx, cancel := s.client.commandContext(s.ctx)
	defer cancel()
	domain, err := s.client.Redis().HGet(ctx, ns.addr, addrBytes(address)).Result()
	if err != nil {
		if !errors.Is(err, redis.Nil) {
			s.logger.Warn("lookup fakeip redis: ", err)
		}
		return "", false
	}
	return domain, domain != ""
}

// Reset clears only this store's namespaces. It never touches unrelated Redis
// keys or the shared connection.
func (s *Store) Reset() error {
	for _, ns := range []namespace{s.ns4, s.ns6} {
		if ns.cursor == "" {
			continue
		}
		ctx, cancel := s.client.commandContext(s.ctx)
		err := s.client.Redis().Del(ctx, ns.domain, ns.addr, ns.cursor).Err()
		cancel()
		if err != nil {
			return E.Cause(err, "reset fakeip redis namespace")
		}
	}
	return nil
}

// Close is a no-op: the shared client is closed by its own lifecycle service.
func (s *Store) Close() error {
	return nil
}
