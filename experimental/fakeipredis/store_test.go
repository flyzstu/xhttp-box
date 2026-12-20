package fakeipredis

import (
	"context"
	"fmt"
	"net/netip"
	"sync"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/logger"

	"github.com/alicebob/miniredis/v2"
	"github.com/stretchr/testify/require"
)

func newTestClient(t *testing.T, prefix string) *Client {
	t.Helper()
	server := miniredis.RunT(t)
	client, err := NewClient(context.Background(), logger.NOP(), option.FakeIPRedisOptions{
		Enabled: true,
		Address: server.Addr(),
		Prefix:  prefix,
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = client.Close() })
	return client
}

func newTestStore(t *testing.T, client *Client, r4, r6 string) *Store {
	t.Helper()
	var inet4Range, inet6Range netip.Prefix
	if r4 != "" {
		inet4Range = netip.MustParsePrefix(r4)
	}
	if r6 != "" {
		inet6Range = netip.MustParsePrefix(r6)
	}
	store := NewStore(context.Background(), logger.NOP(), client, inet4Range, inet6Range)
	require.NoError(t, store.Start())
	return store
}

func TestStoreBasicAndReservedAddresses(t *testing.T) {
	client := newTestClient(t, "basic")
	store := newTestStore(t, client, "198.18.0.0/29", "")

	first, err := store.Create("example.com", false)
	require.NoError(t, err)
	// network .0 and cursor-sentinel .1 are reserved; broadcast .7 is reserved.
	require.Equal(t, "198.18.0.2", first.String())

	again, err := store.Create("example.com", false)
	require.NoError(t, err)
	require.Equal(t, first, again, "duplicate domain must be deduplicated")

	domain, ok := store.Lookup(first)
	require.True(t, ok)
	require.Equal(t, "example.com", domain)

	require.True(t, store.Contains(first))
	require.False(t, store.Contains(netip.MustParseAddr("198.18.1.1")))

	_, ok = store.Lookup(netip.MustParseAddr("198.18.0.0"))
	require.False(t, ok)
}

func TestStoreConcurrentSameDomain(t *testing.T) {
	client := newTestClient(t, "same-domain")
	store := newTestStore(t, client, "198.18.0.0/24", "")

	const workers = 64
	results := make([]netip.Addr, workers)
	errs := make([]error, workers)
	var wg sync.WaitGroup
	for i := range workers {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			results[i], errs[i] = store.Create("same.example", false)
		}(i)
	}
	wg.Wait()
	for i := range results {
		require.NoError(t, errs[i])
		require.Equal(t, results[0], results[i], "all callers must see the same address")
	}
	// Only one address should have been consumed.
	next, err := store.Create("other.example", false)
	require.NoError(t, err)
	require.Equal(t, "198.18.0.3", next.String())
}

func TestStoreConcurrentInstancesSharePool(t *testing.T) {
	server := miniredis.RunT(t)
	newClient := func() *Client {
		client, err := NewClient(context.Background(), logger.NOP(), option.FakeIPRedisOptions{
			Enabled: true, Address: server.Addr(), Prefix: "multi-instance",
		})
		require.NoError(t, err)
		t.Cleanup(func() { _ = client.Close() })
		return client
	}
	store1 := NewStore(context.Background(), logger.NOP(), newClient(), netip.MustParsePrefix("198.18.0.0/24"), netip.Prefix{})
	store2 := NewStore(context.Background(), logger.NOP(), newClient(), netip.MustParsePrefix("198.18.0.0/24"), netip.Prefix{})
	require.NoError(t, store1.Start())
	require.NoError(t, store2.Start())

	const workers = 80
	results := make([]netip.Addr, workers)
	errs := make([]error, workers)
	var wg sync.WaitGroup
	for i := range workers {
		wg.Add(1)
		store := store1
		if i%2 == 1 {
			store = store2
		}
		go func(i int, store *Store) {
			defer wg.Done()
			results[i], errs[i] = store.Create(fmt.Sprintf("host%d.example", i), false)
		}(i, store)
	}
	wg.Wait()
	seen := make(map[netip.Addr]bool)
	for i := range results {
		require.NoError(t, errs[i])
		require.False(t, seen[results[i]], "two instances must not allocate the same address")
		seen[results[i]] = true
	}
	require.Len(t, seen, workers)
}

func TestStoreConcurrentDistinctDomains(t *testing.T) {
	client := newTestClient(t, "distinct")
	store := newTestStore(t, client, "198.18.0.0/24", "")

	const workers = 100
	results := make([]netip.Addr, workers)
	errs := make([]error, workers)
	var wg sync.WaitGroup
	for i := range workers {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			results[i], errs[i] = store.Create(fmt.Sprintf("host%d.example", i), false)
		}(i)
	}
	wg.Wait()
	seen := make(map[netip.Addr]bool)
	for i := range results {
		require.NoError(t, errs[i])
		require.False(t, seen[results[i]], "duplicate address: %s", results[i])
		seen[results[i]] = true
	}
	require.Len(t, seen, workers)
	// Reverse lookups must agree with the forward allocations.
	for i := range results {
		domain, ok := store.Lookup(results[i])
		require.True(t, ok)
		require.Equal(t, fmt.Sprintf("host%d.example", i), domain)
	}
}

func TestStoreWraparoundRetiresOldMapping(t *testing.T) {
	client := newTestClient(t, "wrap")
	store := newTestStore(t, client, "198.18.0.0/29", "")

	// /29 offers .2,.3,.4,.5,.6 (5 addresses); .0/.1/.7 are reserved.
	for i := range 5 {
		addr, err := store.Create(fmt.Sprintf("d%d.example", i), false)
		require.NoError(t, err)
		require.Equal(t, fmt.Sprintf("198.18.0.%d", i+2), addr.String())
	}

	// Sixth allocation wraps and retires d0's mapping.
	reused, err := store.Create("d5.example", false)
	require.NoError(t, err)
	require.Equal(t, "198.18.0.2", reused.String())
	domain, ok := store.Lookup(reused)
	require.True(t, ok)
	require.Equal(t, "d5.example", domain, "stale domain must be replaced after wrap")

	// d0 no longer has a forward mapping and receives a fresh address.
	fresh, err := store.Create("d0.example", false)
	require.NoError(t, err)
	require.Equal(t, "198.18.0.3", fresh.String())
}

func TestStoreRestartContinuesCursor(t *testing.T) {
	client := newTestClient(t, "restart")
	store := newTestStore(t, client, "198.18.0.0/24", "")

	first, err := store.Create("a.example", false)
	require.NoError(t, err)
	second, err := store.Create("b.example", false)
	require.NoError(t, err)

	// Simulate a process restart with a fresh Store over the same Redis state.
	restarted := newTestStore(t, client, "198.18.0.0/24", "")
	third, err := restarted.Create("c.example", false)
	require.NoError(t, err)
	require.Equal(t, "198.18.0.4", third.String())
	require.NotEqual(t, first, third)
	require.NotEqual(t, second, third)

	// Dedup still works after restart.
	same, err := restarted.Create("a.example", false)
	require.NoError(t, err)
	require.Equal(t, first, same)
}

func TestStoreFailureDoesNotFallBack(t *testing.T) {
	server := miniredis.RunT(t)
	client, err := NewClient(context.Background(), logger.NOP(), option.FakeIPRedisOptions{
		Enabled: true, Address: server.Addr(), Prefix: "failure",
	})
	require.NoError(t, err)
	store := NewStore(context.Background(), logger.NOP(), client, netip.MustParsePrefix("198.18.0.0/24"), netip.Prefix{})
	require.NoError(t, store.Start())

	server.Close()
	_ = client.Close()

	_, err = store.Create("example.com", false)
	require.Error(t, err, "Redis failure must be propagated, never fall back to local allocation")
	_, ok := store.Lookup(netip.MustParseAddr("198.18.0.2"))
	require.False(t, ok)
}

func TestStoreIsolationByPrefixAndRange(t *testing.T) {
	client := newTestClient(t, "isolation-a")
	storeA := newTestStore(t, client, "198.18.0.0/24", "")
	// Same client/prefix but a different range: independent pool.
	storeB := newTestStore(t, client, "198.19.0.0/24", "")
	// Different prefix: independent namespace even with the same range.
	otherClient := newTestClient(t, "isolation-b")
	storeC := newTestStore(t, otherClient, "198.18.0.0/24", "")

	a, err := storeA.Create("same.example", false)
	require.NoError(t, err)
	b, err := storeB.Create("same.example", false)
	require.NoError(t, err)
	c, err := storeC.Create("same.example", false)
	require.NoError(t, err)

	require.Equal(t, a, c, "same prefix+range is a shared pool")
	require.NotEqual(t, a, b, "different ranges must be isolated")
	require.Equal(t, "198.18.0.2", a.String())
	require.Equal(t, "198.19.0.2", b.String())
}

func TestStoreV4V6SeparatePools(t *testing.T) {
	client := newTestClient(t, "families")
	store := newTestStore(t, client, "198.18.0.0/24", "fd00:1234::/120")

	v4, err := store.Create("example.com", false)
	require.NoError(t, err)
	v6, err := store.Create("example.com", true)
	require.NoError(t, err)

	require.True(t, v4.Is4())
	require.True(t, v6.Is6())
	require.Equal(t, "198.18.0.2", v4.String())
	require.Equal(t, "fd00:1234::2", v6.String())

	// Dedup is per family.
	v4Again, err := store.Create("example.com", false)
	require.NoError(t, err)
	require.Equal(t, v4, v4Again)
}

func TestStoreResetOnlyOwnNamespace(t *testing.T) {
	client := newTestClient(t, "reset")
	storeA := newTestStore(t, client, "198.18.0.0/24", "")
	storeB := newTestStore(t, client, "198.19.0.0/24", "")

	a, err := storeA.Create("a.example", false)
	require.NoError(t, err)
	b, err := storeB.Create("b.example", false)
	require.NoError(t, err)

	require.NoError(t, storeA.Reset())
	_, ok := storeA.Lookup(a)
	require.False(t, ok)
	_, ok = storeB.Lookup(b)
	require.True(t, ok, "Reset must not clear another namespace")
}

func TestStoreConflictingForwardReverseRejected(t *testing.T) {
	client := newTestClient(t, "conflict")
	store := newTestStore(t, client, "198.18.0.0/24", "")

	ns := store.ns4
	ctx, cancel := client.commandContext(context.Background())
	defer cancel()
	// Cursor at .2 makes the next candidate .3. Occupies .3 with a reverse
	// entry whose forward mapping points somewhere else: an inconsistent pair
	// that the allocator must refuse to silently repair.
	require.NoError(t, client.Redis().Set(ctx, ns.cursor, addrBytes(netip.MustParseAddr("198.18.0.2")), 0).Err())
	require.NoError(t, client.Redis().HSet(ctx, ns.addr, addrBytes(netip.MustParseAddr("198.18.0.3")), "other.example").Err())
	require.NoError(t, client.Redis().HSet(ctx, ns.domain, "other.example", addrBytes(netip.MustParseAddr("198.18.0.99"))).Err())

	_, err := store.Create("new.example", false)
	require.Error(t, err, "inconsistent forward/reverse state must be rejected")
}

func TestRedisRejectInvalidPool(t *testing.T) {
	client := newTestClient(t, "invalid")
	for _, cidr := range []string{"198.18.0.0/31", "255.255.255.255/32", "198.18.0.1/24", "fd00::/64"} {
		store := NewStore(context.Background(), logger.NOP(), client, netip.MustParsePrefix(cidr), netip.Prefix{})
		require.Error(t, store.Start(), cidr)
	}
}

func TestClientScopeClose(t *testing.T) {
	client := newTestClient(t, "lifecycle")
	scope := adapter.NewScope(context.Background(), logger.NOP())
	require.NoError(t, client.Start(adapter.StartStateInitialize, scope))
	require.NoError(t, scope.Close())
	require.Error(t, client.Ping(context.Background()))
}
