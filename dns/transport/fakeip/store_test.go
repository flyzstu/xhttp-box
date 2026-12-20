package fakeip

import (
	"context"
	"errors"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing/common/logger"

	"github.com/stretchr/testify/require"
)

// TestNewStoreWithoutRedisKeepsLocalBehavior guards the compatibility
// requirement: when experimental.fakeip_redis is not enabled (no client in
// context), NewStore must return the original bbolt/in-memory backed Store.
func TestNewStoreWithoutRedisKeepsLocalBehavior(t *testing.T) {
	store, err := NewStore(context.Background(), logger.NOP(),
		netip.MustParsePrefix("198.18.0.0/29"), netip.Prefix{})
	require.NoError(t, err)
	local, ok := store.(*Store)
	require.True(t, ok, "default store must be the local Store")
	require.NoError(t, local.Start())

	addr, err := local.Create("example.com", false)
	require.NoError(t, err)
	require.Equal(t, "198.18.0.2", addr.String())

	domain, ok := local.Lookup(addr)
	require.True(t, ok)
	require.Equal(t, "example.com", domain)

	again, err := local.Create("example.com", false)
	require.NoError(t, err)
	require.Equal(t, addr, again)

	require.NoError(t, local.Reset())
	_, ok = local.Lookup(addr)
	require.False(t, ok)
	require.NoError(t, local.Close())
}

func TestNewStoreRejectsRangesWithoutTwoHostBits(t *testing.T) {
	_, err := NewStore(context.Background(), logger.NOP(),
		netip.MustParsePrefix("198.18.0.0/31"), netip.Prefix{})
	require.ErrorContains(t, err, "inet4_range must have at least 2 host bits")

	_, err = NewStore(context.Background(), logger.NOP(),
		netip.MustParsePrefix("198.18.0.0/29"), netip.MustParsePrefix("fd00::/127"))
	require.ErrorContains(t, err, "inet6_range must have at least 2 host bits")
}

var errFakeIPWrite = errors.New("fake fakeip write failure")

type failingStorage struct {
	*MemoryStorage
	storeErr   error
	storeCalls atomic.Int32
}

func (s *failingStorage) FakeIPStore(address netip.Addr, domain string) error {
	s.storeCalls.Add(1)
	if s.storeErr != nil {
		return s.storeErr
	}
	return s.MemoryStorage.FakeIPStore(address, domain)
}

func newStartedStoreWithStorage(t *testing.T, storage adapter.FakeIPStorage) *Store {
	t.Helper()
	store, err := NewStore(context.Background(), logger.NOP(),
		netip.MustParsePrefix("198.18.0.0/29"), netip.Prefix{})
	require.NoError(t, err)
	local := store.(*Store)
	require.NoError(t, local.Start())
	local.storage = storage
	return local
}

func TestCreateReturnsStoreWriteFailure(t *testing.T) {
	storage := &failingStorage{MemoryStorage: NewMemoryStorage(), storeErr: errFakeIPWrite}
	store := newStartedStoreWithStorage(t, storage)

	_, err := store.Create("fail.example", false)
	require.ErrorIs(t, err, errFakeIPWrite)
}

func TestCreateDedupsConcurrentRequests(t *testing.T) {
	storage := &failingStorage{MemoryStorage: NewMemoryStorage()}
	store := newStartedStoreWithStorage(t, storage)

	const count = 8
	var wg sync.WaitGroup
	addresses := make([]netip.Addr, count)
	errs := make([]error, count)
	wg.Add(count)
	for i := range count {
		go func() {
			defer wg.Done()
			addresses[i], errs[i] = store.Create("shared.example", false)
		}()
	}
	wg.Wait()
	for i := range count {
		require.NoError(t, errs[i])
		require.Equal(t, addresses[0], addresses[i])
	}
	require.Equal(t, int32(1), storage.storeCalls.Load(), "one domain must be persisted once")
}

func TestReserveClearsForwardAndReverseMappings(t *testing.T) {
	storage := NewMemoryStorage()
	first := netip.MustParseAddr("198.18.0.2")
	second := netip.MustParseAddr("198.18.0.3")
	require.NoError(t, storage.FakeIPStore(first, "old-one.example"))
	require.NoError(t, storage.FakeIPStore(second, "old-two.example"))

	require.NoError(t, storage.FakeIPReserve(&adapter.FakeIPMetadata{},
		netip.MustParseAddr("198.18.0.1"), netip.MustParseAddr("198.18.0.4")))

	_, loaded := storage.FakeIPLoad(first)
	require.False(t, loaded)
	_, loaded = storage.FakeIPLoad(second)
	require.False(t, loaded)
	_, loaded = storage.FakeIPLoadDomain("old-one.example", false)
	require.False(t, loaded)
	_, loaded = storage.FakeIPLoadDomain("old-two.example", false)
	require.False(t, loaded)
}
