package cachefile

import (
	"context"
	"net/netip"
	"path/filepath"
	"testing"

	"github.com/sagernet/bbolt"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/logger"

	"github.com/stretchr/testify/require"
)

func newTestCache(t *testing.T, path string) *CacheFile {
	t.Helper()
	cache := New(context.Background(), logger.NOP(), option.CacheFileOptions{
		Path:        path,
		StoreFakeIP: true,
	})
	require.NoError(t, cache.start())
	return cache
}

func testFakeIPMetadata() *adapter.FakeIPMetadata {
	return &adapter.FakeIPMetadata{
		Inet4Range:   netip.MustParsePrefix("198.18.0.0/29"),
		Inet6Range:   netip.Prefix{},
		Inet4Current: netip.MustParseAddr("198.18.0.2"),
		Inet6Current: netip.Addr{},
	}
}

// TestFakeIPSynchronousPersistenceAndReload verifies that records written by
// FakeIPStore/FakeIPSaveMetadata survive a restart, including databases in the
// original cache.db layout.
func TestFakeIPSynchronousPersistenceAndReload(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cache.db")
	address := netip.MustParseAddr("198.18.0.2")

	cache := newTestCache(t, path)
	require.NoError(t, cache.FakeIPSaveMetadata(testFakeIPMetadata()))
	require.NoError(t, cache.FakeIPStore(address, "persisted.example"))
	require.NoError(t, cache.DB.Close())

	reloaded := newTestCache(t, path)
	t.Cleanup(func() {
		require.NoError(t, reloaded.DB.Close())
	})
	domain, loaded := reloaded.FakeIPLoad(address)
	require.True(t, loaded)
	require.Equal(t, "persisted.example", domain)
	stored, loaded := reloaded.FakeIPLoadDomain("persisted.example", false)
	require.True(t, loaded)
	require.Equal(t, address, stored)
	require.Equal(t, testFakeIPMetadata().Inet4Current, reloaded.FakeIPMetadata().Inet4Current)
}

// TestFakeIPReserveRetiresMappings verifies the reserve window removes both
// forward and reverse entries before addresses are handed out again.
func TestFakeIPReserveRetiresMappings(t *testing.T) {
	cache := newTestCache(t, filepath.Join(t.TempDir(), "cache.db"))
	t.Cleanup(func() {
		require.NoError(t, cache.DB.Close())
	})
	first := netip.MustParseAddr("198.18.0.2")
	second := netip.MustParseAddr("198.18.0.3")
	require.NoError(t, cache.FakeIPStore(first, "old-one.example"))
	require.NoError(t, cache.FakeIPStore(second, "old-two.example"))

	require.NoError(t, cache.FakeIPReserve(testFakeIPMetadata(),
		netip.MustParseAddr("198.18.0.1"), netip.MustParseAddr("198.18.0.4")))

	for _, address := range []netip.Addr{first, second} {
		_, loaded := cache.FakeIPLoad(address)
		require.False(t, loaded)
	}
	for _, domain := range []string{"old-one.example", "old-two.example"} {
		_, loaded := cache.FakeIPLoadDomain(domain, false)
		require.False(t, loaded)
	}
	require.NoError(t, cache.view(func(tx *bbolt.Tx) error {
		bucket := tx.Bucket(bucketFakeIP)
		require.Nil(t, bucket.Get(first.AsSlice()))
		require.Nil(t, bucket.Get(second.AsSlice()))
		return nil
	}))
}

func TestFakeIPResetClearsMemory(t *testing.T) {
	cache := newTestCache(t, filepath.Join(t.TempDir(), "cache.db"))
	t.Cleanup(func() {
		require.NoError(t, cache.DB.Close())
	})
	address := netip.MustParseAddr("198.18.0.2")
	require.NoError(t, cache.FakeIPStore(address, "reset.example"))

	require.NoError(t, cache.FakeIPReset())
	_, loaded := cache.FakeIPLoad(address)
	require.False(t, loaded)
	_, loaded = cache.FakeIPLoadDomain("reset.example", false)
	require.False(t, loaded)
}
