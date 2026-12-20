package fakeipredis

import (
	"context"
	"crypto/sha256"
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	"github.com/sagernet/bbolt"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing/common/logger"

	"github.com/stretchr/testify/require"
)

func writeTestCacheDB(t *testing.T, path string) []byte {
	t.Helper()
	db, err := bbolt.Open(path, 0o600, nil)
	require.NoError(t, err)
	defer db.Close()

	metadata := &adapter.FakeIPMetadata{
		Inet4Range:   netip.MustParsePrefix("198.18.0.0/24"),
		Inet6Range:   netip.MustParsePrefix("fd00:1234::/120"),
		Inet4Current: netip.MustParseAddr("198.18.0.3"),
		Inet6Current: netip.MustParseAddr("fd00:1234::2"),
	}
	metadataBinary, err := metadata.MarshalBinary()
	require.NoError(t, err)

	err = db.Update(func(tx *bbolt.Tx) error {
		addressBucket, err := tx.CreateBucketIfNotExists([]byte(migrateBucketAddress))
		if err != nil {
			return err
		}
		if err := addressBucket.Put([]byte(migrateKeyMetadata), metadataBinary); err != nil {
			return err
		}
		domain4, err := tx.CreateBucketIfNotExists([]byte(migrateBucketDomain4))
		if err != nil {
			return err
		}
		for domain, addr := range map[string]netip.Addr{
			"a.example": netip.MustParseAddr("198.18.0.2"),
			"b.example": netip.MustParseAddr("198.18.0.3"),
		} {
			if err := domain4.Put([]byte(domain), addr.AsSlice()); err != nil {
				return err
			}
			if err := addressBucket.Put(addr.AsSlice(), []byte(domain)); err != nil {
				return err
			}
		}
		domain6, err := tx.CreateBucketIfNotExists([]byte(migrateBucketDomain6))
		if err != nil {
			return err
		}
		v6 := netip.MustParseAddr("fd00:1234::2")
		if err := domain6.Put([]byte("c.example"), v6.AsSlice()); err != nil {
			return err
		}
		if err := addressBucket.Put(v6.AsSlice(), []byte("c.example")); err != nil {
			return err
		}
		return nil
	})
	require.NoError(t, err)

	content, err := os.ReadFile(path)
	require.NoError(t, err)
	sum := sha256.Sum256(content)
	return sum[:]
}

func TestMigrateDryRunDoesNotWrite(t *testing.T) {
	client := newTestClient(t, "migrate-dry")
	cacheDB := filepath.Join(t.TempDir(), "cache.db")
	before := writeTestCacheDB(t, cacheDB)

	result, err := Migrate(context.Background(), logger.NOP(), client, cacheDB, true)
	require.NoError(t, err)
	require.True(t, result.DryRun)
	require.Empty(t, result.Conflicts)
	require.Equal(t, 2, result.Inet4Mappings)
	require.Equal(t, 1, result.Inet6Mappings)

	afterContent, err := os.ReadFile(cacheDB)
	require.NoError(t, err)
	after := sha256.Sum256(afterContent)
	require.Equal(t, before, after[:], "source cache.db must be unchanged")

	// No data was written to Redis.
	store := newTestStore(t, client, "198.18.0.0/24", "fd00:1234::/120")
	next, err := store.Create("new.example", false)
	require.NoError(t, err)
	require.Equal(t, "198.18.0.2", next.String(), "cursor must not be restored on a dry run")
}

func TestMigratePreservesMappingsAndCursor(t *testing.T) {
	client := newTestClient(t, "migrate")
	cacheDB := filepath.Join(t.TempDir(), "cache.db")
	before := writeTestCacheDB(t, cacheDB)

	result, err := Migrate(context.Background(), logger.NOP(), client, cacheDB, false)
	require.NoError(t, err)
	require.Empty(t, result.Conflicts)
	require.Equal(t, 2, result.Inet4Mappings)
	require.Equal(t, 1, result.Inet6Mappings)

	afterContent, err := os.ReadFile(cacheDB)
	require.NoError(t, err)
	after := sha256.Sum256(afterContent)
	require.Equal(t, before, after[:], "source cache.db must be read-only")

	store := newTestStore(t, client, "198.18.0.0/24", "fd00:1234::/120")
	for domain, expected := range map[string]string{
		"a.example": "198.18.0.2",
		"b.example": "198.18.0.3",
	} {
		got, err := store.Create(domain, false)
		require.NoError(t, err)
		require.Equal(t, expected, got.String())
		domainBack, ok := store.Lookup(got)
		require.True(t, ok)
		require.Equal(t, domain, domainBack)
	}
	v6, err := store.Create("c.example", true)
	require.NoError(t, err)
	require.Equal(t, "fd00:1234::2", v6.String())

	// New allocation continues after the migrated cursor (last was .3).
	next, err := store.Create("new.example", false)
	require.NoError(t, err)
	require.Equal(t, "198.18.0.4", next.String())
}

func TestMigrateDetectsConflictsWithoutOverwriting(t *testing.T) {
	client := newTestClient(t, "migrate-conflict")
	cacheDB := filepath.Join(t.TempDir(), "cache.db")
	writeTestCacheDB(t, cacheDB)

	// Pre-populate a conflicting forward mapping for a.example.
	preExisting := newTestStore(t, client, "198.18.0.0/24", "")
	ctx, cancel := client.commandContext(context.Background())
	defer cancel()
	require.NoError(t, client.Redis().HSet(ctx, preExisting.ns4.domain, "a.example", addrBytes(netip.MustParseAddr("198.18.0.99"))).Err())

	result, err := Migrate(context.Background(), logger.NOP(), client, cacheDB, false)
	require.NoError(t, err)
	require.Len(t, result.Conflicts, 1, "only the conflicting domain is skipped")
	require.Contains(t, result.Conflicts[0], "a.example")

	// The pre-existing mapping is untouched and the other domains were imported.
	store := newTestStore(t, client, "198.18.0.0/24", "fd00:1234::/120")
	b, err := store.Create("b.example", false)
	require.NoError(t, err)
	require.Equal(t, "198.18.0.3", b.String())
}

func TestMigrateIdempotent(t *testing.T) {
	client := newTestClient(t, "migrate-idem")
	cacheDB := filepath.Join(t.TempDir(), "cache.db")
	writeTestCacheDB(t, cacheDB)

	_, err := Migrate(context.Background(), logger.NOP(), client, cacheDB, false)
	require.NoError(t, err)
	second, err := Migrate(context.Background(), logger.NOP(), client, cacheDB, false)
	require.NoError(t, err)
	require.Empty(t, second.Conflicts)
}

func TestMigrateRejectBrokenReverse(t *testing.T) {
	client := newTestClient(t, "broken")
	path := filepath.Join(t.TempDir(), "cache.db")
	writeTestCacheDB(t, path)
	db, err := bbolt.Open(path, 0o600, nil)
	require.NoError(t, err)
	require.NoError(t, db.Update(func(tx *bbolt.Tx) error {
		return tx.Bucket([]byte(migrateBucketAddress)).Delete(netip.MustParseAddr("198.18.0.2").AsSlice())
	}))
	require.NoError(t, db.Close())
	result, err := Migrate(context.Background(), logger.NOP(), client, path, false)
	require.NoError(t, err)
	require.Len(t, result.Conflicts, 1)
	require.Equal(t, 1, result.Inet4Mappings)
}
