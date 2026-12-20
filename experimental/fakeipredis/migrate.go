package fakeipredis

import (
	"context"
	"net/netip"

	"github.com/sagernet/bbolt"
	"github.com/sagernet/sing-box/adapter"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"

	"github.com/redis/go-redis/v9"
)

// These names must match the buckets used by experimental/cachefile/fakeip.go.
// They are duplicated here so the cache-file package stays untouched.
const (
	migrateBucketAddress = "fakeip_address"
	migrateBucketDomain4 = "fakeip_domain4"
	migrateBucketDomain6 = "fakeip_domain6"
	migrateKeyMetadata   = "fakeip_metadata"
)

// migrateScript adds a pre-existing mapping without overriding an established
// one. Conflicts are reported instead of silently corrupting either side.
// ARGV[3] = "1" makes the script read-only (dry run).
const migrateScript = `
local domain = ARGV[1]
local addr   = ARGV[2]
local dry    = ARGV[3]

local existing = redis.call('HGET', KEYS[1], domain)
local owner = redis.call('HGET', KEYS[2], addr)
if existing and existing ~= addr then return {'conflict-domain'} end
if owner and owner ~= domain then return {'conflict-address'} end
if existing and owner then return {'ok'} end
if dry ~= '1' then
  redis.call('HSET', KEYS[1], domain, addr)
  redis.call('HSET', KEYS[2], addr, domain)
end
return {'ok'}
`

type MigrateResult struct {
	Inet4Mappings int
	Inet6Mappings int
	Cursor4       netip.Addr
	Cursor6       netip.Addr
	DryRun        bool
	// Conflicts lists "domain: reason" entries that were skipped.
	Conflicts []string
}

// Migrate performs a one-time, offline import of FakeIP mappings and cursors
// from a cache.db into Redis. The source database is opened read-only and is
// never modified; existing Redis mappings are never overwritten.
func Migrate(ctx context.Context, log logger.Logger, client *Client, cacheDBPath string, dryRun bool) (*MigrateResult, error) {
	db, err := bbolt.Open(cacheDBPath, 0o600, &bbolt.Options{ReadOnly: true})
	if err != nil {
		return nil, E.Cause(err, "open cache.db read-only")
	}
	defer db.Close()

	result := &MigrateResult{DryRun: dryRun}
	err = db.View(func(tx *bbolt.Tx) error {
		addressBucket := tx.Bucket([]byte(migrateBucketAddress))
		if addressBucket == nil {
			return E.New("cache.db has no fakeip data")
		}
		metadataBinary := addressBucket.Get([]byte(migrateKeyMetadata))
		if len(metadataBinary) == 0 {
			return E.New("cache.db has no fakeip metadata")
		}
		var metadata adapter.FakeIPMetadata
		if err := metadata.UnmarshalBinary(metadataBinary); err != nil {
			return E.Cause(err, "decode fakeip metadata")
		}
		for ipv6, p := range map[bool]netip.Prefix{false: metadata.Inet4Range, true: metadata.Inet6Range} {
			if p.IsValid() && !validPool(p, ipv6) {
				return E.New("invalid FakeIP range in cache.db")
			}
		}
		result.Cursor4 = metadata.Inet4Current
		result.Cursor6 = metadata.Inet6Current

		// Restore cursors with SETNX: an existing (live) cursor wins.
		if metadata.Inet4Range.IsValid() && metadata.Inet4Current.IsValid() {
			ns := buildNamespace("{"+client.Prefix()+":"+metadata.Inet4Range.String()+"}", "4", metadata.Inet4Range)
			if err := restoreCursor(ctx, client, ns.cursor, metadata.Inet4Current, dryRun); err != nil {
				return err
			}
		}
		if metadata.Inet6Range.IsValid() && metadata.Inet6Current.IsValid() {
			ns := buildNamespace("{"+client.Prefix()+":"+metadata.Inet6Range.String()+"}", "6", metadata.Inet6Range)
			if err := restoreCursor(ctx, client, ns.cursor, metadata.Inet6Current, dryRun); err != nil {
				return err
			}
		}

		for _, item := range []struct {
			bucketName string
			isIPv6     bool
			count      *int
		}{
			{migrateBucketDomain4, false, &result.Inet4Mappings},
			{migrateBucketDomain6, true, &result.Inet6Mappings},
		} {
			bucket := tx.Bucket([]byte(item.bucketName))
			if bucket == nil {
				continue
			}
			prefix := metadataFor(item.isIPv6, metadata)
			if !validPool(prefix, item.isIPv6) {
				return E.New("missing FakeIP range for ", item.bucketName)
			}
			ns := buildNamespace("{"+client.Prefix()+":"+prefix.String()+"}", familyFor(item.isIPv6), prefix)
			err := bucket.ForEach(func(key, value []byte) error {
				addr, valid := decodeAddr(value)
				if !valid || !prefix.Contains(addr) || addrBytes(addr) < ns.wrap || addrBytes(addr) >= ns.last || len(key) == 0 || string(addressBucket.Get(addr.AsSlice())) != string(key) {
					result.Conflicts = append(result.Conflicts, string(key)+": invalid address or reverse mapping in cache.db")
					return nil
				}
				status, err := migrateMapping(ctx, client, client.Redis(), ns, string(key), addr, dryRun)
				if err != nil {
					return err
				}
				switch status {
				case "ok":
					*item.count++
				case "conflict-domain":
					result.Conflicts = append(result.Conflicts, string(key)+": domain already mapped to a different address")
				case "conflict-address":
					result.Conflicts = append(result.Conflicts, string(key)+": address already owned by a different domain")
				}
				return nil
			})
			if err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	log.Info("fakeip cache.db migration finished (dry_run=", dryRun, ", conflicts=", len(result.Conflicts), ")")
	return result, nil
}

func metadataFor(isIPv6 bool, metadata adapter.FakeIPMetadata) netip.Prefix {
	if isIPv6 {
		return metadata.Inet6Range
	}
	return metadata.Inet4Range
}

func familyFor(isIPv6 bool) string {
	if isIPv6 {
		return "6"
	}
	return "4"
}

func decodeAddr(value []byte) (netip.Addr, bool) {
	switch len(value) {
	case 4:
		addr := netip.AddrFrom4([4]byte(value))
		return addr, addr.IsValid()
	case 16:
		addr := netip.AddrFrom16([16]byte(value)).Unmap()
		return addr, addr.IsValid()
	default:
		return netip.Addr{}, false
	}
}

func restoreCursor(ctx context.Context, client *Client, cursorKey string, cursor netip.Addr, dryRun bool) error {
	if dryRun {
		return nil
	}
	commandCtx, cancel := client.commandContext(ctx)
	defer cancel()
	_, err := client.Redis().SetNX(commandCtx, cursorKey, addrBytes(cursor), 0).Result()
	if err != nil {
		return E.Cause(err, "restore fakeip redis cursor")
	}
	return nil
}

func migrateMapping(ctx context.Context, client *Client, rdb *redis.Client, ns namespace, domain string, addr netip.Addr, dryRun bool) (string, error) {
	commandCtx, cancel := client.commandContext(ctx)
	defer cancel()
	dry := "0"
	if dryRun {
		dry = "1"
	}
	result, err := rdb.Eval(commandCtx, migrateScript,
		[]string{ns.domain, ns.addr},
		domain, addrBytes(addr), dry,
	).Result()
	if err != nil {
		return "", E.Cause(err, "migrate fakeip mapping for ", domain)
	}
	parts, ok := result.([]any)
	if !ok || len(parts) != 1 {
		return "", E.New("unexpected migration response")
	}
	status, _ := parts[0].(string)
	return status, nil
}
