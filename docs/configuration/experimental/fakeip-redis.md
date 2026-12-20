# FakeIP Redis Store

!!! warning "Experimental"

    This is an opt-in experimental feature. It is disabled by default; when it
    is not enabled the original bbolt/in-memory FakeIP store is used unchanged.

A Redis-backed `FakeIPStore` keeps FakeIP mappings and the allocation cursor in
Redis so that several instances can share one allocation pool. Allocation is
performed by a single Redis Lua script: it deduplicates domains, advances the
cursor, updates the forward and reverse mappings, and retires the previous
owner of a reused address atomically.

### Relation to `cache_file.store_fakeip`

`experimental.fakeip_redis` takes precedence over
`experimental.cache_file.store_fakeip`:

- When `fakeip_redis.enabled` is `true`, FakeIP mappings and cursors are read
  from and written to Redis. `cache_file.store_fakeip` is ignored and a warning
  is logged if both are set.
- The cache file is still created when `cache_file.enabled` is `true`, and its
  unrelated features (DNS cache, group state, clash mode, ...) keep working.
  Its `fakeip_*` buckets are not touched.
- When `fakeip_redis.enabled` is `false`, nothing is imported from this
  section and the previous bbolt/in-memory behavior is unchanged.

### Structure

```json
{
  "enabled": false,
  "address": "127.0.0.1:6379",
  "db": 0,
  "prefix": "xhttp-box:fakeip",
  "username": "",
  "password": "",
  "timeout": "3s",
  "local_cache": false
}
```

### Fields

#### enabled

Enable the Redis-backed FakeIP store. Defaults to `false`.

#### address

Redis address in `host:port` form. Required when enabled.

Use an address that is reachable directly and is **not** routed through the
TUN interface: a Redis connection captured by the TUN would create a feedback
loop. The client uses a plain TCP dialer (never the routed/proxied dialer), but
the operating system still applies its routing table, so exclude the Redis
address from the TUN routes (or use loopback / a dedicated interface).

#### db

Redis logical database number. Defaults to `0`.

#### prefix

Namespace prefix for all Redis keys. Defaults to `xhttp-box:fakeip`.

Keys look like `{<prefix>:<range>}:d4`, `:a4`, `:c4` (and `:d6`, `:a6`, `:c6`
for IPv6), where `<range>` is the FakeIP CIDR. The prefix isolates
deployments and the CIDR isolates address ranges; instances that must share a
pool need the same prefix, DB and range. `{` and `}` are rejected because they
are Redis Cluster hash-tag delimiters.

#### username / password

Optional Redis ACL username and password. They are used only for
authentication and are never written to logs.

#### timeout

Per-operation timeout. Defaults to `3s`. Zero also selects the default.

#### local_cache

Accepted for forward compatibility but **disabled**. FakeIP mappings change
when the cursor wraps, and another instance can perform that wrap at any time;
a local cache could therefore serve a stale domain/address pair. The only way
to invalidate it safely would be an authoritative Redis round-trip on every
lookup, which negates the point of a cache, so mappings are always read from
Redis and a warning is logged when this option is set.

### Redis server requirements

- Enable AOF (`appendonly yes`) and use a durable `appendfsync` policy. The
  allocation cursor and mappings are authoritative state; losing them can
  reissue an address that is still in use.
- Set `maxmemory-policy noeviction`. Mappings are written **without a TTL** and
  must never be evicted. Do not apply `EXPIRE` to the keys in this namespace.
- Back up the Redis dataset as part of your normal backup routine.

### One-time migration from `cache.db`

Use the offline migration command while the box (and ideally the Redis
consumers) are stopped:

```sh
xhttp-box tools fakeip-redis-migrate \
  --cache-db /var/lib/xhttp-box/cache.db \
  --dry-run
```

The command reads `experimental.fakeip_redis` from the configuration for the
Redis connection and credentials. `--cache-db` overrides
`experimental.cache_file.path` (otherwise `cache.db` is used).

Behavior:

- The source cache.db is opened **read-only** and is never modified.
- Existing forward and reverse mappings are imported; mappings already present
  in Redis with the same value are skipped. A domain pointing to a different
  address, or an address owned by another domain, is reported as a conflict and
  skipped rather than overwritten.
- The IPv4/IPv6 cursors are restored with `SETNX`, so a live Redis cursor is
  never overwritten.
- `--dry-run` performs the same checks without writing anything.

Validate the result before removing the old data:

1. Run with `--dry-run` and confirm `conflicts: 0`.
2. Run without `--dry-run`, then start the box and verify that previously
   cached domains resolve and a new domain gets the next address after the
   reported cursor.
3. Keep the original cache.db (and a Redis `BGSAVE`/AOF copy) until the
   deployment is confirmed healthy.

Rollback: stop the box, disable `experimental.fakeip_redis` (and re-enable
`cache_file.store_fakeip` if it was used before), then restore the original
cache.db. The Redis keys are only a copy of the mappings; leaving them in
place is harmless. To undo the import itself, delete only this namespace's
keys (`{<prefix>:<range>}:d4`, `:a4`, `:c4` and the `6` variants) — never
flush the whole database.
