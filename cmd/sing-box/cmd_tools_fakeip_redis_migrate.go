package main

import (
	"context"
	"fmt"

	"github.com/sagernet/sing-box/experimental/fakeipredis"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"

	"github.com/spf13/cobra"
)

var (
	commandToolsFakeIPRedisMigrateCacheDB string
	commandToolsFakeIPRedisMigrateDryRun  bool
)

var commandToolsFakeIPRedisMigrate = &cobra.Command{
	Use:   "fakeip-redis-migrate",
	Short: "One-time offline migration of cache.db FakeIP mappings to Redis",
	Long: "Imports FakeIP mappings and cursors from an offline cache.db into the Redis " +
		"configured in experimental.fakeip_redis. The source database is opened " +
		"read-only and never modified; existing Redis mappings are never overwritten.",
	RunE: func(cmd *cobra.Command, args []string) error {
		return runFakeIPRedisMigrate(cmd.Context())
	},
	Args: cobra.NoArgs,
}

func init() {
	flags := commandToolsFakeIPRedisMigrate.Flags()
	flags.StringVar(&commandToolsFakeIPRedisMigrateCacheDB, "cache-db", "", "cache.db path (default: experimental.cache_file.path or cache.db)")
	flags.BoolVar(&commandToolsFakeIPRedisMigrateDryRun, "dry-run", false, "inspect and report conflicts without writing to Redis")
	commandTools.AddCommand(commandToolsFakeIPRedisMigrate)
}

func runFakeIPRedisMigrate(parent context.Context) error {
	options, err := readConfigAndMerge()
	if err != nil {
		return err
	}
	if options.Experimental == nil || options.Experimental.FakeIPRedis == nil || !options.Experimental.FakeIPRedis.Enabled {
		return E.New("experimental.fakeip_redis must be enabled in the config to migrate")
	}
	redisOptions := options.Experimental.FakeIPRedis
	cacheDBPath := commandToolsFakeIPRedisMigrateCacheDB
	if cacheDBPath == "" {
		if options.Experimental.CacheFile != nil && options.Experimental.CacheFile.Path != "" {
			cacheDBPath = options.Experimental.CacheFile.Path
		} else {
			cacheDBPath = "cache.db"
		}
	}
	log := logger.NOP()
	client, err := fakeipredis.NewClient(context.Background(), log, *redisOptions)
	if err != nil {
		return err
	}
	defer client.Close()
	ctx := parent
	if ctx == nil {
		ctx = context.Background()
	}
	if err := client.Ping(ctx); err != nil {
		return E.Cause(err, "connect to fakeip redis")
	}
	result, err := fakeipredis.Migrate(ctx, log, client, cacheDBPath, commandToolsFakeIPRedisMigrateDryRun)
	if err != nil {
		return err
	}
	fmt.Printf("cache.db: %s\n", cacheDBPath)
	fmt.Printf("dry_run: %t\n", result.DryRun)
	fmt.Printf("ipv4 mappings: %d\n", result.Inet4Mappings)
	fmt.Printf("ipv6 mappings: %d\n", result.Inet6Mappings)
	fmt.Printf("ipv4 cursor: %s\n", result.Cursor4)
	fmt.Printf("ipv6 cursor: %s\n", result.Cursor6)
	fmt.Printf("conflicts: %d\n", len(result.Conflicts))
	for _, conflict := range result.Conflicts {
		fmt.Printf("  - %s\n", conflict)
	}
	return nil
}
