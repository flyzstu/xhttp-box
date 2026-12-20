package option

import (
	"net"
	"strconv"
	"strings"

	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/json/badoption"
)

type ExperimentalOptions struct {
	CacheFile   *CacheFileOptions   `json:"cache_file,omitempty"`
	FakeIPRedis *FakeIPRedisOptions `json:"fakeip_redis,omitempty"`
	ClashAPI    *ClashAPIOptions    `json:"clash_api,omitempty"`
	V2RayAPI    *V2RayAPIOptions    `json:"v2ray_api,omitempty"`
	Debug       *DebugOptions       `json:"debug,omitempty"`
}

// FakeIPRedisOptions configures the experimental Redis-backed FakeIP store.
//
// When enabled it takes precedence over experimental.cache_file.store_fakeip:
// FakeIP mappings and cursors are kept in Redis so that multiple instances can
// share one allocation pool. The cache file is still used for its unrelated
// features (DNS cache, RDRC, group state, ...) when cache_file is enabled.
// When disabled (the default) the original bbolt/in-memory FakeIPStore is used.
type FakeIPRedisOptions struct {
	Enabled  bool               `json:"enabled,omitempty"`
	Address  string             `json:"address,omitempty"`
	DB       int                `json:"db,omitempty"`
	Prefix   string             `json:"prefix,omitempty"`
	Username string             `json:"username,omitempty"`
	Password string             `json:"password,omitempty"`
	Timeout  badoption.Duration `json:"timeout,omitempty"`
	// LocalCache is accepted for forward compatibility but is intentionally
	// disabled, see docs/configuration/experimental/fakeip-redis.md.
	LocalCache bool `json:"local_cache,omitempty"`
}

type CacheFileOptions struct {
	Enabled     bool               `json:"enabled,omitempty"`
	Path        string             `json:"path,omitempty"`
	CacheID     string             `json:"cache_id,omitempty"`
	StoreFakeIP bool               `json:"store_fakeip,omitempty"`
	StoreRDRC   bool               `json:"store_rdrc,omitempty" schema:"omit"`
	RDRCTimeout badoption.Duration `json:"rdrc_timeout,omitempty"`
	StoreDNS    bool               `json:"store_dns,omitempty"`
}

type ClashAPIOptions struct {
	ExternalController               string                     `json:"external_controller,omitempty"`
	ExternalUI                       string                     `json:"external_ui,omitempty"`
	ExternalUIDownloadURL            string                     `json:"external_ui_download_url,omitempty"`
	ExternalUIDownloadDetour         string                     `json:"external_ui_download_detour,omitempty" reference:"outbound"`
	Secret                           string                     `json:"secret,omitempty"`
	DefaultMode                      string                     `json:"default_mode,omitempty"`
	AccessControlAllowOrigin         badoption.Listable[string] `json:"access_control_allow_origin,omitempty"`
	AccessControlAllowPrivateNetwork bool                       `json:"access_control_allow_private_network,omitempty"`

	// Deprecated: migrated to global cache file
	CacheFile string `json:"cache_file,omitempty" schema:"omit"`
	// Deprecated: migrated to global cache file
	CacheID string `json:"cache_id,omitempty" schema:"omit"`
	// Deprecated: migrated to global cache file
	StoreMode bool `json:"store_mode,omitempty" schema:"omit"`
	// Deprecated: migrated to global cache file
	StoreSelected bool `json:"store_selected,omitempty" schema:"omit"`
	// Deprecated: migrated to global cache file
	StoreFakeIP bool `json:"store_fakeip,omitempty" schema:"omit"`
}

type V2RayAPIOptions struct {
	Listen string                    `json:"listen,omitempty"`
	Stats  *V2RayStatsServiceOptions `json:"stats,omitempty"`
}

type V2RayStatsServiceOptions struct {
	Enabled   bool     `json:"enabled,omitempty"`
	Inbounds  []string `json:"inbounds,omitempty"`
	Outbounds []string `json:"outbounds,omitempty"`
	Users     []string `json:"users,omitempty"`
}

// checkFakeIPRedis validates the optional Redis FakeIP configuration. It is a
// no-op when the feature is not enabled so the default bbolt/in-memory path is
// never affected.
func checkFakeIPRedis(options *FakeIPRedisOptions) error {
	if options == nil || !options.Enabled {
		return nil
	}
	if options.Address == "" {
		return E.New("experimental.fakeip_redis.address is required when enabled")
	}
	host, portText, err := net.SplitHostPort(options.Address)
	if err != nil {
		return E.Cause(err, "experimental.fakeip_redis.address must be host:port")
	}
	if host == "" {
		return E.New("experimental.fakeip_redis.address must contain a host")
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 {
		return E.New("experimental.fakeip_redis.address has invalid port: ", portText)
	}
	if options.DB < 0 {
		return E.New("experimental.fakeip_redis.db must be non-negative")
	}
	if options.Timeout < 0 {
		return E.New("experimental.fakeip_redis.timeout must be non-negative")
	}
	if len(options.Prefix) > 128 {
		return E.New("experimental.fakeip_redis.prefix is too long")
	}
	// '{' and '}' are Redis Cluster hash-tag delimiters. Rejecting them keeps
	// all keys of one FakeIP namespace in a single cluster slot.
	if strings.ContainsAny(options.Prefix, "{}") {
		return E.New("experimental.fakeip_redis.prefix must not contain '{' or '}'")
	}
	for _, r := range options.Prefix {
		if r < 0x20 || r == 0x7f {
			return E.New("experimental.fakeip_redis.prefix contains control characters")
		}
	}
	return nil
}
