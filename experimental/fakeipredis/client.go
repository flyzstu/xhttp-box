// Package fakeipredis implements an experimental Redis-backed FakeIP store.
//
// It is intentionally isolated from the default bbolt/in-memory path: when the
// feature is not enabled no client is created and the original Store behaviour
// is unchanged.
package fakeipredis

import (
	"context"
	"net"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/option"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"

	"github.com/redis/go-redis/v9"
)

const (
	defaultPrefix         = "xhttp-box:fakeip"
	defaultTimeout        = 3 * time.Second
	defaultConnectTimeout = 3 * time.Second
)

// Client owns the shared Redis connection. It is created once per box and
// registered in the context so every fakeip DNS transport can derive a store
// from it. It is a lifecycle service so the connection is closed on shutdown.
type Client struct {
	rdb            *redis.Client
	logger         logger.Logger
	options        option.FakeIPRedisOptions
	prefix         string
	timeout        time.Duration
	connectTimeout time.Duration
}

var _ adapter.LifecycleService = (*Client)(nil)

// NewClient validates the (already option-checked) settings and constructs the
// client. It performs no network I/O; the connection is checked in Start.
func NewClient(ctx context.Context, log logger.Logger, options option.FakeIPRedisOptions) (*Client, error) {
	if options.Address == "" {
		return nil, E.New("missing experimental.fakeip_redis.address")
	}
	prefix := options.Prefix
	if prefix == "" {
		prefix = defaultPrefix
	}
	timeout := time.Duration(options.Timeout)
	if timeout <= 0 {
		timeout = defaultTimeout
	}
	// The dialer is a plain OS TCP dial. It must NOT be the box's routed
	// dialer: routing a Redis connection through the TUN would create a loop
	// when the address falls inside a fake-ip range. Operators must make the
	// Redis address reachable outside the TUN (see the docs).
	dialer := &net.Dialer{
		Timeout:   defaultConnectTimeout,
		KeepAlive: 30 * time.Second,
	}
	rdb := redis.NewClient(&redis.Options{
		Addr:                  options.Address,
		DB:                    options.DB,
		Username:              options.Username,
		Password:              options.Password,
		DialTimeout:           defaultConnectTimeout,
		ReadTimeout:           timeout,
		WriteTimeout:          timeout,
		ContextTimeoutEnabled: true,
		Dialer: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return dialer.DialContext(ctx, network, addr)
		},
	})
	return &Client{
		rdb:            rdb,
		logger:         log,
		options:        options,
		prefix:         prefix,
		timeout:        timeout,
		connectTimeout: defaultConnectTimeout,
	}, nil
}

func (c *Client) Name() string {
	return "fakeip-redis"
}

func (c *Client) Dependencies() []string {
	return nil
}

// Start verifies connectivity at the initialize stage, before any fakeip
// transport starts. Credentials are never logged.
func (c *Client) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	if stage != adapter.StartStateInitialize {
		return nil
	}
	scope.Add(c.Close)
	pingCtx, cancel := context.WithTimeout(context.Background(), c.timeout)
	defer cancel()
	if err := c.rdb.Ping(pingCtx).Err(); err != nil {
		return E.Cause(err, "connect to fakeip redis at ", c.options.Address)
	}
	if c.options.LocalCache {
		// A local cache cannot be invalidated safely across instances without
		// an authoritative round-trip, so it is deliberately not used.
		c.logger.Warn("experimental.fakeip_redis.local_cache is disabled: FakeIP mappings are always read from Redis to prevent cross-instance staleness")
	}
	c.logger.Info("fakeip redis connected at ", c.options.Address)
	return nil
}

func (c *Client) Close() error {
	return c.rdb.Close()
}

// Ping is used by the offline migration command to verify connectivity
// without going through the box lifecycle.
func (c *Client) Ping(ctx context.Context) error {
	pingCtx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	return c.rdb.Ping(pingCtx).Err()
}

// Redis exposes the underlying client to the store and migration code.
func (c *Client) Redis() *redis.Client {
	return c.rdb
}

// Timeout returns the configured operation timeout.
func (c *Client) Timeout() time.Duration {
	return c.timeout
}

// Prefix returns the (defaulted) key namespace prefix.
func (c *Client) Prefix() string {
	return c.prefix
}

// Options returns a copy of the options without logging material.
func (c *Client) Options() option.FakeIPRedisOptions {
	return c.options
}

// commandContext returns a context with the configured operation timeout.
func (c *Client) commandContext(parent context.Context) (context.Context, context.CancelFunc) {
	if parent == nil {
		parent = context.Background()
	}
	return context.WithTimeout(parent, c.timeout)
}
