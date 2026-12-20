package option

import (
	"testing"

	"github.com/sagernet/sing/common/json/badoption"

	"github.com/stretchr/testify/require"
)

func TestCheckFakeIPRedis(t *testing.T) {
	require.NoError(t, checkFakeIPRedis(nil))
	require.NoError(t, checkFakeIPRedis(&FakeIPRedisOptions{}))
	require.NoError(t, checkFakeIPRedis(&FakeIPRedisOptions{
		Enabled: true, Address: "127.0.0.1:6379",
	}))
	require.NoError(t, checkFakeIPRedis(&FakeIPRedisOptions{
		Enabled: true, Address: "[::1]:6379", DB: 1,
		Prefix: "foo", Timeout: badoption.Duration(1_000_000_000),
	}))

	bad := []FakeIPRedisOptions{
		{Enabled: true},
		{Enabled: true, Address: "127.0.0.1"},
		{Enabled: true, Address: "127.0.0.1:0"},
		{Enabled: true, Address: "127.0.0.1:70000"},
		{Enabled: true, Address: ":6379"},
		{Enabled: true, Address: "127.0.0.1:6379", DB: -1},
		{Enabled: true, Address: "127.0.0.1:6379", Timeout: -1},
		{Enabled: true, Address: "127.0.0.1:6379", Prefix: "a{b}"},
	}
	for i := range bad {
		require.Error(t, checkFakeIPRedis(&bad[i]), "case %d should fail", i)
	}
}
