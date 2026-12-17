//go:build linux && with_kcp_over_tcp

package kcpovertcp

import (
	"context"
	stdjson "encoding/json"
	"testing"

	"github.com/stretchr/testify/require"
)

// DescribeSchema must produce distinct client and server variants with accurate
// required fields, mode enum, and role isolation.
func TestDescribeOptionsCoversBothRoles(t *testing.T) {
	node, err := DescribeOptions(context.Background())
	require.NoError(t, err)
	require.Len(t, node.OneOf, 2)

	decodeProps := func(idx int) map[string]any {
		encoded, marshalErr := node.OneOf[idx].Properties.MarshalJSON()
		require.NoError(t, marshalErr)
		var fields map[string]any
		require.NoError(t, stdjson.Unmarshal(encoded, &fields))
		return fields
	}

	clientFields := decodeProps(0)
	for _, name := range []string{
		"psk", "interface", "local_ip", "gateway_mac", "server_name", "mode", "mtu", "window",
		"data_shards", "parity_shards", "server", "server_port", "conn_num", "type", "tag",
	} {
		require.Contains(t, clientFields, name, "client schema missing %q", name)
	}
	require.NotContains(t, clientFields, "listen")
	require.NotContains(t, clientFields, "listen_port")
	require.ElementsMatch(t, []string{"type", "psk", "server_name", "server", "server_port"}, node.OneOf[0].Required)
	modeNode, _ := node.OneOf[0].Properties.Get("mode")
	require.Equal(t, []any{"normal", "fast", "fast2", "fast3"}, modeNode.Enum)

	serverFields := decodeProps(1)
	for _, name := range []string{
		"psk", "interface", "local_ip", "server_name", "mode", "mtu", "window",
		"data_shards", "parity_shards", "listen", "listen_port", "type", "tag",
	} {
		require.Contains(t, serverFields, name, "server schema missing %q", name)
	}
	require.NotContains(t, serverFields, "server")
	require.NotContains(t, serverFields, "server_port")
	require.NotContains(t, serverFields, "conn_num")
	require.NotContains(t, serverFields, "gateway_mac")
	require.ElementsMatch(t, []string{"type", "psk", "server_name", "listen", "listen_port"}, node.OneOf[1].Required)
	serverModeNode, _ := node.OneOf[1].Properties.Get("mode")
	require.Equal(t, []any{"normal", "fast", "fast2", "fast3"}, serverModeNode.Enum)
}
