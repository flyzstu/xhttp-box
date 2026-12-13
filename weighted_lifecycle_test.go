package box_test

import (
	"testing"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json"

	"github.com/stretchr/testify/require"
)

func TestWeightedLifecycle(t *testing.T) {
	ctx := include.Context(t.Context())
	var opts option.Options
	require.NoError(t, json.UnmarshalContext(ctx, []byte(`{"outbounds":[{"type":"direct","tag":"direct"},{"type":"weighted","tag":"group","outbounds":[{"tag":"direct","weight":1}]}]}`), &opts))
	instance, err := box.New(box.Options{Options: opts, Context: ctx})
	require.NoError(t, err)
	require.NoError(t, instance.Start())
	defer instance.Close()
	group, ok := instance.Outbound().Outbound("group")
	require.True(t, ok)
	member := group.(adapter.OutboundGroup).Selected("tcp")
	require.NotNil(t, member)
	require.Equal(t, "direct", member.Tag())
}
