package http

import (
	"testing"

	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

func TestHTTPOutboundTCPOnly(t *testing.T) {
	opts := option.HTTPOutboundOptions{}
	opts.Server = "127.0.0.1"
	opts.ServerPort = 8080
	out, err := NewOutbound(t.Context(), nil, log.NewNOPFactory().Logger(), "proxy", opts)
	require.NoError(t, err)
	defer out.(*Outbound).client.Close()
	require.Equal(t, []string{N.NetworkTCP}, out.Network())
	_, err = out.DialContext(t.Context(), N.NetworkUDP, M.Socksaddr{})
	require.ErrorIs(t, err, N.ErrUnknownNetwork)
	_, err = out.ListenPacket(t.Context(), M.Socksaddr{})
	require.ErrorIs(t, err, N.ErrUnknownNetwork)
}
