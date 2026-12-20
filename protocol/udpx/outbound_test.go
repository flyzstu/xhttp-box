//go:build with_udpx

package udpx

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestDialQUICNilTLSConfigGuard(t *testing.T) {
	c := &client{}
	_, _, err := c.dialQUIC(context.Background(), udpALPN)
	require.Error(t, err)
	require.Contains(t, err.Error(), "without TLS config")
}

func TestValidateTransport(t *testing.T) {
	for _, valid := range []string{"", "quic", "faketcp"} {
		require.NoError(t, validateTransport(valid), valid)
	}
	for _, invalid := range []string{"FakeTCP", "fake_tcp", "faketcp ", " quic", "tcp", "quic/udp"} {
		err := validateTransport(invalid)
		require.Error(t, err, invalid)
		require.Contains(t, err.Error(), "invalid transport")
	}
}
