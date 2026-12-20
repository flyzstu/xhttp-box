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
