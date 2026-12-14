package httpclient

import (
	"testing"

	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/byteformats"

	"github.com/stretchr/testify/require"
)

func mustMemoryBytes(t *testing.T, raw string) *byteformats.MemoryBytes {
	t.Helper()
	var value byteformats.MemoryBytes
	require.NoError(t, value.UnmarshalJSON([]byte(raw)))
	return &value
}

func TestResolveHTTP2ReceiveWindows(t *testing.T) {
	streamWin, connWin := ResolveHTTP2ReceiveWindows(option.HTTP2Options{})
	require.Equal(t, DefaultHTTP2StreamReceiveWindow, streamWin)
	require.Equal(t, DefaultHTTP2ConnectionReceiveWindow, connWin)

	streamWin, connWin = ResolveHTTP2ReceiveWindows(option.HTTP2Options{
		StreamReceiveWindow:     mustMemoryBytes(t, `"8MB"`),
		ConnectionReceiveWindow: mustMemoryBytes(t, `"32MB"`),
	})
	require.Equal(t, 8<<20, streamWin)
	require.Equal(t, 32<<20, connWin)

	streamWin, connWin = ResolveHTTP2ReceiveWindows(option.HTTP2Options{
		StreamReceiveWindow: mustMemoryBytes(t, `"24MB"`),
	})
	require.Equal(t, 24<<20, streamWin)
	require.Equal(t, 24<<20, connWin)
}

func TestHTTP2ClientReceiveWindows(t *testing.T) {
	transport, err := ConfigureHTTP2Transport(option.HTTP2Options{})
	require.NoError(t, err)
	require.Zero(t, transport.HTTP2.MaxReceiveBufferPerStream)
	require.Zero(t, transport.HTTP2.MaxReceiveBufferPerConnection)
	opts := option.HTTP2Options{StreamReceiveWindow: mustMemoryBytes(t, `"8MB"`), ConnectionReceiveWindow: mustMemoryBytes(t, `"2MB"`)}
	transport, err = ConfigureHTTP2Transport(opts)
	require.NoError(t, err)
	require.Equal(t, 8<<20, transport.HTTP2.MaxReceiveBufferPerStream)
	require.Equal(t, 2<<20, transport.HTTP2.MaxReceiveBufferPerConnection)
	_, conn := ResolveHTTP2ReceiveWindows(opts)
	require.Equal(t, 8<<20, conn)
}
