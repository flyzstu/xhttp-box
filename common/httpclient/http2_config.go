package httpclient

import (
	"math"
	"net/http"
	"time"

	"github.com/sagernet/sing-box/option"
)

const (
	// DefaultHTTP2StreamReceiveWindow and DefaultHTTP2ConnectionReceiveWindow
	// raise the HTTP/2 server's receive windows so high-RTT proxy tunnels
	// are not throttled by per-stream flow control.
	DefaultHTTP2StreamReceiveWindow     = 4 << 20
	DefaultHTTP2ConnectionReceiveWindow = 16 << 20
)

func ResolveHTTP2ReceiveWindows(options option.HTTP2Options) (streamWindow int, connWindow int) {
	streamWindow = int(min(options.StreamReceiveWindow.Value(), math.MaxInt32))
	if streamWindow <= 0 {
		streamWindow = DefaultHTTP2StreamReceiveWindow
	}
	connWindow = int(min(options.ConnectionReceiveWindow.Value(), math.MaxInt32))
	if connWindow <= 0 {
		connWindow = max(DefaultHTTP2ConnectionReceiveWindow, streamWindow)
	}
	return streamWindow, max(streamWindow, connWindow)
}

// ConfigureHTTP2Transport returns a stdlib transport speaking HTTP/2 with
// prior knowledge (Protocols{UnencryptedHTTP2} without HTTP/1): the custom
// DialTLSContext returns sing tls.Conn wrappers, which are not
// *crypto/tls.Conn, so the stdlib ALPN upgrade path cannot observe the
// negotiated protocol.
func ConfigureHTTP2Transport(options option.HTTP2Options) (*http.Transport, error) {
	protocols := new(http.Protocols)
	protocols.SetUnencryptedHTTP2(true)
	// Zero preserves the standard library's client defaults.
	streamWindow := int(min(options.StreamReceiveWindow.Value(), math.MaxInt32))
	connWindow := int(min(options.ConnectionReceiveWindow.Value(), math.MaxInt32))
	return &http.Transport{
		Protocols: protocols,
		HTTP2: &http.HTTP2Config{
			MaxReceiveBufferPerStream:     streamWindow,
			MaxReceiveBufferPerConnection: connWindow,
			MaxConcurrentStreams:          options.MaxConcurrentStreams,
			SendPingTimeout:               time.Duration(options.KeepAlivePeriod),
			PingTimeout:                   time.Duration(options.IdleTimeout),
		},
	}, nil
}
