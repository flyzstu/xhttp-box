package httpclient

import (
	"net/http"
	"time"

	"github.com/sagernet/sing-box/option"
)

// ConfigureHTTP2Transport returns a stdlib transport speaking HTTP/2 with
// prior knowledge (Protocols{UnencryptedHTTP2} without HTTP/1): the custom
// DialTLSContext returns sing tls.Conn wrappers, which are not
// *crypto/tls.Conn, so the stdlib ALPN upgrade path cannot observe the
// negotiated protocol.
func ConfigureHTTP2Transport(options option.HTTP2Options) (*http.Transport, error) {
	protocols := new(http.Protocols)
	protocols.SetUnencryptedHTTP2(true)
	return &http.Transport{
		Protocols: protocols,
		HTTP2: &http.HTTP2Config{
			MaxReceiveBufferPerStream:     int(options.StreamReceiveWindow.Value()),
			MaxReceiveBufferPerConnection: int(options.ConnectionReceiveWindow.Value()),
			MaxConcurrentStreams:          options.MaxConcurrentStreams,
			SendPingTimeout:               time.Duration(options.KeepAlivePeriod),
			PingTimeout:                   time.Duration(options.IdleTimeout),
		},
	}, nil
}
