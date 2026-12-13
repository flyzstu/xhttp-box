//go:build badlinkname && !go1.27

package http

import (
	_ "net/http"
	_ "unsafe"
)

// extendedConnectServerAvailable reports whether the stdlib HTTP/2 server
// advertises SETTINGS_ENABLE_CONNECT_PROTOCOL (RFC 8441). The stdlib default
// (golang/go#71128) keeps it off unless GODEBUG=http2xconnect=1 is set at
// process start; the upstream x/net/http2 server always advertised it. The
// badlinkname build restores parity via a linkname pull.
const extendedConnectServerAvailable = true

//go:linkname disableExtendedConnectProtocol net/http.http2disableExtendedConnectProtocol
var disableExtendedConnectProtocol bool

func init() {
	disableExtendedConnectProtocol = false
}
