//go:build badlinkname && go1.27

package http

import (
	_ "net/http"
	_ "unsafe"
)

// extendedConnectServerAvailable reports whether the stdlib HTTP/2 server
// advertises SETTINGS_ENABLE_CONNECT_PROTOCOL; see the go1.26 file for the
// rationale. go1.27 moves the bundled HTTP/2 implementation to
// net/http/internal/http2, so the linkname target moves with it.
const extendedConnectServerAvailable = true

//go:linkname disableExtendedConnectProtocol net/http/internal/http2.disableExtendedConnectProtocol
var disableExtendedConnectProtocol bool

func init() {
	disableExtendedConnectProtocol = false
}
