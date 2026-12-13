//go:build !badlinkname

package http

// extendedConnectServerAvailable reports whether the stdlib HTTP/2 server
// advertises SETTINGS_ENABLE_CONNECT_PROTOCOL; without the badlinkname build
// flag the stdlib variable is out of reach, so the server side is probed at
// runtime by errExtendedConnectUnsupported from openTunnelHTTP2 instead.
const extendedConnectServerAvailable = false
