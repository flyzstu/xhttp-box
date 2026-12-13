package http

// extendedConnectAvailable reports whether the runtime can support
// extended CONNECT (RFC 8441) end to end. The client side is always
// available: the stdlib bundled HTTP/2 implementation sends the
// ":protocol" pseudo header when the CONNECT request carries it, and
// transport/http bypasses ClientConn header validation for it (see
// roundTripExtendedConnect). The server side is gated by the stdlib
// http2disableExtendedConnectProtocol default, which only the badlinkname
// build re-enables (see extended_connect_badlinkname.go).
const extendedConnectAvailable = extendedConnectServerAvailable
