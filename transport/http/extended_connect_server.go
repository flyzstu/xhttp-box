package http

// extendedConnectServerAvailable reports whether this build can make the
// stdlib HTTP/2 server advertise SETTINGS_ENABLE_CONNECT_PROTOCOL (RFC 8441).
// The stdlib default (golang/go#71128) keeps it off unless
// GODEBUG=http2xconnect=1 is set at process start; only the badlinkname build
// clears the gate (see extended_connect_badlinkname_go126.go).
//
// It says nothing about the client: the stdlib bundled client always sends
// the ":protocol" pseudo header (see roundTripExtendedConnect), and whether a
// peer accepts it is the peer's first SETTINGS frame, read by RoundTrip and
// classified by classifyConnectError. openTunnel must not consult this
// constant to decide whether it may attempt extended CONNECT.
