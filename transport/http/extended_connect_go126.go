//go:build !go1.27

package http

import (
	"net/http"
	"unsafe"
)

// extendedConnectBypass reports whether extended CONNECT (RFC 8441) requests
// can bypass the stdlib ClientConn header validation on this toolchain.
const extendedConnectBypass = true

// clientConnMirror matches the method set (names AND signatures) of the
// stdlib's unexported net/http.genericClientConn interface, so a
// (*http.ClientConn) can be reinterpreted as it and receive the request
// without the exported method's header validation. Method order here does not
// matter: a type's itab is keyed by the target interface type, and an
// assertion between interfaces with identical method sets returns the stored
// itab unchanged.
type clientConnMirror interface {
	Available() int
	Close() error
	Err() error
	InFlight() int
	Release()
	Reserve() error
	RoundTrip(*http.Request) (*http.Response, error)
}

// roundTripExtendedConnect sends an extended CONNECT request carrying the
// ":protocol" pseudo header. The stdlib (*http.ClientConn).RoundTrip rejects
// the pseudo header (net/http validateHeaders lacks the ":protocol" exemption
// granted in httpcommon.EncodeHeaders), but the concrete implementation
// behind the ClientConn's internal genericClientConn interface field accepts
// it. Recover that interface value and dispatch RoundTrip directly.
func (c *http2ClientConn) roundTripExtendedConnect(request *http.Request) (*http.Response, error) {
	// (*http.ClientConn)'s first field cc holds the genericClientConn
	// interface value (itab + data words), so addressing the ClientConn as a
	// mirror interface reads exactly that value.
	mirror := *(*clientConnMirror)(unsafe.Pointer(c.ClientConn))
	if mirror == nil {
		return c.ClientConn.RoundTrip(request)
	}
	return mirror.RoundTrip(request)
}
