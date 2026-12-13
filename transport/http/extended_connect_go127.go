//go:build go1.27

package http

import (
	"net/http"
	"unsafe"
)

// extendedConnectBypass reports whether extended CONNECT (RFC 8441) requests
// can bypass the stdlib ClientConn header validation on this toolchain.
const extendedConnectBypass = true

// clientConnMirror matches the method set (names AND signatures) of the
// stdlib's unexported net/http.genericClientConn interface; see the go1.26
// file for the ordering rationale.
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
// ":protocol" pseudo header, bypassing the stdlib ClientConn header
// validation that rejects the pseudo header; see the go1.26 file for details.
func (c *http2ClientConn) roundTripExtendedConnect(request *http.Request) (*http.Response, error) {
	words := (*[2]unsafe.Pointer)(unsafe.Pointer(c.ClientConn))
	mirror := *(*clientConnMirror)(unsafe.Pointer(words))
	if mirror == nil {
		return c.ClientConn.RoundTrip(request)
	}
	return mirror.RoundTrip(request)
}
