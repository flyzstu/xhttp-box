package http

import (
	"context"
	"net"
	"net/http"
)

type http2ClientConn struct {
	*http.ClientConn
}

// newHTTP2ClientConn upgrades an already-dialed TLS conn (from a sing
// tlsDialer, possibly a uTLS/reality wrapper) to HTTP/2 using the transport's
// bundled implementation. NewClientConn dials its own connection, so use
// scheme "http" with Protocols{UnencryptedHTTP2}: dialConn then hands the
// freshly dialed conn to the bundled HTTP/2 code with prior knowledge. The
// transport's DialContext supplies our conn; later dials fail because this
// transport is only used to borrow connections, and is copied because the
// dialer it has to carry belongs to this connection alone: mutating the
// shared transport would route every later dial through a stale connection.
func newHTTP2ClientConn(transport *http.Transport, conn net.Conn) (*http2ClientConn, error) {
	transport = transport.Clone()
	borrowed := false
	transport.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if !borrowed {
			borrowed = true
			return conn, nil
		}
		return nil, net.ErrClosed
	}
	clientConn, err := transport.NewClientConn(context.Background(), "http", dummyH2Address)
	if err != nil {
		return nil, err
	}
	return &http2ClientConn{ClientConn: clientConn}, nil
}

func (c *http2ClientConn) isClosed() bool {
	return c.ClientConn.Err() != nil
}

func (c *http2ClientConn) reserveNewRequest() bool {
	return c.ClientConn.Reserve() == nil
}

func (c *http2ClientConn) roundTrip(request *http.Request) (*http.Response, error) {
	if extendedConnectBypass && request.Header.Get(":protocol") != "" {
		return c.roundTripExtendedConnect(request)
	}
	return c.ClientConn.RoundTrip(request)
}
