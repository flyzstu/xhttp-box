package main

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"strconv"
	"testing"

	"github.com/stretchr/testify/require"
)

// dialForwardH2Upgrades upgrades a TLS HTTP/2 connection with ALPN and speaks
// the cleartext HTTP/2 dialect over it: the client sends the preface and
// :scheme= http, exactly what net/http does for a plain forward request.
func dialForwardH2(t *testing.T, port uint16) *http.ClientConn {
	t.Helper()
	conn, err := tls.Dial("tcp", "127.0.0.1:"+strconv.Itoa(int(port)), &tls.Config{
		ServerName:         "example.org",
		InsecureSkipVerify: true,
		NextProtos:         []string{"h2"},
	})
	require.NoError(t, err)
	require.Equal(t, "h2", conn.ConnectionState().NegotiatedProtocol)
	protocols := new(http.Protocols)
	protocols.SetUnencryptedHTTP2(true)
	transport := &http.Transport{Protocols: protocols}
	borrowed := false
	transport.DialContext = func(context.Context, string, string) (net.Conn, error) {
		if borrowed {
			return nil, net.ErrClosed
		}
		borrowed = true
		return conn, nil
	}
	clientConn, err := transport.NewClientConn(context.Background(), "http", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() {
		clientConn.Close()
	})
	return clientConn
}

func forwardRequest(t *testing.T, target string) *http.Request {
	t.Helper()
	request, err := http.NewRequest(http.MethodGet, target, nil)
	require.NoError(t, err)
	request.Header.Set("User-Agent", "")
	request.Header.Set("Proxy-Authorization", proxyAuthorization)
	return request
}

// TestHTTPForwardHTTP2Target pins the authority the bundled HTTP/2 server
// hands a forward request that arrives over a TLS HTTP/2 connection: the
// cleartext dialect drops URL.Host (:authority moves to Host), so the target
// resolved by the proxy used to depend on request.Host alone.
func TestHTTPForwardHTTP2Target(t *testing.T) {
	_, certPem, keyPem := createSelfSignedCertificate(t, "example.org")
	startTLSHTTPInbound(t, certPem, keyPem, nil, nil)
	origin := newForwardOrigin(t)
	clientConn := dialForwardH2(t, serverPort)

	response, err := clientConn.RoundTrip(forwardRequest(t, origin.url("/hello")))
	require.NoError(t, err)
	body, err := io.ReadAll(response.Body)
	response.Body.Close()
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, response.StatusCode)
	require.Equal(t, "hello", string(body))
	require.Equal(t, origin.host(), response.Header.Get("X-Host"))
	require.Equal(t, int32(1), origin.connections.Load())

	// HTTPS targets require CONNECT. Losing TLS state would forward this
	// request as cleartext to the same origin.
	response, err = clientConn.RoundTrip(forwardRequest(t, "https://"+origin.host()+"/"))
	require.NoError(t, err)
	response.Body.Close()
	require.Equal(t, http.StatusBadRequest, response.StatusCode)
	require.Equal(t, int32(1), origin.connections.Load())
}
