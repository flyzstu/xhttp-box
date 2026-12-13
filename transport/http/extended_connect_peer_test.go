package http

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	aTLS "github.com/sagernet/sing-box/common/tls"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

// The server side of extended CONNECT is gated by the stdlib variable
// http2disableExtendedConnectProtocol, which only the badlinkname build can
// clear; the client side sends the ":protocol" pseudo header through the
// stdlib bundled client. These tests run against an individual stdlib HTTP/2
// server with the tunnel handler inside httpHandler, so each one sees the
// real SETTINGS exchange instead of a fallback.

type tunnelHandlerFunc func(ctx context.Context, request TunnelRequest)

func (f tunnelHandlerFunc) NewTunnelRequest(ctx context.Context, request TunnelRequest) {
	f(ctx, request)
}

// newExtendedConnectServer serves the tunnel handlers from an httptest HTTP/2
// (TLS) server; the process decides whether SETTINGS announces extended
// CONNECT.
func newExtendedConnectServer(t *testing.T, tunnels map[string]TunnelHandler) (*httptest.Server, *tls.Config) {
	t.Helper()
	server := NewServer(ServerOptions{
		Logger:  logger.NOP(),
		Tunnels: tunnels,
	})
	testServer := httptest.NewUnstartedServer(&httpHandler{server: server})
	testServer.EnableHTTP2 = true
	testServer.StartTLS()
	t.Cleanup(testServer.Close)
	tlsConfig := &tls.Config{RootCAs: testServer.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs}
	return testServer, tlsConfig
}

func newExtendedConnectClient(t *testing.T, serverURL string, tlsConfig *tls.Config, disableVersionFallback bool) *Client {
	t.Helper()
	parsed, err := url.Parse(serverURL)
	require.NoError(t, err)
	dialer := &testTLSDialer{Dialer: N.SystemDialer, rootCAs: tlsConfig.RootCAs, serverName: parsed.Hostname()}
	client, err := NewClient(ClientOptions{
		Server:                 M.ParseSocksaddr(parsed.Host),
		Dialer:                 dialer,
		HTTP1Dialer:            N.SystemDialer,
		Version:                2,
		DisableVersionFallback: disableVersionFallback,
	})
	require.NoError(t, err)
	t.Cleanup(func() {
		client.Close()
	})
	return client
}

// TestExtendedConnectPeerWithoutSupport checks what the client reports for a
// peer whose SETTINGS does not announce ENABLE_CONNECT_PROTOCOL, which is
// every server built without the badlinkname gate: openTunnel keys its
// fallback on errExtendedConnectUnsupported, so a peer answer that is only
// the stdlib's message has to be classified as that sentinel.
func TestExtendedConnectPeerWithoutSupport(t *testing.T) {
	// The build decides what the peer's SETTINGS says; the same request has
	// to be classified accordingly.
	var tunnels map[string]TunnelHandler
	if !extendedConnectServerAvailable {
		tunnels = map[string]TunnelHandler{
			"connect-udp": tunnelHandlerFunc(func(context.Context, TunnelRequest) {}),
		}
	}
	testServer, tlsConfig := newExtendedConnectServer(t, tunnels)
	transport := &http.Transport{TLSClientConfig: tlsConfig, Protocols: new(http.Protocols)}
	transport.Protocols.SetHTTP2(true)
	clientConn, err := transport.NewClientConn(context.Background(), "https", testServer.Listener.Addr().String())
	require.NoError(t, err)
	t.Cleanup(func() {
		clientConn.Close()
	})
	h2Conn := &http2ClientConn{ClientConn: clientConn}
	request := &http.Request{
		Method: http.MethodConnect,
		URL:    &url.URL{Scheme: "https", Host: "127.0.0.1:1"},
		Host:   "127.0.0.1:1",
		Header: http.Header{":protocol": {"connect-udp"}, "Capsule-Protocol": {"?1"}},
	}
	_, err = h2Conn.roundTrip(request)
	if !extendedConnectServerAvailable {
		require.Error(t, err)
		require.ErrorIs(t, classifyConnectError(err), errExtendedConnectUnsupported)
		return
	}
	// The peer announced the setting but rejected the request itself, which is
	// not a capability answer: openTunnel must not fall back on it.
	require.NoError(t, err)
}

// TestExtendedConnectFallback checks openTunnel's policy around the
// sentinel: a peer that cannot negotiate extended CONNECT produces
// errExtendedConnectUnsupported when fallback is forbidden, and an HTTP/1
// upgrade otherwise. Both cases run against a peer without the setting, which
// is what any server built without the badlinkname gate is.
func TestExtendedConnectFallback(t *testing.T) {
	t.Run("forbidden", func(t *testing.T) {
		testServer, tlsConfig := newExtendedConnectServer(t, nil)
		client := newExtendedConnectClient(t, testServer.URL, tlsConfig, true)
		_, err := client.OpenTunnel(context.Background(), "connect-udp", "/.well-known/masque/udp/127.0.0.1/1/")
		// The client always attempts extended CONNECT now. A plain build has
		// no tunnel in the server, so the answer is the server's 404; the
		// badlinkname build announces the capability, so the same peer ends
		// the connection instead. Either way the tunnel must not be silently
		// downgraded to HTTP/1.
		require.Error(t, err)
		if !extendedConnectServerAvailable {
			require.ErrorIs(t, classifyConnectError(err), errExtendedConnectUnsupported)
		}
	})
	t.Run("http1-upgrade", func(t *testing.T) {
		upgraded := make(chan struct{})
		server := NewServer(ServerOptions{
			Logger: logger.NOP(),
			HTTP1:  true,
			Tunnels: map[string]TunnelHandler{
				"connect-udp": tunnelHandlerFunc(func(ctx context.Context, request TunnelRequest) {
					if request.Request().ProtoMajor != 1 {
						request.Reject(http.StatusBadRequest, nil)
						return
					}
					stream, err := request.Accept()
					if err != nil {
						return
					}
					close(upgraded)
					stream.Close()
				}),
			},
		})
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		t.Cleanup(func() {
			listener.Close()
		})
		go func() {
			for {
				conn, acceptErr := listener.Accept()
				if acceptErr != nil {
					return
				}
				go server.ServeConnection(context.Background(), conn, NewReader(conn), nil, M.Socksaddr{}, nil)
			}
		}()
		client, err := NewClient(ClientOptions{
			Server:      M.ParseSocksaddr(listener.Addr().String()),
			Dialer:      N.SystemDialer,
			HTTP1Dialer: N.SystemDialer,
			Version:     2,
		})
		require.NoError(t, err)
		defer client.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		conn, err := client.OpenTunnel(ctx, "connect-udp", "/.well-known/masque/udp/127.0.0.1/1/")
		require.NoError(t, err)
		conn.Close()
		select {
		case <-upgraded:
		case <-ctx.Done():
			t.Fatal("tunnel was not upgraded over HTTP/1")
		}
	})
}

// TestExtendedConnectRoundTripEcho exercises a real extended CONNECT tunnel:
// the client sends the ":protocol" request, the stdlib server hands it to the
// tunnel handler, and bytes travel both ways.
func TestExtendedConnectRoundTripEcho(t *testing.T) {
	if !extendedConnectServerAvailable {
		t.Skip("the peer server cannot advertise SETTINGS_ENABLE_CONNECT_PROTOCOL without the badlinkname build")
	}
	testServer, tlsConfig := newExtendedConnectServer(t, map[string]TunnelHandler{
		"connect-udp": tunnelHandlerFunc(func(_ context.Context, request TunnelRequest) {
			stream, err := request.Accept()
			if err != nil {
				request.Reject(http.StatusInternalServerError, nil)
				return
			}
			defer stream.Close()
			io.Copy(stream, stream)
		}),
	})
	client := newExtendedConnectClient(t, testServer.URL, tlsConfig, true)
	conn, err := client.OpenTunnel(context.Background(), "connect-udp", "/.well-known/masque/udp/127.0.0.1/1/")
	require.NoError(t, err)
	defer conn.Close()
	payload := []byte("extended connect payload")
	_, err = conn.Write(payload)
	require.NoError(t, err)
	buffer := make([]byte, len(payload))
	_, err = io.ReadFull(conn, buffer)
	require.NoError(t, err)
	require.Equal(t, payload, buffer)
}

// testTLSDialer dials the httptest server over TLS with its own certificate
// pool and advertises h2, the way a sing TLS dialer behaves: the HTTP/2
// client connects to it through the prior-knowledge path.
type testTLSDialer struct {
	N.Dialer
	rootCAs    *x509.CertPool
	serverName string
}

func (d *testTLSDialer) DialTLSContext(ctx context.Context, destination M.Socksaddr) (aTLS.Conn, error) {
	conn, err := N.SystemDialer.DialContext(ctx, N.NetworkTCP, destination)
	if err != nil {
		return nil, err
	}
	tlsConn := tls.Client(conn, &tls.Config{
		ServerName: d.serverName,
		RootCAs:    d.rootCAs,
		NextProtos: []string{"h2"},
	})
	if err = tlsConn.HandshakeContext(ctx); err != nil {
		conn.Close()
		return nil, err
	}
	return tlsConn, nil
}
