package http

import (
	std_bufio "bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

// forwardRecorder records the first request of every connection and closes
// the connection behind the server's back once read, which ends the server
// side of a plaintext HTTP/1 forward request.
type forwardRecorder struct {
	requests chan *http.Request
}

func (r *forwardRecorder) NewConnectionEx(ctx context.Context, conn net.Conn, source M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	request, err := http.ReadRequest(std_bufio.NewReader(conn))
	if err != nil {
		return
	}
	// net/http leaves the scheme out for an origin-form request; the handler
	// only sees the target after that point.
	if request.URL.Scheme == "" {
		request.URL.Scheme = "http"
	}
	r.requests <- request
	conn.Close()
}

func (r *forwardRecorder) NewPacketConnectionEx(context.Context, N.PacketConn, M.Socksaddr, M.Socksaddr, N.CloseHandlerFunc) {
}

// TestHTTP1PlaintextForwardSchemeHTTP checks that a cleartext forward request
// reaches the handler as http. Such a connection carries no ConnectionState,
// so the server's own plaintext flag has to supply the scheme.
func TestHTTP1PlaintextForwardSchemeHTTP(t *testing.T) {
	requests := make(chan *http.Request, 1)
	server := NewServer(ServerOptions{
		Logger: logger.NOP(),
		HTTP1:  true,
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
			go server.ServeConnection(context.Background(), conn, NewReader(conn), &forwardRecorder{requests: requests}, M.Socksaddr{}, nil)
		}
	}()
	conn, err := net.Dial("tcp", listener.Addr().String())
	require.NoError(t, err)
	defer conn.Close()
	_, err = conn.Write([]byte("GET http://127.0.0.1:80/ HTTP/1.1\r\nHost: 127.0.0.1:80\r\n\r\n"))
	require.NoError(t, err)
	select {
	case forwarded := <-requests:
		require.Equal(t, 1, forwarded.ProtoMajor)
		require.Nil(t, forwarded.TLS)
		require.Equal(t, "http", forwarded.URL.Scheme)
	case <-time.After(10 * time.Second):
		t.Fatal("no forward request reached the handler")
	}
}

// tunnelRecorder records the destination of every CONNECT it receives.
type tunnelRecorder chan M.Socksaddr

func (r tunnelRecorder) NewConnectionEx(ctx context.Context, conn net.Conn, source M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	r <- destination
}

func (r tunnelRecorder) NewPacketConnectionEx(context.Context, N.PacketConn, M.Socksaddr, M.Socksaddr, N.CloseHandlerFunc) {
}

// TestHTTP2TLSConnectKeepsConnectionState checks that a TLS-terminated
// HTTP/2 connection survives serveHTTP2: the client's CONNECT has to arrive as
// an HTTP/2 stream and reach the handler. Handing the bundled server a wrapper
// that hides or adds ConnectionState breaks that dispatch, and then no request
// ever reaches the handler.
func TestHTTP2TLSConnectKeepsConnectionState(t *testing.T) {
	serverCertificate := generatePeerCertificate(t)
	rootCAs := x509.NewCertPool()
	rootCAs.AddCert(serverCertificate.Leaf)
	destinations := make(chan M.Socksaddr, 1)
	server := NewServer(ServerOptions{
		Logger: logger.NOP(),
		HTTP1:  true,
		HTTP2:  true,
	})
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() {
		listener.Close()
	})
	go func() {
		for {
			rawConn, acceptErr := listener.Accept()
			if acceptErr != nil {
				return
			}
			go func() {
				tlsConn := tls.Server(rawConn, &tls.Config{
					Certificates: []tls.Certificate{serverCertificate},
					NextProtos:   []string{"h2"},
				})
				server.ServeConnection(context.Background(), tlsConn, NewReader(tlsConn), tunnelRecorder(destinations), M.Socksaddr{}, nil)
			}()
		}
	}()
	client, err := NewClient(ClientOptions{
		Server:                 M.ParseSocksaddr(listener.Addr().String()),
		Dialer:                 &testTLSDialer{Dialer: N.SystemDialer, rootCAs: rootCAs, serverName: "example.org"},
		HTTP1Dialer:            N.SystemDialer,
		Version:                2,
		DisableVersionFallback: true,
	})
	require.NoError(t, err)
	t.Cleanup(func() {
		client.Close()
	})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, err := client.DialContext(ctx, N.NetworkTCP, M.ParseSocksaddr("127.0.0.1:80"))
	require.NoError(t, err)
	defer conn.Close()
	select {
	case destination := <-destinations:
		require.Equal(t, M.ParseSocksaddr("127.0.0.1:80"), destination)
	case <-time.After(10 * time.Second):
		t.Fatal("no CONNECT reached the handler")
	}
}
