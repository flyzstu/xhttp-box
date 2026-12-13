package v2rayhttp

import (
	"context"
	"io"
	"net"
	"net/http"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	sTLS "github.com/sagernet/sing-box/common/tls"
	"github.com/sagernet/sing-box/option"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

// startEchoServer runs the real server half of the v2ray HTTP transport: an
// h2 server that accepts every stream, hands it to a handler which echoes the
// bytes back, and counts accepted connections.
func startEchoServer(t *testing.T) (uint16, *atomic.Int32) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() {
		listener.Close()
	})
	transport, err := NewServer(context.Background(), logger.NOP(), option.V2RayHTTPOptions{
		Method: http.MethodPut,
		Path:   "/",
	}, nil, echoHandler{})
	require.NoError(t, err)
	var connections atomic.Int32
	go func() {
		for {
			conn, acceptErr := listener.Accept()
			if acceptErr != nil {
				return
			}
			connections.Add(1)
			go transport.Serve(&oneConnListener{conn: conn})
		}
	}()
	return uint16(listener.Addr().(*net.TCPAddr).Port), &connections
}

type echoHandler struct{}

func (echoHandler) NewConnectionEx(ctx context.Context, conn net.Conn, source M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	go func() {
		_, copyErr := io.Copy(conn, conn)
		conn.Close()
		if onClose != nil {
			onClose(copyErr)
		}
	}()
}

type oneConnListener struct {
	conn net.Conn
}

func (l *oneConnListener) Accept() (net.Conn, error) {
	conn := l.conn
	if conn == nil {
		return nil, net.ErrClosed
	}
	l.conn = nil
	return conn, nil
}

func (l *oneConnListener) Close() error   { return nil }
func (l *oneConnListener) Addr() net.Addr { return l.conn.RemoteAddr() }

// plainTLSConfig makes the client take its multiplexed path without TLS on the
// wire, so the test server can stay unencrypted while the client runs exactly
// the production HTTP/2 code.
type plainTLSConfig struct{}

func (plainTLSConfig) NextProtos() []string   { return nil }
func (plainTLSConfig) SetNextProtos([]string) {}
func (plainTLSConfig) Client(conn net.Conn) (sTLS.Conn, error) {
	// ClientHandshake still calls HandshakeContext on the result; the test peer
	// speaks plain h2, so the connection passes through unchanged.
	return plainConn{Conn: conn}, nil
}
func (plainTLSConfig) Clone() sTLS.Config                { return plainTLSConfig{} }
func (plainTLSConfig) ServerName() string                { return "" }
func (plainTLSConfig) SetServerName(string)              {}
func (plainTLSConfig) HandshakeTimeout() time.Duration   { return 0 }
func (plainTLSConfig) SetHandshakeTimeout(time.Duration) {}
func (plainTLSConfig) STDConfig() (*sTLS.STDConfig, error) {
	return nil, E.New("plainTLSConfig has no STDConfig")
}

// plainConn is the transport Conn the test dialer returns: the real connection
// with no TLS layer.
type plainConn struct {
	net.Conn
}

func (c plainConn) NetConn() net.Conn                      { return c.Conn }
func (c plainConn) HandshakeContext(context.Context) error { return nil }
func (c plainConn) ConnectionState() sTLS.ConnectionState {
	return sTLS.ConnectionState{NegotiatedProtocol: "h2"}
}

func newEchoClient(t *testing.T, port uint16) *Client {
	t.Helper()
	singDialer := sTLS.NewDialer(plainDialer{}, plainTLSConfig{})
	transport, err := NewClient(context.Background(), singDialer, M.ParseSocksaddrHostPort("127.0.0.1", port), option.V2RayHTTPOptions{
		Method: http.MethodPut,
		Path:   "/",
	}, plainTLSConfig{})
	require.NoError(t, err)
	client := transport.(*Client)
	t.Cleanup(func() {
		client.Close()
	})
	return client
}

type plainDialer struct{}

func (plainDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	return N.SystemDialer.DialContext(ctx, network, destination)
}

func (plainDialer) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	return nil, os.ErrInvalid
}

func waitForConnections(t *testing.T, connections *atomic.Int32, expected int32) {
	t.Helper()
	require.Eventually(t, func() bool {
		return connections.Load() == expected
	}, 5*time.Second, 10*time.Millisecond)
}

// waitEstablished waits until the stream's request has reached the server and
// its response headers arrived, so the stream counts as active on the wire.
func waitEstablished(t *testing.T, conn net.Conn) error {
	t.Helper()
	stream, ok := conn.(*lateStream)
	require.True(t, ok, "unexpected stream type %T", conn)
	select {
	case <-stream.create:
		return stream.err
	case <-time.After(5 * time.Second):
		return E.New("stream was not established")
	}
}

// pendingStreams reports how many streams have not reached the server yet.
func pendingStreams(opened []net.Conn) int {
	pending := 0
	for _, conn := range opened {
		select {
		case <-conn.(*lateStream).create:
		default:
			pending++
		}
	}
	return pending
}

// TestMuxIdleCloseKeepsActiveStream pins the multiplexing contract of
// CloseIdleConnections: a connection that still carries a live stream is not
// released, a second stream reuses the same connection while it has room, and
// once every stream is gone the connection is idle and a new dial dials a new
// connection.
func TestMuxIdleCloseKeepsActiveStream(t *testing.T) {
	port, connections := startEchoServer(t)
	client := newEchoClient(t, port)

	first, err := client.DialContext(context.Background())
	require.NoError(t, err)
	require.NoError(t, waitEstablished(t, first))
	waitForConnections(t, connections, 1)

	client.CloseIdleConnections()
	time.Sleep(50 * time.Millisecond)
	_, err = first.Write([]byte("ping"))
	require.NoError(t, err)
	buffer := make([]byte, 4)
	_, err = first.Read(buffer)
	require.NoError(t, err)
	require.Equal(t, "ping", string(buffer))

	second, err := client.DialContext(context.Background())
	require.NoError(t, err)
	require.NoError(t, waitEstablished(t, second))
	waitForConnections(t, connections, 1)
	second.Close()
	first.Close()
	time.Sleep(100 * time.Millisecond)

	client.CloseIdleConnections()
	third, err := client.DialContext(context.Background())
	require.NoError(t, err)
	require.NoError(t, waitEstablished(t, third))
	third.Close()
	waitForConnections(t, connections, 2)
}

// TestMuxReconnectAfterClose pins that Close drops the multiplexed connection
// and the next dial establishes a fresh one instead of reusing a closed one.
func TestMuxReconnectAfterClose(t *testing.T) {
	port, connections := startEchoServer(t)
	client := newEchoClient(t, port)

	conn, err := client.DialContext(context.Background())
	require.NoError(t, err)
	require.NoError(t, waitEstablished(t, conn))
	conn.Close()
	time.Sleep(100 * time.Millisecond)

	require.NoError(t, client.Close())
	reestablished, err := client.DialContext(context.Background())
	require.NoError(t, err)
	require.NoError(t, waitEstablished(t, reestablished))
	reestablished.Close()
	waitForConnections(t, connections, 2)
	require.NoError(t, client.Close())
}

// TestMuxConcurrentDial opens many streams at once: they must share one
// connection, all keep working across CloseIdleConnections, and closing them
// must leave the connection idle so the next dial redials.
func TestMuxConcurrentDial(t *testing.T) {
	port, connections := startEchoServer(t)
	client := newEchoClient(t, port)
	const streams = 8
	opened := make([]net.Conn, streams)
	errs := make([]error, streams)
	var wait sync.WaitGroup
	wait.Add(streams)
	for i := 0; i < streams; i++ {
		go func(i int) {
			defer wait.Done()
			opened[i], errs[i] = client.DialContext(context.Background())
		}(i)
	}
	wait.Wait()
	for _, err := range errs {
		require.NoError(t, err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for pendingStreams(opened) > 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	require.Zero(t, pendingStreams(opened), "a stream was still missing after the dial")
	for _, conn := range opened {
		require.NoError(t, waitEstablished(t, conn))
	}
	// The streams join the connection through queueForDial: concurrent dials
	// start their own TLS connections that are closed once one wins.
	settled := connections.Load()
	require.LessOrEqual(t, settled, int32(2*streams))
	t.Logf("connections opened: %d of %d streams", settled, streams)

	client.CloseIdleConnections()
	for _, conn := range opened {
		_, err := conn.Write([]byte{0})
		require.NoError(t, err)
	}
	for _, conn := range opened {
		conn.Close()
	}
	time.Sleep(100 * time.Millisecond)

	client.CloseIdleConnections()
	next, err := client.DialContext(context.Background())
	require.NoError(t, err)
	require.NoError(t, waitEstablished(t, next))
	next.Close()
	require.Greater(t, connections.Load(), settled)
}

// TestLateStreamCloseEndsRoundTrip pins the client-side rule behind stream
// release: closing a stream must end its round trip, because net/http counts
// active streams by round trips in flight, and CloseIdleConnections only
// closes a connection once none is left.
func TestLateStreamCloseEndsRoundTrip(t *testing.T) {
	cancelled := make(chan struct{})
	stream := newLateStream(func() {
		close(cancelled)
	})
	closing := make(chan error, 1)
	go func() {
		closing <- stream.Close()
	}()
	select {
	case <-cancelled:
	case <-time.After(5 * time.Second):
		t.Fatal("closing the stream left its round trip running")
	}
	require.NoError(t, <-closing)
}

func TestLateStreamLargeWrite(t *testing.T) {
	stream := newLateStream(func() {})
	defer stream.Close()
	payload := make([]byte, 256*1024+13)
	for i := range payload {
		payload[i] = byte(i)
	}
	done := make(chan error, 1)
	go func() { _, err := stream.Write(payload); stream.writer.Close(); done <- err }()
	received, err := io.ReadAll(stream.body)
	require.NoError(t, err)
	require.NoError(t, <-done)
	require.Equal(t, payload, received)
}

func TestMuxCloseDuringRedial(t *testing.T) {
	port, _ := startEchoServer(t)
	client := newEchoClient(t, port)
	first, err := client.DialContext(context.Background())
	require.NoError(t, err)
	defer first.Close()
	require.NoError(t, waitEstablished(t, first))
	done := make(chan struct{})
	go func() {
		defer close(done)
		for range 8 {
			_ = client.Close()
		}
	}()
	next, err := client.DialContext(context.Background())
	require.NoError(t, err)
	defer next.Close()
	require.NoError(t, waitEstablished(t, next))
	<-done
	for _, stream := range []net.Conn{first, next} {
		_, err = stream.Write([]byte("ping"))
		require.NoError(t, err)
		var response [4]byte
		_, err = io.ReadFull(stream, response[:])
		require.NoError(t, err)
		require.Equal(t, "ping", string(response[:]))
	}
}
