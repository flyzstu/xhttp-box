package v2raygrpclite

import (
	"context"
	"io"
	"net"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

const http2Preface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"

// echoServer is the server half of the lite transport: it hands every stream
// to a handler that echoes the bytes back.
type echoServer struct{}

func (echoServer) NewConnectionEx(ctx context.Context, conn net.Conn, source M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	go func() {
		_, copyErr := io.Copy(conn, conn)
		conn.Close()
		if onClose != nil {
			onClose(copyErr)
		}
	}()
}

// startEchoServer serves the lite transport on a loopback address.
func startEchoServer(t *testing.T) string {
	t.Helper()
	server, err := NewServer(context.Background(), logger.NOP(), option.V2RayGRPCOptions{
		ServiceName: "TunService",
	}, nil, echoServer{})
	require.NoError(t, err)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() {
		server.Close()
		listener.Close()
	})
	go server.Serve(listener)
	return listener.Addr().String()
}

// echo performs one round trip on a freshly dialed stream.
func echo(t *testing.T, client adapter.V2RayClientTransport, payload string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := client.DialContext(ctx)
	require.NoError(t, err)
	defer conn.Close()
	_, err = conn.Write([]byte(payload))
	require.NoError(t, err)
	buffer := make([]byte, len(payload))
	_, err = io.ReadFull(conn, buffer)
	require.NoError(t, err)
	require.Equal(t, payload, string(buffer))
}

// firstWriteDialer records the head of the first write of the first dialed
// connection.
type firstWriteDialer struct {
	once  sync.Once
	first chan []byte
}

func (d *firstWriteDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	conn, err := N.SystemDialer.DialContext(ctx, network, destination)
	if err != nil {
		return nil, err
	}
	return &firstWriteConn{Conn: conn, onWrite: func(head []byte) {
		d.once.Do(func() { d.first <- head })
	}}, nil
}

func (d *firstWriteDialer) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	return nil, os.ErrInvalid
}

type firstWriteConn struct {
	net.Conn
	onWrite func(head []byte)
	once    sync.Once
}

func (c *firstWriteConn) Write(p []byte) (int, error) {
	c.once.Do(func() {
		head := p
		if len(head) > len(http2Preface) {
			head = head[:len(http2Preface)]
		}
		c.onWrite(append([]byte(nil), head...))
	})
	return c.Conn.Write(p)
}

// TestPlaintextHandshake checks that a client without TLS speaks HTTP/2 prior
// knowledge to the cleartext server: the first bytes on the wire are the
// HTTP/2 client preface, not a TLS record and not an HTTP/1 request line.
func TestPlaintextHandshake(t *testing.T) {
	address := startEchoServer(t)
	dialer := &firstWriteDialer{first: make(chan []byte, 1)}
	client := NewClient(context.Background(), dialer, M.ParseSocksaddr(address), option.V2RayGRPCOptions{
		ServiceName: "TunService",
	}, nil)
	defer client.Close()
	echo(t, client, "plaintext")
	select {
	case head := <-dialer.first:
		require.Equal(t, http2Preface, string(head))
	case <-time.After(5 * time.Second):
		t.Fatal("no connection was dialed")
	}
}

// TestPlaintextStreamClose checks that closing a stream ends it on the wire
// and the next dial still works on a reused or fresh connection.
func TestPlaintextStreamClose(t *testing.T) {
	address := startEchoServer(t)
	client := NewClient(context.Background(), N.SystemDialer, M.ParseSocksaddr(address), option.V2RayGRPCOptions{
		ServiceName: "TunService",
	}, nil)
	defer client.Close()
	echo(t, client, "first")
	echo(t, client, "second")
}

// TestTransportCloseKeepsOpenStreams closes the client while a stream is
// established. Close swaps the transport pointer, and the stream was dialed
// on the previous one: it must keep echoing through that transport, and a
// redial must reach the server through the replacement.
func TestTransportCloseKeepsOpenStreams(t *testing.T) {
	address := startEchoServer(t)
	client := NewClient(context.Background(), N.SystemDialer, M.ParseSocksaddr(address), option.V2RayGRPCOptions{
		ServiceName: "TunService",
	}, nil)
	defer client.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	stream, err := client.DialContext(ctx)
	require.NoError(t, err)
	defer stream.Close()
	_, err = stream.Write([]byte("before"))
	require.NoError(t, err)
	buffer := make([]byte, len("before"))
	_, err = io.ReadFull(stream, buffer)
	require.NoError(t, err)
	require.Equal(t, "before", string(buffer))

	require.NoError(t, client.Close())
	_, err = stream.Write([]byte("after close"))
	require.NoError(t, err)
	buffer = make([]byte, len("after close"))
	_, err = io.ReadFull(stream, buffer)
	require.NoError(t, err)
	require.Equal(t, "after close", string(buffer))

	redial, err := client.DialContext(ctx)
	require.NoError(t, err)
	defer redial.Close()
	_, err = redial.Write([]byte("redial"))
	require.NoError(t, err)
	buffer = make([]byte, len("redial"))
	_, err = io.ReadFull(redial, buffer)
	require.NoError(t, err)
	require.Equal(t, "redial", string(buffer))
}

// TestTransportCloseConcurrentRedial swaps the transport while streams are
// being dialed: Close must not race with DialContext's transport read, and
// every stream has to reach the server.
func TestTransportCloseConcurrentRedial(t *testing.T) {
	address := startEchoServer(t)
	client := NewClient(context.Background(), N.SystemDialer, M.ParseSocksaddr(address), option.V2RayGRPCOptions{
		ServiceName: "TunService",
	}, nil)
	defer client.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	stop := make(chan struct{})
	closed := make(chan struct{})
	go func() {
		defer close(closed)
		for {
			select {
			case <-stop:
				return
			default:
			}
			client.Close()
			time.Sleep(time.Millisecond)
		}
	}()
	var waitGroup sync.WaitGroup
	for index := 0; index < 8; index++ {
		waitGroup.Add(1)
		go func() {
			defer waitGroup.Done()
			for round := 0; round < 20; round++ {
				stream, err := client.DialContext(ctx)
				if err != nil {
					t.Error(err)
					return
				}
				payload := "concurrent"
				if _, err = stream.Write([]byte(payload)); err != nil {
					stream.Close()
					t.Error(err)
					return
				}
				buffer := make([]byte, len(payload))
				if _, err = io.ReadFull(stream, buffer); err != nil {
					stream.Close()
					t.Error(err)
					return
				}
				if string(buffer) != payload {
					stream.Close()
					t.Errorf("got %q", buffer)
					return
				}
				stream.Close()
			}
		}()
	}
	waitGroup.Wait()
	close(stop)
	<-closed
}
