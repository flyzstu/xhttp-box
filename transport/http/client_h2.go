package http

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing/common/baderror"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/pipe"
)

func (c *Client) acquireHTTP2(ctx context.Context) (*http2ClientConn, net.Conn, error) {
	c.http2Access.Lock()
	defer c.http2Access.Unlock()
	c.http2Conns = slices.DeleteFunc(c.http2Conns, func(it *http2ClientConn) bool { return it.isClosed() })
	for _, clientConn := range c.http2Conns {
		if clientConn.reserveNewRequest() {
			return clientConn, nil, nil
		}
	}
	conn, err := c.tlsDialer.DialTLSContext(adapter.ContextForMultiplexSession(ctx), c.server)
	if err != nil {
		return nil, nil, err
	}
	if conn.ConnectionState().NegotiatedProtocol != "h2" {
		if !c.disableVersionFallback {
			c.http2Unsupported.Store(true)
		}
		return nil, conn, nil
	}
	clientConn, err := newHTTP2ClientConn(c.http2Transport, conn)
	if err != nil {
		conn.Close()
		return nil, nil, E.Cause(err, "create HTTP/2 connection")
	}
	clientConn.reserveNewRequest()
	c.http2Conns = append(c.http2Conns, clientConn)
	return clientConn, nil, nil
}

func (c *Client) connectHTTP2(ctx context.Context, clientConn *http2ClientConn, destination M.Socksaddr) (net.Conn, error) {
	if err := ctx.Err(); err != nil {
		clientConn.Release()
		return nil, err
	}
	request := &http.Request{
		Method: http.MethodConnect,
		URL:    &url.URL{Host: destination.String()},
		Host:   destination.String(),
		Header: buildRequestHeader(c.headers, c.authorization, false),
	}
	if !c.earlyConnect {
		stream, err := c.roundTripHTTP2(ctx, clientConn, request, destination)
		if err != nil {
			return nil, err
		}
		return newClientTunnelConn(stream), nil
	}
	pipeReader, pipeWriter := pipe.Pipe()
	streamCtx, cancel := context.WithCancel(context.Background())
	request.Body = pipeReader
	request = request.WithContext(streamCtx)
	streamConn := &earlyHTTP2StreamConn{
		clientConn:    clientConn,
		request:       request,
		writer:        pipeWriter,
		cancel:        cancel,
		localAddr:     emptyAddr,
		remoteAddr:    destination,
		handshakeDone: make(chan struct{}),
	}
	handshakeCtx, finish := context.WithTimeout(ctx, C.TCPTimeout)
	go streamConn.runHandshake(handshakeCtx, finish)
	return newClientTunnelConn(streamConn), nil
}

var emptyAddr net.Addr = M.Socksaddr{}

type earlyHTTP2StreamConn struct {
	clientConn *http2ClientConn
	request    *http.Request
	writer     net.Conn
	cancel     context.CancelFunc
	localAddr  net.Addr
	remoteAddr net.Addr

	access        sync.Mutex
	handshakeDone chan struct{}
	reader        io.ReadCloser
	handshakeErr  error

	wroteFirst atomic.Bool

	closed atomic.Bool
}

func (c *earlyHTTP2StreamConn) NeedHandshakeForWrite() bool {
	return !c.wroteFirst.Load()
}

func (c *earlyHTTP2StreamConn) runHandshake(ctx context.Context, finish context.CancelFunc) {
	defer finish()
	defer close(c.handshakeDone)
	// Detach the stream from the dial context once CONNECT succeeds.
	stop := context.AfterFunc(ctx, c.cancel)
	response, err := c.clientConn.roundTrip(c.request)
	if !stop() || ctx.Err() != nil {
		if response != nil {
			response.Body.Close()
		}
		c.handshakeErr = ctx.Err()
		c.cancel()
		c.writer.Close()
		return
	}
	if err != nil {
		c.handshakeErr = classifyConnectError(err)
		c.cancel()
		c.writer.Close()
		return
	}
	if response.StatusCode != http.StatusOK {
		response.Body.Close()
		c.handshakeErr = statusError(response)
		c.cancel()
		c.writer.Close()
		return
	}
	c.access.Lock()
	if c.closed.Load() {
		c.access.Unlock()
		response.Body.Close()
		c.handshakeErr = net.ErrClosed
		return
	}
	c.reader = response.Body
	c.access.Unlock()
}

func (c *earlyHTTP2StreamConn) Read(p []byte) (int, error) {
	if c.closed.Load() {
		return 0, net.ErrClosed
	}
	<-c.handshakeDone
	if c.handshakeErr != nil {
		return 0, c.handshakeErr
	}
	n, err := c.reader.Read(p)
	return n, c.wrapError(err)
}

func (c *earlyHTTP2StreamConn) Write(p []byte) (int, error) {
	if c.closed.Load() {
		return 0, net.ErrClosed
	}
	if len(p) == 0 {
		select {
		case <-c.handshakeDone:
			if c.handshakeErr != nil {
				return 0, c.handshakeErr
			}
		default:
		}
		return 0, nil
	}
	c.wroteFirst.Store(true)
	n, err := c.writer.Write(p)
	if err != nil {
		if E.IsTimeout(err) {
			return n, err
		}
		select {
		case <-c.handshakeDone:
			if c.handshakeErr != nil {
				return n, c.handshakeErr
			}
		default:
		}
		return n, c.wrapError(err)
	}
	return n, nil
}

func (c *earlyHTTP2StreamConn) wrapError(err error) error {
	if err == nil {
		return nil
	}
	if c.closed.Load() || strings.Contains(err.Error(), "client connection force closed") {
		return net.ErrClosed
	}
	return baderror.WrapH2(err)
}

func (c *earlyHTTP2StreamConn) CloseWrite() error {
	return c.writer.Close()
}

func (c *earlyHTTP2StreamConn) Close() error {
	c.access.Lock()
	if c.closed.Swap(true) {
		c.access.Unlock()
		return nil
	}
	reader := c.reader
	c.access.Unlock()

	c.writer.Close()
	if reader != nil {
		reader.Close()
	}
	c.cancel()
	return nil
}

func (c *earlyHTTP2StreamConn) LocalAddr() net.Addr {
	return c.localAddr
}

func (c *earlyHTTP2StreamConn) RemoteAddr() net.Addr {
	return c.remoteAddr
}

func (c *earlyHTTP2StreamConn) SetDeadline(t time.Time) error {
	return os.ErrInvalid
}

func (c *earlyHTTP2StreamConn) SetReadDeadline(t time.Time) error {
	return os.ErrInvalid
}

func (c *earlyHTTP2StreamConn) SetWriteDeadline(t time.Time) error {
	return c.writer.SetWriteDeadline(t)
}

func (c *earlyHTTP2StreamConn) NeedAdditionalReadDeadline() bool {
	return true
}

var (
	_ net.Conn      = (*earlyHTTP2StreamConn)(nil)
	_ N.WriteCloser = (*earlyHTTP2StreamConn)(nil)
)

func (c *Client) roundTripHTTP2(ctx context.Context, clientConn *http2ClientConn, request *http.Request, destination M.Socksaddr) (*clientStreamConn, error) {
	pipeReader, pipeWriter := pipe.Pipe()
	streamCtx, cancel := context.WithCancel(context.Background())
	request.Body = pipeReader
	request = request.WithContext(streamCtx)
	stop := context.AfterFunc(ctx, cancel)
	response, err := clientConn.roundTrip(request)
	stopped := stop()
	if err == nil && !stopped {
		response.Body.Close()
		err = ctx.Err()
	}
	if err != nil {
		cancel()
		pipeWriter.Close()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, classifyConnectError(err)
	}
	if response.StatusCode != http.StatusOK {
		response.Body.Close()
		cancel()
		pipeWriter.Close()
		return nil, statusError(response)
	}
	return &clientStreamConn{
		reader:     response.Body,
		writer:     pipeWriter,
		cancel:     cancel,
		localAddr:  emptyAddr,
		remoteAddr: destination,
	}, nil
}

// classifyConnectError maps what the bundled HTTP/2 client reports back to
// the sentinels openTunnel acts on.
//
// The client refuses a ":protocol" CONNECT until the peer's first SETTINGS
// arrived, and reports the outcome as "net/http: extended connect not
// supported by peer" when the peer did not announce
// SETTINGS_ENABLE_CONNECT_PROTOCOL, or as the stream reset (GOAWAY,
// PROTOCOL_ERROR, INTERNAL_ERROR) when the peer did announce it but rejected
// the request itself. Only the first case is a capability answer.
func classifyConnectError(err error) error {
	if strings.Contains(err.Error(), "extended connect not supported") {
		return E.Cause1(errExtendedConnectUnsupported, err)
	}
	return E.Cause(err, "HTTP/2 CONNECT")
}

func (c *Client) connectAndClose(ctx context.Context, conn net.Conn, destination M.Socksaddr) (net.Conn, error) {
	result, err := c.connect(ctx, conn, destination)
	if err != nil {
		conn.Close()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, err
	}
	return result, nil
}
