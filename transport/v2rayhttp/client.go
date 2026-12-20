package v2rayhttp

import (
	"context"
	"io"
	"math/rand"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/tls"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	sHTTP "github.com/sagernet/sing/protocol/http"
)

var _ adapter.V2RayMultiplexClientTransport = (*Client)(nil)

type Client struct {
	ctx        context.Context
	dialer     N.Dialer
	serverAddr M.Socksaddr
	transport  common.TypedValue[http.RoundTripper]
	http2      bool
	requestURL url.URL
	host       []string
	method     string
	headers    http.Header
	closeIdle  atomic.Bool
}

func NewClient(ctx context.Context, dialer N.Dialer, serverAddr M.Socksaddr, options option.V2RayHTTPOptions, tlsConfig tls.Config) (adapter.V2RayClientTransport, error) {
	var transport http.RoundTripper
	if tlsConfig == nil {
		transport = &http.Transport{
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				return dialer.DialContext(ctx, network, M.ParseSocksaddr(addr))
			},
		}
	} else {
		if len(tlsConfig.NextProtos()) == 0 {
			tlsConfig.SetNextProtos([]string{"h2"})
		}
		tlsDialer := tls.NewDialer(dialer, tlsConfig)
		// HTTP/2 prior knowledge: the dialer returns a sing tls.Conn wrapper
		// (uTLS, reality, or std), which is not a *crypto/tls.Conn, so the
		// stdlib ALPN upgrade path cannot observe the negotiated protocol.
		protocols := new(http.Protocols)
		protocols.SetUnencryptedHTTP2(true)
		transport = &http.Transport{
			Protocols: protocols,
			HTTP2: &http.HTTP2Config{
				SendPingTimeout: time.Duration(options.IdleTimeout),
				PingTimeout:     time.Duration(options.PingTimeout),
			},
			DialTLSContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				return tlsDialer.DialTLSContext(adapter.ContextForMultiplexSession(ctx), M.ParseSocksaddr(addr))
			},
		}
	}
	if options.Method == "" {
		options.Method = http.MethodPut
	}
	var requestURL url.URL
	if tlsConfig == nil {
		requestURL.Scheme = "http"
	} else {
		requestURL.Scheme = "https"
	}
	requestURL.Host = serverAddr.String()
	requestURL.Path = options.Path
	err := sHTTP.URLSetPath(&requestURL, options.Path)
	if err != nil {
		return nil, E.Cause(err, "parse path")
	}
	if !strings.HasPrefix(requestURL.Path, "/") {
		requestURL.Path = "/" + requestURL.Path
	}
	client := &Client{
		ctx:        ctx,
		dialer:     dialer,
		serverAddr: serverAddr,
		requestURL: requestURL,
		host:       options.Host,
		method:     options.Method,
		headers:    options.Headers.Build(),
		http2:      tlsConfig != nil,
	}
	client.transport.Store(transport)
	return client, nil
}

func (c *Client) DialContext(ctx context.Context) (net.Conn, error) {
	if !c.http2 {
		return c.dialHTTP(ctx)
	} else {
		return c.dialHTTP2(ctx)
	}
}

func (c *Client) dialHTTP(ctx context.Context) (net.Conn, error) {
	conn, err := c.dialer.DialContext(ctx, N.NetworkTCP, c.serverAddr)
	if err != nil {
		return nil, err
	}

	request := &http.Request{
		Method: c.method,
		URL:    &c.requestURL,
		Header: c.headers.Clone(),
	}
	switch hostLen := len(c.host); hostLen {
	case 0:
		if c.serverAddr.IsIPv6() {
			request.Host = "[" + c.serverAddr.AddrString() + "]"
		} else {
			request.Host = c.serverAddr.AddrString()
		}
	case 1:
		request.Host = c.host[0]
	default:
		request.Host = c.host[rand.Intn(hostLen)]
	}

	return NewHTTP1Conn(conn, request), nil
}

func (c *Client) dialHTTP2(ctx context.Context) (net.Conn, error) {
	requestCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	conn := newLateStream(cancel)
	transport := c.transport.Load()
	request := &http.Request{
		Method: c.method,
		Body:   conn.body,
		URL:    &c.requestURL,
		Header: c.headers.Clone(),
	}
	request = request.WithContext(requestCtx)
	switch hostLen := len(c.host); hostLen {
	case 0:
		// https://github.com/v2fly/v2ray-core/blob/master/transport/internet/http/config.go#L13
		request.Host = "www.example.com"
	case 1:
		request.Host = c.host[0]
	default:
		request.Host = c.host[rand.Intn(hostLen)]
	}
	keepSession := adapter.KeepSessionFromContext(ctx)
	conn.onClose = func() {
		if transport != c.transport.Load() || (c.closeIdle.Load() && !keepSession) {
			CloseIdleConnections(transport)
		}
	}
	handshakeTimeout := C.TCPTimeout
	if deadline, hasDeadline := ctx.Deadline(); hasDeadline {
		handshakeTimeout = time.Until(deadline)
	}
	var handshakeTimedOut atomic.Bool
	handshakeTimer := time.AfterFunc(handshakeTimeout, func() {
		handshakeTimedOut.Store(true)
		cancel()
	})
	go func() {
		response, err := transport.RoundTrip(request)
		handshakeTimer.Stop()
		if err != nil {
			if handshakeTimedOut.Load() {
				err = os.ErrDeadlineExceeded
			}
			if body, ok := conn.body.(*io.PipeReader); ok {
				body.CloseWithError(err)
			}
			conn.established(nil, err)
		} else if response.StatusCode != 200 {
			response.Body.Close()
			err = E.New("v2ray-http: unexpected status: ", response.Status)
			if body, ok := conn.body.(*io.PipeReader); ok {
				body.CloseWithError(err)
			}
			conn.established(nil, err)
		} else {
			conn.established(response.Body, nil)
		}
	}()
	return conn, nil
}

func (c *Client) MultiplexEnabled() bool {
	return c.http2
}

func (c *Client) SetKeepIdleConnections(keep bool) {
	c.closeIdle.Store(!keep)
	if !keep {
		c.CloseIdleConnections()
	}
}

func (c *Client) CloseIdleConnections() {
	CloseIdleConnections(c.transport.Load())
}

func (c *Client) Close() error {
	transport := c.transport.Load()
	if stdTransport, ok := transport.(*http.Transport); ok {
		transport = c.transport.Swap(stdTransport.Clone())
	}
	CloseIdleConnections(transport)
	return nil
}
