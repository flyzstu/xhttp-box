package v2raygrpclite

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"os"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/tls"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

var _ adapter.V2RayMultiplexClientTransport = (*Client)(nil)

var defaultClientHeader = http.Header{
	"Content-Type": []string{"application/grpc"},
	"User-Agent":   []string{"grpc-go/1.48.0"},
	"TE":           []string{"trailers"},
}

type Client struct {
	ctx        context.Context
	serverAddr M.Socksaddr
	// transport is replaced by Close, which must take effect only for the
	// streams dialed afterwards: in-flight streams and peers that are still
	// redialing keep the transport they were created with.
	transport atomic.Pointer[http.Transport]
	options   option.V2RayGRPCOptions
	url       *url.URL
	host      string
	closeIdle atomic.Bool
}

// currentTransport is read once per stream: Close swaps the pointer, and a
// stream must keep the transport it was dialed on.
func (c *Client) currentTransport() *http.Transport {
	transport := c.transport.Load()
	if transport == nil {
		return nil
	}
	return transport
}

// newMultiplexTransport builds a stdlib HTTP/2-prior-knowledge transport.
// UnencryptedHTTP2-only Protocols (HTTP/2 prior knowledge) is used even over
// TLS: the custom DialTLSContext returns a sing tls.Conn wrapper, which is not
// a *crypto/tls.Conn, so the stdlib ALPN upgrade path cannot see the
// negotiated protocol. The prior-knowledge path hands the raw conn to the
// bundled HTTP/2 implementation regardless.
func newMultiplexTransport(idleTimeout, pingTimeout time.Duration, disableCompression bool) *http.Transport {
	protocols := new(http.Protocols)
	protocols.SetUnencryptedHTTP2(true)
	transport := &http.Transport{
		Protocols:          protocols,
		DisableCompression: disableCompression,
		HTTP2: &http.HTTP2Config{
			SendPingTimeout: idleTimeout,
			PingTimeout:     pingTimeout,
		},
	}
	return transport
}

func NewClient(ctx context.Context, dialer N.Dialer, serverAddr M.Socksaddr, options option.V2RayGRPCOptions, tlsConfig tls.Config) adapter.V2RayClientTransport {
	var host string
	if tlsConfig != nil && tlsConfig.ServerName() != "" {
		host = M.ParseSocksaddrHostPort(tlsConfig.ServerName(), serverAddr.Port).String()
	} else {
		host = serverAddr.String()
	}
	client := &Client{
		ctx:        ctx,
		serverAddr: serverAddr,
		options:    options,
		url: &url.URL{
			Scheme:  "https",
			Host:    serverAddr.String(),
			Path:    "/" + options.ServiceName + "/Tun",
			RawPath: "/" + url.PathEscape(options.ServiceName) + "/Tun",
		},
		host: host,
	}
	transport := newMultiplexTransport(
		time.Duration(options.IdleTimeout),
		time.Duration(options.PingTimeout),
		true,
	)
	client.transport.Store(transport)
	// The scheme decides whether the transport applies TLS. Plaintext is
	// HTTP/2 only: the server peeks the client preface before falling back to
	// HTTP/1, so no upgrade dance is needed.
	if tlsConfig == nil {
		client.url.Scheme = "http"
		transport.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			return dialer.DialContext(adapter.ContextForMultiplexSession(ctx), network, M.ParseSocksaddr(addr))
		}
	} else {
		if len(tlsConfig.NextProtos()) == 0 {
			tlsConfig.SetNextProtos([]string{"h2"})
		}
		tlsDialer := tls.NewDialer(dialer, tlsConfig)
		transport.DialTLSContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			return tlsDialer.DialTLSContext(adapter.ContextForMultiplexSession(ctx), M.ParseSocksaddr(addr))
		}
	}

	return client
}

func (c *Client) DialContext(ctx context.Context) (net.Conn, error) {
	transport := c.currentTransport()
	pipeInReader, pipeInWriter := io.Pipe()
	requestCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	request := &http.Request{
		Method: http.MethodPost,
		Body:   pipeInReader,
		URL:    c.url,
		Header: defaultClientHeader,
		Host:   c.host,
	}
	conn := newLateGunConn(pipeInWriter, cancel)
	keepSession := adapter.KeepSessionFromContext(ctx)
	conn.onClose = func() {
		if transport != c.currentTransport() || (c.closeIdle.Load() && !keepSession) {
			transport.CloseIdleConnections()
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
	// gRPC servers send the response headers together with the first message, so RoundTrip
	// returning does not mark the stream as established; the request headers being written does.
	request = request.WithContext(httptrace.WithClientTrace(requestCtx, &httptrace.ClientTrace{
		WroteHeaders: func() {
			handshakeTimer.Stop()
		},
	}))
	go func() {
		response, err := transport.RoundTrip(request)
		handshakeTimer.Stop()
		if err != nil {
			if handshakeTimedOut.Load() {
				err = os.ErrDeadlineExceeded
			}
			pipeInReader.CloseWithError(err)
			conn.setup(nil, err)
		} else if response.StatusCode != 200 {
			response.Body.Close()
			err = E.New("v2ray-grpc: unexpected status: ", response.Status)
			pipeInReader.CloseWithError(err)
			conn.setup(nil, err)
		} else {
			conn.setup(response.Body, nil)
		}
	}()
	return conn, nil
}

func (c *Client) MultiplexEnabled() bool {
	return true
}

func (c *Client) SetKeepIdleConnections(keep bool) {
	c.closeIdle.Store(!keep)
	if !keep {
		c.CloseIdleConnections()
	}
}

func (c *Client) CloseIdleConnections() {
	if transport := c.currentTransport(); transport != nil {
		transport.CloseIdleConnections()
	}
}

// Close ends the idle connections of the current transport and swaps in a
// fresh one, so the next DialContext dials anew. Streams that are still open
// and peers that are redialing keep the transport they started with: reaching
// the old transport through the swapped pointer would break them.
func (c *Client) Close() error {
	previous := c.transport.Swap(c.currentTransport().Clone())
	if previous != nil {
		previous.CloseIdleConnections()
	}
	return nil
}
