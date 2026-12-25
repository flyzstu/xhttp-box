package v2rayxhttp

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"os"
	"sync"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/tls"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

var _ adapter.V2RayClientTransport = (*Client)(nil)

type Client struct {
	ctx      context.Context
	upload   *clientTarget
	download *clientTarget
}

type clientTarget struct {
	serverAddr M.Socksaddr
	config     *config
	xmux       *xmuxManager
	requestURL string
	reality    bool
}

func NewClient(ctx context.Context, dialer N.Dialer, serverAddr M.Socksaddr, options option.V2RayXHTTPOptions, tlsConfig tls.Config) (*Client, error) {
	config, err := newConfig(options)
	if err != nil {
		return nil, err
	}
	if options.DownloadSettings != nil && config.mode == "stream-one" {
		return nil, E.New("xhttp download_settings cannot be used with stream-one")
	}
	upload, err := newClientTarget(dialer, serverAddr, config, tlsConfig)
	if err != nil {
		return nil, err
	}
	client := &Client{ctx: ctx, upload: upload}
	if options.DownloadSettings == nil {
		return client, nil
	}
	downloadOptions := options.DownloadSettings
	if downloadOptions.DownloadSettings != nil {
		return nil, E.New("nested xhttp download_settings is unsupported")
	}
	downloadAddr := downloadOptions.ServerOptions.Build()
	if !downloadAddr.IsValid() {
		return nil, E.New("invalid xhttp download_settings server")
	}
	downloadConfig, err := newConfig(downloadOptions.V2RayXHTTPOptions)
	if err != nil {
		return nil, E.Cause(err, "invalid xhttp download_settings")
	}
	downloadTLS, err := tls.NewClient(ctx, logger.NOP(), downloadOptions.Server, common.PtrValueOrDefault(downloadOptions.TLS))
	if err != nil {
		return nil, E.Cause(err, "create xhttp download_settings tls client")
	}
	download, err := newClientTarget(dialer, downloadAddr, downloadConfig, downloadTLS)
	if err != nil {
		return nil, err
	}
	client.download = download
	return client, nil
}

func newClientTarget(dialer N.Dialer, serverAddr M.Socksaddr, config *config, tlsConfig tls.Config) (*clientTarget, error) {
	scheme := "http"
	var newTransport func() http.RoundTripper
	var err error
	if isHTTP3(tlsConfig) {
		scheme = "https"
		newTransport, err = newHTTP3TransportFactory(dialer, serverAddr, tlsConfig, config.quic)
		if err != nil {
			return nil, err
		}
	} else if tlsConfig == nil {
		newTransport = func() http.RoundTripper {
			return &http.Transport{
				DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
					return dialer.DialContext(ctx, network, serverAddr)
				},
				MaxIdleConns: 64, MaxIdleConnsPerHost: 64, IdleConnTimeout: 30 * time.Minute,
			}
		}
	} else {
		scheme = "https"
		if len(tlsConfig.NextProtos()) == 0 {
			tlsConfig.SetNextProtos([]string{"h2"})
		}
		tlsDialer := tls.NewDialer(dialer, tlsConfig)
		disableH1KeepAlives := resolvedMode(config.mode, isRealityClient(tlsConfig), false) != "packet-up"
		sendPingTimeout := 30 * time.Second
		if config.xmux.keepAlivePeriod > 0 {
			sendPingTimeout = config.xmux.keepAlivePeriod
		}
		h2Config := config.buildHTTP2Config(&http.HTTP2Config{
			SendPingTimeout: sendPingTimeout,
			PingTimeout:     15 * time.Second,
		})
		nextProtos := tlsConfig.NextProtos()
		if len(nextProtos) == 1 && nextProtos[0] == "http/1.1" {
			newTransport = func() http.RoundTripper {
				return &http.Transport{
					DialTLSContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
						return tlsDialer.DialTLSContext(ctx, serverAddr)
					},
					// Sequential packet uploads can share the TLS connection.
					DisableKeepAlives: disableH1KeepAlives,
					MaxIdleConns:      64, MaxIdleConnsPerHost: 64, IdleConnTimeout: 30 * time.Minute,
				}
			}
		} else if len(nextProtos) == 1 && nextProtos[0] == "h2" {
			// HTTP/2 prior knowledge: the dialer returns a sing tls.Conn
			// wrapper (uTLS, reality, or std), which is not a *crypto/tls.Conn,
			// so the stdlib ALPN upgrade path cannot observe the negotiated
			// protocol directly.
			protocols := new(http.Protocols)
			protocols.SetUnencryptedHTTP2(true)
			newTransport = func() http.RoundTripper {
				return &http.Transport{
					DialTLSContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
						return tlsDialer.DialTLSContext(ctx, serverAddr)
					},
					Protocols: protocols,
					HTTP2:     cloneHTTP2Config(h2Config),
				}
			}
		} else {
			newTransport = func() http.RoundTripper {
				return &alpnRoundTripper{
					tlsDialer:           tlsDialer,
					serverAddr:          serverAddr,
					disableH1KeepAlives: disableH1KeepAlives,
					h2Config:            h2Config,
				}
			}
		}
	}
	host := serverAddr.String()
	if config.host != "" {
		host = config.host
	}
	requestURLValue := config.requestURL(scheme, host)
	requestURL := requestURLValue.String()
	return &clientTarget{serverAddr: serverAddr, config: config, xmux: newXMuxManager(config.xmux, newTransport), requestURL: requestURL, reality: isRealityClient(tlsConfig)}, nil
}

func (c *Client) DialContext(ctx context.Context) (net.Conn, error) {
	ctx, cancel := context.WithCancel(ctx)
	uploadClient := c.upload.xmux.acquireConnection()
	if uploadClient == nil {
		cancel()
		return nil, net.ErrClosed
	}
	downloadTarget, downloadClient := c.upload, uploadClient
	if c.download != nil {
		downloadTarget = c.download
		downloadClient = c.download.xmux.acquireConnection()
		if downloadClient == nil {
			c.upload.xmux.doneConnection(uploadClient)
			cancel()
			return nil, net.ErrClosed
		}
	}
	closeXMuxClients := func() {
		c.upload.xmux.doneConnection(uploadClient)
		if c.download != nil {
			c.download.xmux.doneConnection(downloadClient)
		}
	}
	mode := resolvedMode(c.upload.config.mode, c.upload.reality, c.download != nil)
	sessionID := ""
	if mode != "stream-one" {
		sessionID = c.upload.config.newSessionID()
	}
	streamCtx, cancelStream := context.WithCancel(context.WithoutCancel(ctx))
	cancelConnection := func() {
		cancel()
		cancelStream()
	}
	if mode == "stream-one" {
		reader, writer := io.Pipe()
		response, err := c.upload.openStream(ctx, streamCtx, uploadClient, c.upload.config.uplinkMethod, sessionID, reader)
		if err != nil {
			cancelConnection()
			_ = writer.Close()
			closeXMuxClients()
			return nil, err
		}
		return &splitConn{reader: response.Body, writer: writer, cancel: cancelConnection, onClose: closeXMuxClients}, nil
	}
	response, err := downloadTarget.openStream(ctx, streamCtx, downloadClient, http.MethodGet, sessionID, nil)
	if err != nil {
		cancelConnection()
		closeXMuxClients()
		return nil, err
	}
	if mode == "stream-up" {
		// Xray keeps the paired stream-up request on the same selected
		// client even if this consumes its final request budget.
		c.upload.xmux.consumeRequest(uploadClient)
		reader, writer := io.Pipe()
		go func() {
			response, err := c.upload.openStream(streamCtx, streamCtx, uploadClient, c.upload.config.uplinkMethod, sessionID, reader)
			if err != nil {
				_ = reader.CloseWithError(err)
				return
			}
			_, err = io.Copy(io.Discard, response.Body)
			_ = response.Body.Close()
			if err != nil {
				_ = reader.CloseWithError(err)
			}
		}()
		return &splitConn{reader: response.Body, writer: writer, cancel: cancelConnection, onClose: closeXMuxClients}, nil
	}
	writer := newPacketWriter(streamCtx, c.upload, uploadClient, sessionID)
	return &splitConn{reader: response.Body, writer: writer, cancel: cancelConnection, onClose: closeXMuxClients}, nil
}

func resolvedMode(mode string, reality, downloadSettings bool) string {
	if mode != "auto" {
		return mode
	}
	if reality {
		if downloadSettings {
			return "stream-up"
		}
		return "stream-one"
	}
	return "packet-up"
}

func (c *clientTarget) openStream(waitCtx, requestParent context.Context, client *xmuxClient, method, sessionID string, body io.Reader) (*http.Response, error) {
	if err := waitCtx.Err(); err != nil {
		return nil, err
	}
	// The logical connection can outlive the routing context that initiated
	// DialContext. The request uses a connection-owned context, while waitCtx
	// only bounds connection establishment; closing the response cancels the
	// request.
	requestCtx, cancelRequest := context.WithCancel(requestParent)
	request, err := http.NewRequestWithContext(requestCtx, method, c.requestURL, body)
	if err != nil {
		cancelRequest()
		return nil, err
	}
	c.config.fillStreamRequest(request, sessionID)
	reader := newWaitingResponseBody(cancelRequest)
	gotConnection := make(chan struct{})
	var gotConnectionOnce sync.Once
	notifyConnection := func() { gotConnectionOnce.Do(func() { close(gotConnection) }) }
	request = request.WithContext(httptrace.WithClientTrace(request.Context(), &httptrace.ClientTrace{
		GotConn: func(httptrace.GotConnInfo) { notifyConnection() },
	}))
	go func() {
		response, roundTripErr := client.transport.RoundTrip(request)
		if roundTripErr != nil {
			if requestCtx.Err() == nil && c.xmux != nil {
				c.xmux.retire(client)
			}
			reader.set(nil, roundTripErr)
			notifyConnection()
			return
		}
		if response.StatusCode != http.StatusOK {
			_ = response.Body.Close()
			reader.set(nil, E.New("xhttp: unexpected status: ", response.Status))
			notifyConnection()
			return
		}
		reader.set(response.Body, nil)
		notifyConnection()
	}()
	select {
	case <-gotConnection:
		return &http.Response{StatusCode: http.StatusOK, Body: reader}, nil
	case <-waitCtx.Done():
		_ = reader.Close()
		return nil, waitCtx.Err()
	}
}

type waitingResponseBody struct {
	ready  chan struct{}
	done   chan struct{}
	access sync.Mutex
	body   io.ReadCloser
	err    error
	closed bool
	cancel context.CancelFunc
}

func newWaitingResponseBody(cancel context.CancelFunc) *waitingResponseBody {
	return &waitingResponseBody{ready: make(chan struct{}), done: make(chan struct{}), cancel: cancel}
}

func (r *waitingResponseBody) set(body io.ReadCloser, err error) {
	r.access.Lock()
	if r.closed {
		r.access.Unlock()
		if body != nil {
			_ = body.Close()
		}
		return
	}
	r.body, r.err = body, err
	close(r.ready)
	r.access.Unlock()
}

func (r *waitingResponseBody) Read(buffer []byte) (int, error) {
	select {
	case <-r.ready:
	case <-r.done:
		return 0, net.ErrClosed
	}
	r.access.Lock()
	if r.closed {
		r.access.Unlock()
		return 0, net.ErrClosed
	}
	body, err := r.body, r.err
	r.access.Unlock()
	if err != nil {
		return 0, err
	}
	if body == nil {
		return 0, io.ErrClosedPipe
	}
	return body.Read(buffer)
}

func (r *waitingResponseBody) Close() error {
	r.access.Lock()
	if r.closed {
		r.access.Unlock()
		return nil
	}
	r.closed = true
	close(r.done)
	body := r.body
	r.body = nil
	r.access.Unlock()
	if r.cancel != nil {
		r.cancel()
	}
	if body != nil {
		return body.Close()
	}
	return nil
}

func (c *clientTarget) sendPacket(ctx context.Context, client *xmuxClient, sessionID string, sequence uint64, backing *packetBuffer, payload, scratch []byte) error {
	request, err := http.NewRequestWithContext(ctx, c.config.uplinkMethod, c.requestURL, nil)
	if err != nil {
		return err
	}
	c.config.fillPacketRequest(request, sessionID, sequence, payload)
	if body, ok := request.Body.(*payloadBody); ok && backing != nil {
		backing.refs.Add(1)
		body.backing = backing
	}
	response, err := client.transport.RoundTrip(request)
	if err != nil {
		if ctx.Err() == nil && c.xmux != nil {
			c.xmux.retire(client)
		}
		return err
	}
	defer response.Body.Close()
	_, _ = io.CopyBuffer(io.Discard, response.Body, scratch)
	if response.StatusCode != http.StatusOK {
		return E.New("xhttp: unexpected upload status: ", response.Status)
	}
	return nil
}

func cloneHTTP2Config(cfg *http.HTTP2Config) *http.HTTP2Config {
	if cfg == nil {
		return nil
	}
	cloned := *cfg
	return &cloned
}

// alpnRoundTripper negotiates HTTP/2 vs HTTP/1.1 dynamically from the TLS
// connection's ALPN state (including uTLS and Reality wrappers) without
// wasting an extra handshake.
type alpnRoundTripper struct {
	tlsDialer           tls.Dialer
	serverAddr          M.Socksaddr
	disableH1KeepAlives bool
	h2Config            *http.HTTP2Config

	probeMu   sync.Mutex
	mu        sync.Mutex
	proto     string
	active    *http.Transport
	firstMu   sync.Mutex
	firstConn net.Conn
}

func (a *alpnRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	transport, err := a.ensureTransport(req.Context())
	if err != nil {
		return nil, err
	}
	return transport.RoundTrip(req)
}

func (a *alpnRoundTripper) ensureTransport(ctx context.Context) (*http.Transport, error) {
	a.mu.Lock()
	if a.active != nil {
		transport := a.active
		a.mu.Unlock()
		return transport, nil
	}
	a.mu.Unlock()

	a.probeMu.Lock()
	defer a.probeMu.Unlock()

	a.mu.Lock()
	if a.active != nil {
		transport := a.active
		a.mu.Unlock()
		return transport, nil
	}
	a.mu.Unlock()

	conn, err := a.tlsDialer.DialTLSContext(ctx, a.serverAddr)
	if err != nil {
		return nil, err
	}
	negotiated := conn.ConnectionState().NegotiatedProtocol
	if negotiated == "" {
		negotiated = "http/1.1"
	}

	a.firstMu.Lock()
	a.firstConn = conn
	a.firstMu.Unlock()

	dialFn := func(dialCtx context.Context, _, _ string) (net.Conn, error) {
		a.firstMu.Lock()
		cached := a.firstConn
		a.firstConn = nil
		a.firstMu.Unlock()
		if cached != nil {
			return cached, nil
		}
		nextConn, dialErr := a.tlsDialer.DialTLSContext(dialCtx, a.serverAddr)
		if dialErr != nil {
			return nil, dialErr
		}
		nextProto := nextConn.ConnectionState().NegotiatedProtocol
		if nextProto == "" {
			nextProto = "http/1.1"
		}
		if nextProto != negotiated {
			_ = nextConn.Close()
			return nil, E.New("xhttp: ALPN protocol changed from ", negotiated, " to ", nextProto)
		}
		return nextConn, nil
	}

	var chosen *http.Transport
	if negotiated == "h2" {
		protocols := new(http.Protocols)
		protocols.SetUnencryptedHTTP2(true)
		chosen = &http.Transport{
			DialTLSContext: dialFn,
			Protocols:      protocols,
			HTTP2:          cloneHTTP2Config(a.h2Config),
		}
	} else {
		chosen = &http.Transport{
			DialTLSContext:      dialFn,
			DisableKeepAlives:   a.disableH1KeepAlives,
			MaxIdleConns:        64,
			MaxIdleConnsPerHost: 64,
			IdleConnTimeout:     30 * time.Minute,
		}
	}

	a.mu.Lock()
	a.proto = negotiated
	a.active = chosen
	a.mu.Unlock()
	return chosen, nil
}

func (a *alpnRoundTripper) CloseIdleConnections() {
	a.firstMu.Lock()
	cached := a.firstConn
	a.firstConn = nil
	a.firstMu.Unlock()
	if cached != nil {
		_ = cached.Close()
	}
	a.mu.Lock()
	active := a.active
	a.mu.Unlock()
	if active != nil {
		active.CloseIdleConnections()
	}
}

func (c *Client) Close() error {
	c.upload.xmux.Close()
	if c.download != nil {
		c.download.xmux.Close()
	}
	return nil
}

type splitConn struct {
	reader  io.ReadCloser
	writer  io.WriteCloser
	cancel  context.CancelFunc
	onClose func()
	once    sync.Once
}

func (c *splitConn) Read(buffer []byte) (int, error)  { return c.reader.Read(buffer) }
func (c *splitConn) Write(buffer []byte) (int, error) { return c.writer.Write(buffer) }
func (c *splitConn) Close() error {
	var err error
	c.once.Do(func() {
		c.cancel()
		err = common.Close(c.writer, c.reader)
		if c.onClose != nil {
			c.onClose()
		}
	})
	return err
}
func (c *splitConn) LocalAddr() net.Addr              { return emptyAddr }
func (c *splitConn) RemoteAddr() net.Addr             { return emptyAddr }
func (c *splitConn) SetDeadline(time.Time) error      { return os.ErrInvalid }
func (c *splitConn) SetReadDeadline(time.Time) error  { return os.ErrInvalid }
func (c *splitConn) SetWriteDeadline(time.Time) error { return os.ErrInvalid }

type packetWriter struct {
	ctx        context.Context
	target     *clientTarget
	xmuxClient *xmuxClient
	sessionID  string
	packets    chan *packetBuffer
	closed     chan struct{}
	once       sync.Once
	done       chan struct{}
	err        error
	scratch    [4096]byte
}

func newPacketWriter(ctx context.Context, target *clientTarget, xmuxClient *xmuxClient, sessionID string) *packetWriter {
	writer := &packetWriter{ctx: ctx, target: target, xmuxClient: xmuxClient, sessionID: sessionID, packets: make(chan *packetBuffer, target.config.maxBufferedPosts), closed: make(chan struct{}), done: make(chan struct{})}
	go writer.run()
	return writer
}

func (w *packetWriter) Write(payload []byte) (int, error) {
	select {
	case <-w.done:
		return 0, w.err
	case <-w.closed:
		return 0, net.ErrClosed
	default:
	}
	copyPayload := acquirePacketBuffer(len(payload))
	copy(copyPayload.data, payload)
	select {
	case w.packets <- copyPayload:
		return len(payload), nil
	case <-w.done:
		copyPayload.release()
		return 0, w.err
	case <-w.closed:
		copyPayload.release()
		return 0, net.ErrClosed
	case <-w.ctx.Done():
		copyPayload.release()
		return 0, w.ctx.Err()
	}
}
func (w *packetWriter) Close() error { w.once.Do(func() { close(w.closed) }); return nil }
func (w *packetWriter) run() {
	var sequence uint64
	// Publish the final error before waking any writers blocked on a full queue.
	w.err = net.ErrClosed
	defer close(w.done)
	var timer *time.Timer
	var remainder []byte
	var backing *packetBuffer
	defer func() {
		if backing != nil {
			backing.release()
		}
	}()
	for {
		var payload []byte
		if remainder != nil {
			// Flush an unsent tail before waiting for new data; otherwise a
			// write larger than one post limit could stall indefinitely.
			payload, remainder = remainder, nil
		} else {
			select {
			case first := <-w.packets:
				backing = first
				payload = first.data
			case <-w.closed:
				return
			case <-w.ctx.Done():
				return
			}
		}
		limit := w.target.config.scMaxPost.random()
		// Coalesce already queued writes into the same post. A single write is
		// sent in place, so the common path copies the payload only once in
		// Write instead of once here as well.
		for len(payload) < limit {
			select {
			case next := <-w.packets:
				if len(next.data) > cap(payload)-len(payload) {
					grown := acquirePacketBuffer(max(2*len(payload), len(payload)+len(next.data)))
					copy(grown.data, payload)
					backing.release()
					backing = grown
					payload = grown.data[:len(payload)]
				}
				payload = append(payload, next.data...)
				next.release()
			default:
				goto flush
			}
		}
	flush:
		if len(payload) > limit {
			// Keep one allocation for the whole write, advancing through it per POST.
			remainder = payload[limit:]
			payload = payload[:limit]
		}
		if !w.target.xmux.consumePacketRequest(w.xmuxClient) {
			w.xmuxClient = w.target.xmux.acquireRequest()
			if w.xmuxClient == nil {
				return
			}
		}
		// Pace request starts. Count time spent uploading and awaiting the
		// response toward the interval without overlapping POSTs.
		interval := time.Duration(w.target.config.scMinInterval.random()) * time.Millisecond
		if interval > 0 {
			if timer == nil {
				timer = time.NewTimer(interval)
			} else {
				timer.Reset(interval)
			}
		}
		err := w.target.sendPacket(w.ctx, w.xmuxClient, w.sessionID, sequence, backing, payload, w.scratch[:])
		if remainder == nil {
			backing.release()
			backing = nil
		}
		if err != nil {
			if timer != nil {
				timer.Stop()
			}
			w.err = err
			return
		}
		sequence++
		if interval > 0 {
			select {
			case <-timer.C:
			case <-w.closed:
				timer.Stop()
				return
			case <-w.ctx.Done():
				timer.Stop()
				return
			}
		}
	}
}
