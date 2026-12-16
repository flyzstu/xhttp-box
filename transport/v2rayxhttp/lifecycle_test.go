package v2rayxhttp

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/sagernet/sing-box/common/dialer"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

func TestTransportLongLivedConnections(t *testing.T) {
	for _, mode := range []string{"stream-one", "stream-up", "packet-up"} {
		t.Run(mode, func(t *testing.T) {
			client, _ := newLifecycleTransport(t, mode, nil)
			connection, err := client.DialContext(context.Background())
			require.NoError(t, err)
			defer connection.Close()

			for index := range 32 {
				payload := bytes.Repeat([]byte{byte(index)}, 2048)
				_, err = connection.Write(payload)
				require.NoError(t, err)
				response := make([]byte, len(payload))
				_, err = io.ReadFull(connection, response)
				require.NoError(t, err)
				require.Equal(t, payload, response)
			}
		})
	}
}

func TestServerSessionReordersDelayedPackets(t *testing.T) {
	session := newServerSession(4)
	t.Cleanup(session.close)

	// The second packet arrives first. It must not be exposed until the missing
	// first packet arrives, then both packets must be delivered in sequence.
	require.True(t, session.push(packet{sequence: 1, payload: []byte("B")}))
	readResult := make(chan []byte, 1)
	readError := make(chan error, 1)
	go func() {
		payload := make([]byte, 2)
		_, err := io.ReadFull(session.reader, payload)
		if err != nil {
			readError <- err
			return
		}
		readResult <- payload
	}()

	select {
	case payload := <-readResult:
		t.Fatalf("received packet data before the sequence gap was filled: %q", payload)
	case err := <-readError:
		t.Fatalf("read failed before the sequence gap was filled: %v", err)
	case <-time.After(75 * time.Millisecond):
	}

	require.True(t, session.push(packet{sequence: 0, payload: []byte("A")}))
	select {
	case payload := <-readResult:
		require.Equal(t, []byte("AB"), payload)
	case err := <-readError:
		require.NoError(t, err)
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for reordered packets")
	}
}

func TestPacketUpReordersDelayedHTTPRequests(t *testing.T) {
	options := option.V2RayXHTTPOptions{Path: "/xhttp", Mode: "packet-up"}
	server, err := NewServer(context.Background(), logger.NOP(), options, nil, echoHandler{})
	require.NoError(t, err)
	listener := newTrackingListener(t)
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(func() {
		_ = server.Close()
		_ = listener.Close()
	})

	httpClient := &http.Client{Transport: &http.Transport{}}
	t.Cleanup(func() { httpClient.CloseIdleConnections() })
	endpoint := "http://" + listener.Addr().String() + options.Path
	sendPacket := func(sequence uint64, payload []byte) {
		request, requestErr := http.NewRequest(http.MethodPost, endpoint, nil)
		require.NoError(t, requestErr)
		server.config.fillPacketRequest(request, "delayed", sequence, payload)
		response, requestErr := httpClient.Do(request)
		require.NoError(t, requestErr)
		require.Equal(t, http.StatusOK, response.StatusCode)
		require.NoError(t, response.Body.Close())
	}

	// Simulate a delayed (or retransmitted) first request: packet 1 is accepted
	// but cannot cross the session pipe until packet 0 arrives.
	sendPacket(1, []byte("B"))
	request, err := http.NewRequest(http.MethodGet, endpoint, nil)
	require.NoError(t, err)
	server.config.fillStreamRequest(request, "delayed")
	response, err := httpClient.Do(request)
	require.NoError(t, err)
	defer response.Body.Close()
	require.Equal(t, http.StatusOK, response.StatusCode)

	readResult := make(chan []byte, 1)
	readError := make(chan error, 1)
	go func() {
		payload := make([]byte, 2)
		_, readErr := io.ReadFull(response.Body, payload)
		if readErr != nil {
			readError <- readErr
			return
		}
		readResult <- payload
	}()
	select {
	case payload := <-readResult:
		t.Fatalf("received HTTP packet data before the sequence gap was filled: %q", payload)
	case readErr := <-readError:
		t.Fatalf("HTTP read failed before the sequence gap was filled: %v", readErr)
	case <-time.After(75 * time.Millisecond):
	}

	sendPacket(0, []byte("A"))
	select {
	case payload := <-readResult:
		require.Equal(t, []byte("AB"), payload)
	case readErr := <-readError:
		require.NoError(t, readErr)
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for reordered HTTP packets")
	}
}

func TestServerSessionExpiryReclaimsOrphan(t *testing.T) {
	server, err := NewServer(context.Background(), logger.NOP(), option.V2RayXHTTPOptions{Path: "/xhttp", Mode: "packet-up"}, nil, echoHandler{})
	require.NoError(t, err)
	server.sessionTimeout = 50 * time.Millisecond
	t.Cleanup(func() { _ = server.Close() })

	session := server.session("orphan")
	waitForLifecycle(t, time.Second, func() bool {
		_, exists := server.sessions.Load("orphan")
		return !exists
	})
	select {
	case <-session.closed:
	default:
		t.Fatal("expired session was removed without closing its streams")
	}
}

func TestTransportResourceCleanup(t *testing.T) {
	beforeGoroutines := runtime.NumGoroutine()
	for _, mode := range []string{"stream-one", "stream-up", "packet-up"} {
		t.Run(mode, func(t *testing.T) {
			listener := newTrackingListener(t)
			client, server := newLifecycleTransport(t, mode, listener)
			for index := range 12 {
				connection, err := client.DialContext(context.Background())
				require.NoError(t, err)
				payload := []byte{byte(index), 'x', 'h', 't', 't', 'p'}
				_, err = connection.Write(payload)
				require.NoError(t, err)
				response := make([]byte, len(payload))
				_, err = io.ReadFull(connection, response)
				require.NoError(t, err)
				require.Equal(t, payload, response)
				require.NoError(t, connection.Close())
			}
			_ = client.Close()
			_ = server.Close()
			_ = listener.Close()
			waitForLifecycle(t, 2*time.Second, func() bool { return listener.active.Load() == 0 })
		})
	}

	runtime.GC()
	runtime.GC()
	// The package test process itself retains a few HTTP and test-runner
	// goroutines. A small bounded delta catches leaked request/session workers
	// without making the check dependent on their exact implementation.
	waitForLifecycle(t, 2*time.Second, func() bool {
		return runtime.NumGoroutine() <= beforeGoroutines+12
	})
}

func newLifecycleTransport(t *testing.T, mode string, listener *trackingListener) (*Client, *Server) {
	t.Helper()
	options := option.V2RayXHTTPOptions{
		Path:                 "/xhttp",
		Mode:                 mode,
		SCMaxEachPostBytes:   option.V2RayXHTTPRange{From: 2048, To: 2048},
		SCMinPostsIntervalMS: option.V2RayXHTTPRange{From: 1, To: 1},
		SCMaxBufferedPosts:   8,
	}
	server, err := NewServer(context.Background(), logger.NOP(), options, nil, echoHandler{})
	require.NoError(t, err)
	if listener == nil {
		listener = newTrackingListener(t)
	}
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(func() {
		_ = server.Close()
		_ = listener.Close()
	})

	dialer, err := dialer.NewDefault(context.Background(), option.DialerOptions{})
	require.NoError(t, err)
	client, err := NewClient(context.Background(), dialer, M.SocksaddrFromNet(listener.Addr()), options, nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = client.Close() })
	return client, server
}

func waitForLifecycle(t *testing.T, timeout time.Duration, condition func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for !condition() {
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for XHTTP lifecycle cleanup")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

type trackingListener struct {
	net.Listener
	active atomic.Int64
}

func newTrackingListener(t *testing.T) *trackingListener {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	return &trackingListener{Listener: listener}
}

func (l *trackingListener) Accept() (net.Conn, error) {
	connection, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	l.active.Add(1)
	return &trackingConn{Conn: connection, onClose: func() { l.active.Add(-1) }}, nil
}

type trackingConn struct {
	net.Conn
	onClose func()
	once    sync.Once
}

func (c *trackingConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(c.onClose)
	return err
}

type blockedUpload struct{ fail chan struct{} }

func (b blockedUpload) RoundTrip(*http.Request) (*http.Response, error) {
	<-b.fail
	return nil, io.ErrUnexpectedEOF
}

func TestPacketWriterFailureWakesBlockedWriter(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		tr := blockedUpload{make(chan struct{})}
		m := newXMuxManager(xmuxConfig{}, func() http.RoundTripper { return tr })
		cfg, err := newConfig(option.V2RayXHTTPOptions{Mode: "packet-up", SCMaxBufferedPosts: 1})
		require.NoError(t, err)
		target := &clientTarget{config: cfg, xmux: m, requestURL: "http://localhost/"}
		w := newPacketWriter(t.Context(), target, m.acquireConnection(), "id")
		defer w.Close()
		_, err = w.Write([]byte("first"))
		require.NoError(t, err)
		synctest.Wait()
		_, err = w.Write([]byte("queued"))
		require.NoError(t, err)
		result := make(chan error, 1)
		go func() { _, err := w.Write([]byte("blocked")); result <- err }()
		synctest.Wait()
		require.Empty(t, result)
		close(tr.fail)
		synctest.Wait()
		require.Len(t, result, 1)
		require.ErrorIs(t, <-result, io.ErrUnexpectedEOF)
	})
}

func TestServerCloseClearsSessions(t *testing.T) {
	s, err := NewServer(t.Context(), logger.NOP(), option.V2RayXHTTPOptions{}, nil, echoHandler{})
	require.NoError(t, err)
	session := s.session("pending")
	session.packetMu.Lock()
	require.Nil(t, session.pending)
	require.Nil(t, session.ready)
	require.Zero(t, session.buffered)
	session.packetMu.Unlock()
	require.NoError(t, s.Close())
	_, found := s.sessions.Load("pending")
	require.False(t, found)
	require.Nil(t, s.session("later"))
}

func TestServerSessionRejectsPendingOverflow(t *testing.T) {
	session := newServerSession(2)
	t.Cleanup(session.close)
	require.True(t, session.push(packet{sequence: 2, payload: []byte("B")}))
	require.True(t, session.push(packet{sequence: 3, payload: []byte("C")}))
	require.False(t, session.push(packet{sequence: 4, payload: []byte("D")}))
	session.close()
	session.packetMu.Lock()
	require.Empty(t, session.pending)
	require.Nil(t, session.ready)
	require.Zero(t, session.buffered)
	session.packetMu.Unlock()
}

func TestServerSessionAcceptsMissingSequenceWhenPendingFull(t *testing.T) {
	session := newServerSession(2)
	t.Cleanup(session.close)
	require.True(t, session.push(packet{sequence: 2, payload: []byte("B")}))
	require.True(t, session.push(packet{sequence: 3, payload: []byte("C")}))
	require.False(t, session.push(packet{sequence: 4, payload: []byte("D")}))
	require.True(t, session.push(packet{sequence: 0, payload: []byte("A")}))

	firstResult := make(chan []byte, 1)
	go func() {
		payload := make([]byte, 1)
		if _, err := io.ReadFull(session.reader, payload); err == nil {
			firstResult <- payload
		}
	}()
	select {
	case payload := <-firstResult:
		require.Equal(t, []byte("A"), payload)
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for the missing sequence to be delivered")
	}

	require.True(t, session.push(packet{sequence: 1, payload: []byte("X")}))
	restResult := make(chan []byte, 1)
	go func() {
		payload := make([]byte, 3)
		if _, err := io.ReadFull(session.reader, payload); err == nil {
			restResult <- payload
		}
	}()
	select {
	case payload := <-restResult:
		require.Equal(t, []byte("XBC"), payload)
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for buffered packets to drain")
	}
}

func TestPacketUpPendingOverflowClosesSession(t *testing.T) {
	options := option.V2RayXHTTPOptions{
		Path:               "/xhttp",
		Mode:               "packet-up",
		SCMaxEachPostBytes: option.V2RayXHTTPRange{From: 1024, To: 1024},
		SCMaxBufferedPosts: 2,
	}
	server, err := NewServer(context.Background(), logger.NOP(), options, nil, echoHandler{})
	require.NoError(t, err)
	listener := newTrackingListener(t)
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(func() {
		_ = server.Close()
		_ = listener.Close()
	})

	httpClient := &http.Client{Transport: &http.Transport{}}
	t.Cleanup(httpClient.CloseIdleConnections)
	endpoint := "http://" + listener.Addr().String() + options.Path
	sendPacket := func(sequence uint64, payload []byte, wantStatus int) {
		t.Helper()
		request, requestErr := http.NewRequest(http.MethodPost, endpoint, nil)
		require.NoError(t, requestErr)
		server.config.fillPacketRequest(request, "overflow", sequence, payload)
		response, requestErr := httpClient.Do(request)
		require.NoError(t, requestErr)
		defer response.Body.Close()
		require.Equal(t, wantStatus, response.StatusCode)
	}

	downloadRequest, err := http.NewRequest(http.MethodGet, endpoint, nil)
	require.NoError(t, err)
	server.config.fillStreamRequest(downloadRequest, "overflow")
	downloadResponse, err := httpClient.Do(downloadRequest)
	require.NoError(t, err)
	defer downloadResponse.Body.Close()
	require.Equal(t, http.StatusOK, downloadResponse.StatusCode)

	sendPacket(1, []byte("B"), http.StatusOK)
	sendPacket(2, []byte("C"), http.StatusOK)
	sendPacket(3, []byte("D"), http.StatusConflict)
	waitForLifecycle(t, time.Second, func() bool {
		_, loaded := server.sessions.Load("overflow")
		return !loaded
	})
}

type blockingReadHandler struct {
	started chan struct{}
	exited  chan struct{}
}

func (h *blockingReadHandler) NewConnectionEx(_ context.Context, conn net.Conn, _ M.Socksaddr, _ M.Socksaddr, _ N.CloseHandlerFunc) {
	close(h.started)
	var buffer [1]byte
	_, _ = conn.Read(buffer[:])
	_ = conn.Close()
	close(h.exited)
}

func TestServerRequestCancellationClosesSession(t *testing.T) {
	handler := &blockingReadHandler{started: make(chan struct{}), exited: make(chan struct{})}
	server, err := NewServer(context.Background(), logger.NOP(), option.V2RayXHTTPOptions{Path: "/xhttp", Mode: "packet-up"}, nil, handler)
	require.NoError(t, err)
	listener := newTrackingListener(t)
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(func() {
		_ = server.Close()
		_ = listener.Close()
	})

	httpClient := &http.Client{Transport: &http.Transport{}}
	t.Cleanup(httpClient.CloseIdleConnections)
	endpoint := "http://" + listener.Addr().String() + "/xhttp"
	requestCtx, cancelRequest := context.WithCancel(context.Background())
	defer cancelRequest()
	request, err := http.NewRequestWithContext(requestCtx, http.MethodGet, endpoint, nil)
	require.NoError(t, err)
	server.config.fillStreamRequest(request, "stuck")
	response, err := httpClient.Do(request)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, response.StatusCode)
	select {
	case <-handler.started:
	case <-time.After(time.Second):
		t.Fatal("handler did not start")
	}
	cancelRequest()
	_ = response.Body.Close()
	select {
	case <-handler.exited:
	case <-time.After(time.Second):
		t.Fatal("request cancellation did not unblock handler")
	}
	waitForLifecycle(t, time.Second, func() bool {
		_, loaded := server.sessions.Load("stuck")
		return !loaded
	})
}

func TestWaitingResponseBodyCloseWakesRead(t *testing.T) {
	cancelDone := make(chan struct{})
	body := newWaitingResponseBody(func() { close(cancelDone) })
	readError := make(chan error, 1)
	go func() {
		var buffer [1]byte
		_, err := body.Read(buffer[:])
		readError <- err
	}()
	require.NoError(t, body.Close())
	select {
	case <-cancelDone:
	case <-time.After(time.Second):
		t.Fatal("Close did not cancel the request context")
	}
	select {
	case err := <-readError:
		require.ErrorIs(t, err, net.ErrClosed)
	case <-time.After(time.Second):
		t.Fatal("Close did not wake blocked Read")
	}
}

func TestClientCloseCancelsPendingStreamRequest(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = listener.Close() })
	requestSeen := make(chan struct{})
	connectionClosed := make(chan struct{})
	go func() {
		conn, acceptErr := listener.Accept()
		if acceptErr != nil {
			return
		}
		defer conn.Close()
		var buffer [4096]byte
		if _, readErr := conn.Read(buffer[:]); readErr != nil {
			return
		}
		close(requestSeen)
		_, _ = io.Copy(io.Discard, conn)
		close(connectionClosed)
	}()

	dialer, err := dialer.NewDefault(context.Background(), option.DialerOptions{})
	require.NoError(t, err)
	client, err := NewClient(context.Background(), dialer, M.SocksaddrFromNet(listener.Addr()), option.V2RayXHTTPOptions{Path: "/xhttp", Mode: "stream-one"}, nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = client.Close() })
	connection, err := client.DialContext(context.Background())
	require.NoError(t, err)
	select {
	case <-requestSeen:
	case <-time.After(time.Second):
		t.Fatal("server did not receive the stream request")
	}
	readError := make(chan error, 1)
	go func() {
		var buffer [1]byte
		_, err := connection.Read(buffer[:])
		readError <- err
	}()
	require.NoError(t, connection.Close())
	select {
	case err := <-readError:
		require.Error(t, err)
	case <-time.After(time.Second):
		t.Fatal("Close did not unblock Read")
	}
	select {
	case <-connectionClosed:
	case <-time.After(time.Second):
		t.Fatal("Close did not cancel the pending HTTP request")
	}
}

func TestPacketWriterSplitsLargeWrites(t *testing.T) {
	client, _ := newLifecycleTransport(t, "packet-up", nil)
	conn, err := client.DialContext(t.Context())
	require.NoError(t, err)
	defer conn.Close()
	payload := bytes.Repeat([]byte("0123456789abcdefg"), 5000)
	_, err = conn.Write(payload)
	require.NoError(t, err)
	result := make([]byte, len(payload))
	_, err = io.ReadFull(conn, result)
	require.NoError(t, err)
	require.Equal(t, payload, result)
}

type pacedUpload struct{ starts chan time.Time }

func (p pacedUpload) RoundTrip(r *http.Request) (*http.Response, error) {
	p.starts <- time.Now()
	_ = r.Body.Close()
	time.Sleep(20 * time.Millisecond)
	return &http.Response{StatusCode: http.StatusOK, Body: http.NoBody}, nil
}

func TestPacketWriterPacesRequestStarts(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		tr := pacedUpload{make(chan time.Time, 2)}
		m := newXMuxManager(xmuxConfig{}, func() http.RoundTripper { return tr })
		cfg, err := newConfig(option.V2RayXHTTPOptions{Mode: "packet-up", SCMaxEachPostBytes: option.V2RayXHTTPRange{From: 1, To: 1}, SCMinPostsIntervalMS: option.V2RayXHTTPRange{From: 30, To: 30}})
		require.NoError(t, err)
		target := &clientTarget{config: cfg, xmux: m, requestURL: "http://localhost/"}
		w := newPacketWriter(t.Context(), target, m.acquireConnection(), "id")
		defer func() { _ = w.Close(); <-w.done }()
		_, err = w.Write([]byte("ab"))
		require.NoError(t, err)
		first, second := <-tr.starts, <-tr.starts
		require.Equal(t, 30*time.Millisecond, second.Sub(first))
	})
}

type slowUpload struct {
	starts chan time.Time
	delay  time.Duration
}

func (s slowUpload) RoundTrip(r *http.Request) (*http.Response, error) {
	s.starts <- time.Now()
	_ = r.Body.Close()
	time.Sleep(s.delay)
	return &http.Response{StatusCode: http.StatusOK, Body: http.NoBody}, nil
}

// When a POST response takes longer than the pacing interval, the timer has
// already fired by the time the response completes, so request starts must be
// spaced by the response duration rather than overlapping the uploads.
func TestPacketWriterPacesByResponseTimeWhenUploadExceedsInterval(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		tr := slowUpload{make(chan time.Time, 2), 50 * time.Millisecond}
		m := newXMuxManager(xmuxConfig{}, func() http.RoundTripper { return tr })
		cfg, err := newConfig(option.V2RayXHTTPOptions{Mode: "packet-up", SCMaxEachPostBytes: option.V2RayXHTTPRange{From: 1, To: 1}, SCMinPostsIntervalMS: option.V2RayXHTTPRange{From: 30, To: 30}})
		require.NoError(t, err)
		target := &clientTarget{config: cfg, xmux: m, requestURL: "http://localhost/"}
		w := newPacketWriter(t.Context(), target, m.acquireConnection(), "id")
		defer func() { _ = w.Close(); <-w.done }()
		_, err = w.Write([]byte("ab"))
		require.NoError(t, err)
		first, second := <-tr.starts, <-tr.starts
		require.Equal(t, 50*time.Millisecond, second.Sub(first))
	})
}
