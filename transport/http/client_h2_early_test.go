package http

import (
	"context"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

func newTestHTTP2Client(t *testing.T, server *httptest.Server, username string, password string) *Client {
	t.Helper()
	addr := M.ParseSocksaddr(server.Listener.Addr().String())
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	client, err := NewClientWithTLS(
		context.Background(),
		log.NewNOPFactory().Logger(),
		N.SystemDialer,
		option.ServerOptions{
			Server:     addr.Addr.String(),
			ServerPort: addr.Port,
		},
		option.OutboundTLSOptions{
			Enabled:     true,
			Certificate: []string{string(certPEM)},
		},
		ClientOptions{
			EarlyConnect:           true,
			Username:               username,
			Password:               password,
			Version:                2,
			DisableVersionFallback: true,
		},
	)
	require.NoError(t, err)
	t.Cleanup(func() {
		_ = client.Close()
	})
	return client
}

func TestHTTP2EarlyConnectSendsDataBefore200OK(t *testing.T) {
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor != 2 || r.Method != http.MethodConnect {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		// Read the client's first payload BEFORE sending 200 OK.
		// This proves the client sent DATA alongside CONNECT without waiting for response headers.
		buf := make([]byte, len("early-hello"))
		if _, err := io.ReadFull(r.Body, buf); err != nil {
			t.Errorf("read early payload before 200 OK: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if string(buf) != "early-hello" {
			t.Errorf("unexpected early payload: %q", string(buf))
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		_, _ = io.WriteString(w, "early-reply")
		w.(http.Flusher).Flush()
	}))
	server.EnableHTTP2 = true
	server.StartTLS()
	defer server.Close()

	client := newTestHTTP2Client(t, server, "u", "p")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	conn, err := client.DialContext(ctx, N.NetworkTCP, M.ParseSocksaddr("example.org:443"))
	require.NoError(t, err)
	defer conn.Close()

	require.True(t, N.NeedHandshakeForWrite(conn))
	require.NoError(t, conn.SetDeadline(time.Now().Add(5*time.Second)))

	n, err := conn.Write([]byte("early-hello"))
	require.NoError(t, err)
	require.Equal(t, len("early-hello"), n)
	require.False(t, N.NeedHandshakeForWrite(conn))

	reply := make([]byte, len("early-reply"))
	_, err = io.ReadFull(conn, reply)
	require.NoError(t, err)
	require.Equal(t, "early-reply", string(reply))
}

func TestHTTP2EarlyConnectEmptyWriteIsSafe(t *testing.T) {
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		buf := make([]byte, 4)
		if _, err := io.ReadFull(r.Body, buf); err != nil {
			t.Errorf("read payload: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		_, _ = w.Write(buf)
		w.(http.Flusher).Flush()
	}))
	server.EnableHTTP2 = true
	server.StartTLS()
	defer server.Close()

	client := newTestHTTP2Client(t, server, "", "")
	conn, err := client.DialContext(context.Background(), N.NetworkTCP, M.ParseSocksaddr("example.org:443"))
	require.NoError(t, err)
	defer conn.Close()

	_, err = conn.Write(nil)
	require.NoError(t, err)
	require.True(t, N.NeedHandshakeForWrite(conn))

	_, err = conn.Write([]byte("ping"))
	require.NoError(t, err)
	require.False(t, N.NeedHandshakeForWrite(conn))
	reply := make([]byte, 4)
	_, err = io.ReadFull(conn, reply)
	require.NoError(t, err)
	require.Equal(t, "ping", string(reply))
}

func TestHTTP2EarlyConnectAuthAndRejectErrors(t *testing.T) {
	for _, tc := range []struct {
		name       string
		statusCode int
		expectSub  string
	}{
		{name: "proxy_auth_required", statusCode: http.StatusProxyAuthRequired, expectSub: "authentication required"},
		{name: "forbidden", statusCode: http.StatusForbidden, expectSub: "403"},
		{name: "bad_gateway", statusCode: http.StatusBadGateway, expectSub: "502"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var attempts atomic.Int32
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				attempts.Add(1)
				w.WriteHeader(tc.statusCode)
			}))
			server.EnableHTTP2 = true
			server.StartTLS()
			defer server.Close()

			client := newTestHTTP2Client(t, server, "wrong", "creds")
			conn, err := client.DialContext(context.Background(), N.NetworkTCP, M.ParseSocksaddr("example.org:443"))
			require.NoError(t, err)
			defer conn.Close()

			require.NoError(t, conn.SetDeadline(time.Now().Add(5*time.Second)))
			_, writeErr := conn.Write([]byte("sensitive-first-packet"))
			buf := make([]byte, 16)
			_, readErr := conn.Read(buf)

			err = readErr
			if err == nil {
				err = writeErr
			}
			require.Error(t, err)
			require.Contains(t, err.Error(), tc.expectSub)
			// Must never replay already-sent payload.
			require.Equal(t, int32(1), attempts.Load())
		})
	}
}

func TestHTTP2EarlyConnectServerFirst(t *testing.T) {
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		_, _ = io.WriteString(w, "SSH-2.0-test")
		w.(http.Flusher).Flush()
	}))
	server.EnableHTTP2 = true
	server.StartTLS()
	defer server.Close()

	client := newTestHTTP2Client(t, server, "", "")
	conn, err := client.DialContext(context.Background(), N.NetworkTCP, M.ParseSocksaddr("ssh.example.org:22"))
	require.NoError(t, err)
	defer conn.Close()

	require.NoError(t, conn.SetDeadline(time.Now().Add(5*time.Second)))
	banner := make([]byte, len("SSH-2.0-test"))
	_, err = io.ReadFull(conn, banner)
	require.NoError(t, err)
	require.Equal(t, "SSH-2.0-test", string(banner))
}

func TestHTTP2EarlyConnectCloseBeforeWriteReleasesReservation(t *testing.T) {
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		_, _ = io.WriteString(w, "ok")
		w.(http.Flusher).Flush()
	}))
	server.EnableHTTP2 = true
	server.StartTLS()
	defer server.Close()

	client := newTestHTTP2Client(t, server, "", "")
	// Open and immediately close without writing/reading; each must release its H2 reservation.
	for range 32 {
		conn, err := client.DialContext(context.Background(), N.NetworkTCP, M.ParseSocksaddr("example.org:443"))
		require.NoError(t, err)
		require.NoError(t, conn.Close())
	}

	conn, err := client.DialContext(context.Background(), N.NetworkTCP, M.ParseSocksaddr("example.org:443"))
	require.NoError(t, err)
	defer conn.Close()
	buf := make([]byte, 2)
	_, err = io.ReadFull(conn, buf)
	require.NoError(t, err)
	require.Equal(t, "ok", string(buf))
}

func TestHTTP2EarlyConnectConcurrentCloseRace(t *testing.T) {
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		_, _ = io.Copy(w, r.Body)
	}))
	server.EnableHTTP2 = true
	server.StartTLS()
	defer server.Close()

	client := newTestHTTP2Client(t, server, "", "")
	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() {
			conn, err := client.DialContext(context.Background(), N.NetworkTCP, M.ParseSocksaddr("example.org:443"))
			if err != nil {
				return
			}
			var inner sync.WaitGroup
			inner.Go(func() {
				_, _ = conn.Write([]byte("race-payload"))
			})
			inner.Go(func() {
				buf := make([]byte, 16)
				_, _ = conn.Read(buf)
			})
			inner.Go(func() {
				_ = conn.Close()
			})
			inner.Wait()
		})
	}
	wg.Wait()
}

func TestHTTP2EarlyWriteDeadlineAndCancellation(t *testing.T) {
	started := make(chan struct{})
	stopped := make(chan struct{})
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(started)
		<-r.Context().Done()
		close(stopped)
	}))
	server.EnableHTTP2 = true
	server.StartTLS()
	defer server.Close()
	client := newTestHTTP2Client(t, server, "", "")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	conn, err := client.DialContext(ctx, N.NetworkTCP, M.ParseSocksaddr("example.org:443"))
	require.NoError(t, err)
	defer conn.Close()
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("missing CONNECT")
	}
	require.NoError(t, conn.SetWriteDeadline(time.Now().Add(100*time.Millisecond)))
	done := make(chan error, 1)
	go func() { _, err := conn.Write(make([]byte, 8<<20)); done <- err }()
	select {
	case err := <-done:
		require.ErrorIs(t, err, os.ErrDeadlineExceeded)
	case <-time.After(time.Second):
		t.Fatal("write blocked past deadline")
	}
	cancel()
	require.NoError(t, conn.SetReadDeadline(time.Now().Add(2*time.Second)))
	_, err = conn.Read(make([]byte, 1))
	require.ErrorIs(t, err, context.Canceled)
	select {
	case <-stopped:
	case <-time.After(time.Second):
		t.Fatal("CONNECT still active")
	}
}

func TestHTTP2EarlyEstablishedStreamSurvivesCancel(t *testing.T) {
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("a"))
		w.(http.Flusher).Flush()
		_, _ = io.CopyN(w, r.Body, 1)
	}))
	server.EnableHTTP2 = true
	server.StartTLS()
	defer server.Close()
	client := newTestHTTP2Client(t, server, "", "")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	conn, err := client.DialContext(ctx, N.NetworkTCP, M.ParseSocksaddr("example.org:443"))
	require.NoError(t, err)
	defer conn.Close()
	require.NoError(t, conn.SetDeadline(time.Now().Add(3*time.Second)))
	b := make([]byte, 1)
	_, err = io.ReadFull(conn, b)
	require.NoError(t, err)
	cancel()
	_, err = conn.Write([]byte("b"))
	require.NoError(t, err)
	_, err = io.ReadFull(conn, b)
	require.NoError(t, err)
	require.Equal(t, "b", string(b))
}

func TestHTTP2SyncRejectAtDial(t *testing.T) {
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
	}))
	server.EnableHTTP2 = true
	server.StartTLS()
	defer server.Close()
	client := newTestHTTP2Client(t, server, "", "")
	client.earlyConnect = false
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	conn, err := client.DialContext(ctx, N.NetworkTCP, M.ParseSocksaddr("example.org:443"))
	require.ErrorContains(t, err, "403")
	require.Nil(t, conn)
}
