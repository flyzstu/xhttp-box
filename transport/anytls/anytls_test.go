package anytls_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/transport/anytls"
	"github.com/sagernet/sing/common/auth"
	"github.com/sagernet/sing/common/bufio"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

type echoHandler struct{}

func (echoHandler) NewConnectionEx(_ context.Context, c net.Conn, _, _ M.Socksaddr, _ N.CloseHandlerFunc) {
	defer c.Close()
	_, _ = bufio.Copy(c, c)
}

type downloadHandler struct {
	payload []byte
}

func (h downloadHandler) NewConnectionEx(_ context.Context, c net.Conn, _, _ M.Socksaddr, _ N.CloseHandlerFunc) {
	defer c.Close()
	var trig [1]byte
	if _, err := io.ReadFull(c, trig[:]); err != nil {
		return
	}
	_, _ = bufio.Copy(c, bytes.NewReader(h.payload))
}

type userEchoHandler struct{}

func (userEchoHandler) NewConnectionEx(ctx context.Context, c net.Conn, _, _ M.Socksaddr, _ N.CloseHandlerFunc) {
	defer c.Close()
	u, _ := auth.UserFromContext[string](ctx)
	_, _ = io.WriteString(c, u)
}

type fallbackEchoHandler struct {
	called atomic.Bool
}

func (h *fallbackEchoHandler) NewConnectionEx(_ context.Context, c net.Conn, _, _ M.Socksaddr, _ N.CloseHandlerFunc) {
	h.called.Store(true)
	defer c.Close()
	buf := make([]byte, 16)
	n, _ := c.Read(buf)
	_, _ = c.Write(buf[:n])
}

type countingConn struct {
	net.Conn
	writes atomic.Int64
	smallW atomic.Int64
	reads  atomic.Int64
}

func (c *countingConn) Write(p []byte) (int, error) {
	c.writes.Add(1)
	if len(p) <= 128 {
		c.smallW.Add(1)
	}
	return c.Conn.Write(p)
}

func (c *countingConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.reads.Add(1)
	}
	return n, err
}

func newTestTLS(t testing.TB) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	seed := httptest.NewTLSServer(nil)
	roots := x509.NewCertPool()
	roots.AddCert(seed.Certificate())
	cert := seed.TLS.Certificates[0]
	seed.Close()
	return cert, roots
}

func exchangeConcurrent(c net.Conn, payload, dst []byte) error {
	errCh := make(chan error, 1)
	go func() {
		_, err := c.Write(payload)
		errCh <- err
	}()
	_, rerr := io.ReadFull(c, dst)
	werr := <-errCh
	if werr != nil {
		return werr
	}
	if rerr != nil {
		return rerr
	}
	if !bytes.Equal(payload, dst) {
		return io.ErrUnexpectedEOF
	}
	return nil
}

func TestPaddingSchemesAndLargePayloads(t *testing.T) {
	cert, roots := newTestTLS(t)
	largePayload := bytes.Repeat([]byte{0x5c}, 131073)

	for _, sc := range []struct {
		name   string
		scheme []byte
	}{
		{"stop0", []byte("stop=0")},
		{"default_stop8", anytls.DefaultPaddingScheme},
	} {
		t.Run(sc.name, func(t *testing.T) {
			ln, err := tls.Listen("tcp4", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13})
			require.NoError(t, err)
			ctx, cancel := context.WithCancel(context.Background())

			svc, err := anytls.NewService("secret", anytls.ServiceOptions{
				PaddingScheme: sc.scheme,
				Handler:       echoHandler{},
				Logger:        logger.NOP(),
			})
			require.NoError(t, err)

			var wg sync.WaitGroup
			wg.Go(func() {
				for {
					c, err := ln.Accept()
					if err != nil {
						return
					}
					wg.Go(func() {
						defer c.Close()
						_ = svc.NewConnection(ctx, c, M.SocksaddrFromNet(c.RemoteAddr()), nil)
					})
				}
			})

			dialer := tls.Dialer{NetDialer: &net.Dialer{Timeout: 5 * time.Second}, Config: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13}}
			cli, err := anytls.NewClient(anytls.ClientOptions{
				Password: "secret",
				DialOut: func(ctx context.Context) (net.Conn, error) {
					return dialer.DialContext(ctx, "tcp4", ln.Addr().String())
				},
				Logger: logger.NOP(),
			})
			require.NoError(t, err)
			t.Cleanup(func() {
				cancel()
				ln.Close()
				_ = cli.Close()
				wg.Wait()
			})

			for _, payload := range [][]byte{[]byte("cold-hello"), []byte("reused-hello"), largePayload} {
				c, err := cli.DialContext(ctx, M.ParseSocksaddr("echo.invalid:443"))
				require.NoError(t, err)
				require.NoError(t, c.SetDeadline(time.Now().Add(5*time.Second)))
				require.NoError(t, exchangeConcurrent(c, payload, make([]byte, len(payload))))
				require.NoError(t, c.Close())
			}
		})
	}
}

func TestDeadIdleSessionTransparentRetry(t *testing.T) {
	cert, roots := newTestTLS(t)
	ln, err := tls.Listen("tcp4", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13})
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(context.Background())

	svc, err := anytls.NewService("secret", anytls.ServiceOptions{
		PaddingScheme: []byte("stop=0"),
		Handler:       echoHandler{},
		Logger:        logger.NOP(),
	})
	require.NoError(t, err)

	var srvConnsMu sync.Mutex
	var srvConns []net.Conn
	var wg sync.WaitGroup
	wg.Go(func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			srvConnsMu.Lock()
			srvConns = append(srvConns, c)
			srvConnsMu.Unlock()
			wg.Go(func() {
				defer c.Close()
				_ = svc.NewConnection(ctx, c, M.SocksaddrFromNet(c.RemoteAddr()), nil)
			})
		}
	})

	var dials atomic.Int32
	dialer := tls.Dialer{NetDialer: &net.Dialer{Timeout: 5 * time.Second}, Config: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13}}
	cli, err := anytls.NewClient(anytls.ClientOptions{
		Password: "secret",
		DialOut: func(ctx context.Context) (net.Conn, error) {
			c, err := dialer.DialContext(ctx, "tcp4", ln.Addr().String())
			if err == nil {
				dials.Add(1)
			}
			return c, err
		},
		Logger: logger.NOP(),
	})
	require.NoError(t, err)
	t.Cleanup(func() {
		cancel()
		ln.Close()
		_ = cli.Close()
		wg.Wait()
	})

	c1, err := cli.DialContext(ctx, M.ParseSocksaddr("echo.invalid:443"))
	require.NoError(t, err)
	require.NoError(t, exchangeConcurrent(c1, []byte("first"), make([]byte, 5)))
	require.NoError(t, c1.Close())
	require.Equal(t, int32(1), dials.Load())

	c2, err := cli.DialContext(ctx, M.ParseSocksaddr("echo.invalid:443"))
	require.NoError(t, err)

	srvConnsMu.Lock()
	for _, sc := range srvConns {
		_ = sc.Close()
	}
	srvConnsMu.Unlock()
	time.Sleep(30 * time.Millisecond)

	require.NoError(t, c2.SetDeadline(time.Now().Add(5*time.Second)))
	recMsg := []byte("recovered-after-dead-idle")
	require.NoError(t, exchangeConcurrent(c2, recMsg, make([]byte, len(recMsg))))
	require.NoError(t, c2.Close())
	require.Equal(t, int32(2), dials.Load())
}

func TestMultiServiceFallbackAndServerSpeaksFirst(t *testing.T) {
	cert, roots := newTestTLS(t)
	ln, err := tls.Listen("tcp4", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13})
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(context.Background())

	fb := &fallbackEchoHandler{}
	svc, err := anytls.NewMultiService[string](anytls.ServiceOptions{
		PaddingScheme:   []byte("stop=0"),
		Handler:         userEchoHandler{},
		FallbackHandler: fb,
		Logger:          logger.NOP(),
	})
	require.NoError(t, err)
	require.NoError(t, svc.UpdateUsers([]string{"alice"}, []string{"pw-alice"}))

	var wg sync.WaitGroup
	wg.Go(func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			wg.Go(func() {
				defer c.Close()
				_ = svc.NewConnection(ctx, c, M.SocksaddrFromNet(c.RemoteAddr()), nil)
			})
		}
	})

	dialer := tls.Dialer{NetDialer: &net.Dialer{Timeout: 5 * time.Second}, Config: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13}}
	cli, err := anytls.NewClient(anytls.ClientOptions{
		Password: "pw-alice",
		DialOut: func(ctx context.Context) (net.Conn, error) {
			return dialer.DialContext(ctx, "tcp4", ln.Addr().String())
		},
		Logger: logger.NOP(),
	})
	require.NoError(t, err)
	t.Cleanup(func() {
		cancel()
		ln.Close()
		_ = cli.Close()
		wg.Wait()
	})

	// Server-speaks-first (Read before Write) + MultiService auth context
	for range 3 {
		c, err := cli.DialContext(ctx, M.ParseSocksaddr("user.invalid:443"))
		require.NoError(t, err)
		require.NoError(t, c.SetReadDeadline(time.Now().Add(3*time.Second)))
		got := make([]byte, 5)
		_, err = io.ReadFull(c, got)
		require.NoError(t, err)
		require.Equal(t, "alice", string(got))
		require.NoError(t, c.Close())
	}

	// Non-anytls probe triggers FallbackHandler cleanly
	rawConn, err := dialer.DialContext(ctx, "tcp4", ln.Addr().String())
	require.NoError(t, err)
	_, err = rawConn.Write([]byte("GET / HTTP/1.1\r\n"))
	require.NoError(t, err)
	reply := make([]byte, 16)
	_, err = io.ReadFull(rawConn, reply)
	require.NoError(t, err)
	require.Equal(t, "GET / HTTP/1.1\r\n", string(reply))
	require.True(t, fb.called.Load())
	_ = rawConn.Close()

	// Concurrent Reset + UpdateUsers stress under -race
	var stressWg sync.WaitGroup
	for range 4 {
		stressWg.Go(func() {
			for range 8 {
				c, err := cli.DialContext(ctx, M.ParseSocksaddr("user.invalid:443"))
				if err != nil {
					continue
				}
				_ = c.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
				got := make([]byte, 5)
				_, _ = io.ReadFull(c, got)
				_ = c.Close()
			}
		})
	}
	for range 8 {
		_ = svc.UpdateUsers([]string{"alice"}, []string{"pw-alice"})
		cli.Reset()
		time.Sleep(time.Millisecond)
	}
	stressWg.Wait()
}

func TestWireEfficiency1MiB(t *testing.T) {
	cert, roots := newTestTLS(t)
	payload1M := bytes.Repeat([]byte{0xab}, 1<<20)

	ln, err := tls.Listen("tcp4", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13})
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(context.Background())

	svc, err := anytls.NewService("pw", anytls.ServiceOptions{
		PaddingScheme: []byte("stop=0"),
		Handler:       downloadHandler{payload: payload1M},
		Logger:        logger.NOP(),
	})
	require.NoError(t, err)

	var srvCounter, cliCounter *countingConn
	var mu sync.Mutex
	var wg sync.WaitGroup
	wg.Go(func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			cc := &countingConn{Conn: c}
			mu.Lock()
			srvCounter = cc
			mu.Unlock()
			wg.Go(func() {
				defer cc.Close()
				_ = svc.NewConnection(ctx, cc, M.SocksaddrFromNet(cc.RemoteAddr()), nil)
			})
		}
	})

	dialer := tls.Dialer{NetDialer: &net.Dialer{Timeout: 5 * time.Second}, Config: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13}}
	cli, err := anytls.NewClient(anytls.ClientOptions{
		Password: "pw",
		DialOut: func(ctx context.Context) (net.Conn, error) {
			c, err := dialer.DialContext(ctx, "tcp4", ln.Addr().String())
			if err != nil {
				return nil, err
			}
			cc := &countingConn{Conn: c}
			mu.Lock()
			cliCounter = cc
			mu.Unlock()
			return cc, nil
		},
		Logger: logger.NOP(),
	})
	require.NoError(t, err)
	t.Cleanup(func() {
		cancel()
		ln.Close()
		_ = cli.Close()
		wg.Wait()
	})

	for i := 1; i <= 2; i++ {
		if i == 2 {
			cliCounter.writes.Store(0)
			cliCounter.smallW.Store(0)
			cliCounter.reads.Store(0)
			srvCounter.writes.Store(0)
			srvCounter.smallW.Store(0)
			srvCounter.reads.Store(0)
		}
		s, err := cli.DialContext(ctx, M.ParseSocksaddr("dl.invalid:443"))
		require.NoError(t, err)
		_, err = s.Write([]byte{'!'})
		require.NoError(t, err)
		n, err := bufio.Copy(io.Discard, s)
		require.NoError(t, err)
		require.Equal(t, int64(len(payload1M)), n)
		require.NoError(t, s.Close())
		time.Sleep(10 * time.Millisecond)
		if i == 2 {
			// Reused stream open must coalesce SYN+addr+payload into 1 write, and
			// TLS-aligned frames keep client reads well below the unaligned 98-115.
			require.Equal(t, int64(1), cliCounter.writes.Load())
			require.LessOrEqual(t, cliCounter.reads.Load(), int64(75))
		}
	}
}

func TestHedgedDialStalledAndFastFail(t *testing.T) {
	cert, roots := newTestTLS(t)
	ln, err := tls.Listen("tcp4", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13})
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(context.Background())

	svc, err := anytls.NewService("secret", anytls.ServiceOptions{
		PaddingScheme: []byte("stop=0"),
		Handler:       echoHandler{},
		Logger:        logger.NOP(),
	})
	require.NoError(t, err)

	var wg sync.WaitGroup
	wg.Go(func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			wg.Go(func() {
				defer c.Close()
				_ = svc.NewConnection(ctx, c, M.SocksaddrFromNet(c.RemoteAddr()), nil)
			})
		}
	})
	t.Cleanup(func() {
		cancel()
		ln.Close()
		wg.Wait()
	})

	dialer := tls.Dialer{NetDialer: &net.Dialer{Timeout: 5 * time.Second}, Config: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13}}

	t.Run("stalled_first_attempt_hedged", func(t *testing.T) {
		var attempts atomic.Int32
		var firstCanceled atomic.Bool
		cli, err := anytls.NewClient(anytls.ClientOptions{
			Password:        "secret",
			HedgedDialDelay: 60 * time.Millisecond,
			DialOut: func(dctx context.Context) (net.Conn, error) {
				n := attempts.Add(1)
				if n == 1 {
					select {
					case <-dctx.Done():
						firstCanceled.Store(true)
						return nil, dctx.Err()
					case <-time.After(2 * time.Second):
					}
				}
				return dialer.DialContext(dctx, "tcp4", ln.Addr().String())
			},
			Logger: logger.NOP(),
		})
		require.NoError(t, err)
		defer cli.Close()

		start := time.Now()
		c, err := cli.DialContext(ctx, M.ParseSocksaddr("echo.invalid:443"))
		require.NoError(t, err)
		require.Less(t, time.Since(start), 500*time.Millisecond)
		require.NoError(t, exchangeConcurrent(c, []byte("hedged-ok"), make([]byte, 9)))
		require.NoError(t, c.Close())
		require.Eventually(t, firstCanceled.Load, time.Second, 5*time.Millisecond)
		require.Equal(t, int32(2), attempts.Load())
	})

	t.Run("fast_fail_immediate_retry", func(t *testing.T) {
		var attempts atomic.Int32
		cli, err := anytls.NewClient(anytls.ClientOptions{
			Password:        "secret",
			HedgedDialDelay: 2 * time.Second,
			DialOut: func(dctx context.Context) (net.Conn, error) {
				if attempts.Add(1) == 1 {
					return nil, io.EOF
				}
				return dialer.DialContext(dctx, "tcp4", ln.Addr().String())
			},
			Logger: logger.NOP(),
		})
		require.NoError(t, err)
		defer cli.Close()

		start := time.Now()
		c, err := cli.DialContext(ctx, M.ParseSocksaddr("echo.invalid:443"))
		require.NoError(t, err)
		require.Less(t, time.Since(start), 500*time.Millisecond)
		require.NoError(t, exchangeConcurrent(c, []byte("retry-ok"), make([]byte, 8)))
		require.NoError(t, c.Close())
		require.Equal(t, int32(2), attempts.Load())
	})
}

// dropSecondStreamHandler closes the underlying server TCP connection the
// moment the second stream arrives on the first session, simulating a silent
// half-dead idle connection where client Write succeeded into local socket
// buffers but the peer resets before sending any response bytes.
type dropSecondStreamHandler struct {
	streamCount atomic.Int32
	dropConn    func()
}

func (h *dropSecondStreamHandler) NewConnectionEx(_ context.Context, c net.Conn, _, _ M.Socksaddr, _ N.CloseHandlerFunc) {
	if h.streamCount.Add(1) == 2 {
		h.dropConn()
		_ = c.Close()
		return
	}
	defer c.Close()
	_, _ = bufio.Copy(c, c)
}

func TestReusedStreamPreFirstByteRetryAfterWrite(t *testing.T) {
	cert, roots := newTestTLS(t)
	ln, err := tls.Listen("tcp4", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13})
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(context.Background())

	var firstSrvConn atomic.Pointer[net.Conn]
	handler := &dropSecondStreamHandler{
		dropConn: func() {
			if p := firstSrvConn.Load(); p != nil {
				_ = (*p).Close()
			}
		},
	}
	svc, err := anytls.NewService("secret", anytls.ServiceOptions{
		PaddingScheme: []byte("stop=0"),
		Handler:       handler,
		Logger:        logger.NOP(),
	})
	require.NoError(t, err)

	var wg sync.WaitGroup
	wg.Go(func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			firstSrvConn.CompareAndSwap(nil, &c)
			wg.Go(func() {
				defer c.Close()
				_ = svc.NewConnection(ctx, c, M.SocksaddrFromNet(c.RemoteAddr()), nil)
			})
		}
	})

	var dials atomic.Int32
	dialer := tls.Dialer{NetDialer: &net.Dialer{Timeout: 5 * time.Second}, Config: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13}}
	cli, err := anytls.NewClient(anytls.ClientOptions{
		Password: "secret",
		DialOut: func(dctx context.Context) (net.Conn, error) {
			c, err := dialer.DialContext(dctx, "tcp4", ln.Addr().String())
			if err == nil {
				dials.Add(1)
			}
			return c, err
		},
		Logger: logger.NOP(),
	})
	require.NoError(t, err)
	t.Cleanup(func() {
		cancel()
		ln.Close()
		_ = cli.Close()
		wg.Wait()
	})

	// Stream 1 warms session 1 and returns it to idle pool.
	c1, err := cli.DialContext(ctx, M.ParseSocksaddr("echo.invalid:443"))
	require.NoError(t, err)
	require.NoError(t, exchangeConcurrent(c1, []byte("warm1"), make([]byte, 5)))
	require.NoError(t, c1.Close())
	require.Equal(t, int32(1), dials.Load())

	// Stream 2 reuses session 1. Write succeeds locally, then server drops the
	// TCP connection before replying. Read must transparently replay on session 2.
	c2, err := cli.DialContext(ctx, M.ParseSocksaddr("echo.invalid:443"))
	require.NoError(t, err)
	require.NoError(t, c2.SetDeadline(time.Now().Add(5*time.Second)))
	msg := []byte("replay-after-write-reset")
	n, err := c2.Write(msg)
	require.NoError(t, err)
	require.Equal(t, len(msg), n)
	got := make([]byte, len(msg))
	_, err = io.ReadFull(c2, got)
	require.NoError(t, err)
	require.Equal(t, msg, got)
	require.NoError(t, c2.Close())
	require.Equal(t, int32(2), dials.Load())
}

func TestMinIdleSessionActivePrewarm(t *testing.T) {
	cert, roots := newTestTLS(t)
	ln, err := tls.Listen("tcp4", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13})
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(context.Background())

	svc, err := anytls.NewService("secret", anytls.ServiceOptions{
		PaddingScheme: []byte("stop=0"),
		Handler:       echoHandler{},
		Logger:        logger.NOP(),
	})
	require.NoError(t, err)

	var wg sync.WaitGroup
	wg.Go(func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			wg.Go(func() {
				defer c.Close()
				_ = svc.NewConnection(ctx, c, M.SocksaddrFromNet(c.RemoteAddr()), nil)
			})
		}
	})

	var dials atomic.Int32
	dialer := tls.Dialer{NetDialer: &net.Dialer{Timeout: 5 * time.Second}, Config: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13}}
	cli, err := anytls.NewClient(anytls.ClientOptions{
		Password:       "secret",
		MinIdleSession: 2,
		DialOut: func(dctx context.Context) (net.Conn, error) {
			c, err := dialer.DialContext(dctx, "tcp4", ln.Addr().String())
			if err == nil {
				dials.Add(1)
			}
			return c, err
		},
		Logger: logger.NOP(),
	})
	require.NoError(t, err)
	t.Cleanup(func() {
		cancel()
		ln.Close()
		_ = cli.Close()
		wg.Wait()
	})

	c1, err := cli.DialContext(ctx, M.ParseSocksaddr("echo.invalid:443"))
	require.NoError(t, err)
	require.NoError(t, exchangeConcurrent(c1, []byte("seed"), make([]byte, 4)))
	require.NoError(t, c1.Close())

	// Taking the sole idle session should trigger background prewarming up to MinIdleSession=2.
	c2, err := cli.DialContext(ctx, M.ParseSocksaddr("echo.invalid:443"))
	require.NoError(t, err)
	require.Eventually(t, func() bool { return dials.Load() >= 3 }, 2*time.Second, 10*time.Millisecond)
	require.NoError(t, exchangeConcurrent(c2, []byte("hot"), make([]byte, 3)))
	require.NoError(t, c2.Close())
}

func BenchmarkAnyTLS(b *testing.B) {
	cert, roots := newTestTLS(b)
	stop0 := []byte("stop=0")

	for _, tc := range []struct {
		name       string
		size       int
		persistent bool
	}{
		{"Reuse64B", 64, false},
		{"Stream64K", 65536, true},
		{"Stream256K", 262144, true},
	} {
		b.Run(tc.name, func(b *testing.B) {
			ln, err := tls.Listen("tcp4", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13})
			if err != nil {
				b.Fatal(err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			svc, err := anytls.NewService("pw", anytls.ServiceOptions{PaddingScheme: stop0, Handler: echoHandler{}, Logger: logger.NOP()})
			if err != nil {
				b.Fatal(err)
			}
			var wg sync.WaitGroup
			wg.Go(func() {
				for {
					c, err := ln.Accept()
					if err != nil {
						return
					}
					wg.Go(func() {
						defer c.Close()
						_ = svc.NewConnection(ctx, c, M.SocksaddrFromNet(c.RemoteAddr()), nil)
					})
				}
			})

			dialer := tls.Dialer{NetDialer: &net.Dialer{Timeout: 5 * time.Second}, Config: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13}}
			cli, err := anytls.NewClient(anytls.ClientOptions{
				Password: "pw",
				DialOut: func(ctx context.Context) (net.Conn, error) {
					return dialer.DialContext(ctx, "tcp4", ln.Addr().String())
				},
				Logger: logger.NOP(),
			})
			if err != nil {
				b.Fatal(err)
			}
			b.Cleanup(func() {
				cancel()
				ln.Close()
				_ = cli.Close()
				wg.Wait()
			})

			src := bytes.Repeat([]byte{0xa5}, tc.size)
			dst := make([]byte, tc.size)
			c, err := cli.DialContext(ctx, M.ParseSocksaddr("echo.invalid:443"))
			if err != nil {
				b.Fatal(err)
			}
			if err := exchangeConcurrent(c, src, dst); err != nil {
				b.Fatal(err)
			}
			if !tc.persistent {
				_ = c.Close()
			}

			b.ReportAllocs()
			b.SetBytes(int64(tc.size * 2))
			b.ResetTimer()
			for range b.N {
				if !tc.persistent {
					c, err = cli.DialContext(ctx, M.ParseSocksaddr("echo.invalid:443"))
					if err != nil {
						b.Fatal(err)
					}
				}
				if err := exchangeConcurrent(c, src, dst); err != nil {
					b.Fatal(err)
				}
				if !tc.persistent {
					_ = c.Close()
				}
			}
			b.StopTimer()
			if tc.persistent {
				_ = c.Close()
			}
		})
	}
}
