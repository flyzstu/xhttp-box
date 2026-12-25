package v2rayxhttp

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	commonTLS "github.com/sagernet/sing-box/common/tls"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json/badoption"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

type echoTransportHandler struct{}

func (echoTransportHandler) NewConnectionEx(_ context.Context, conn net.Conn, _ M.Socksaddr, _ M.Socksaddr, onClose N.CloseHandlerFunc) {
	go func() {
		defer func() {
			_ = conn.Close()
			if onClose != nil {
				onClose(nil)
			}
		}()
		_, _ = io.Copy(conn, conn)
	}()
}

var _ adapter.V2RayServerTransportHandler = echoTransportHandler{}

func TestServerRejectsDuplicateGET(t *testing.T) {
	ctx := t.Context()
	server, err := NewServer(ctx, logger.NOP(), option.V2RayXHTTPOptions{
		Path: "/xhttp",
		Mode: "packet-up",
	}, nil, echoTransportHandler{})
	require.NoError(t, err)

	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	defer ln.Close()
	go func() { _ = server.Serve(ln) }()
	defer server.Close()

	baseURL := "http://" + ln.Addr().String() + "/xhttp"
	sessionID := "dup-get-session-01"
	httpClient := &http.Client{Timeout: 5 * time.Second}
	padReferer := "https://example.invalid/?x_padding=" + string(bytes.Repeat([]byte{'x'}, 128))

	// Open first legitimate GET stream on sessionID.
	req1, err := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+"/"+sessionID, nil)
	require.NoError(t, err)
	req1.Header.Set("Referer", padReferer)
	resp1, err := httpClient.Do(req1)
	require.NoError(t, err)
	defer resp1.Body.Close()
	require.Equal(t, http.StatusOK, resp1.StatusCode)

	// Send duplicate GET on the same active sessionID -> must return 403 Forbidden.
	req2, err := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+"/"+sessionID, nil)
	require.NoError(t, err)
	req2.Header.Set("Referer", padReferer)
	resp2, err := httpClient.Do(req2)
	require.NoError(t, err)
	_ = resp2.Body.Close()
	require.Equal(t, http.StatusForbidden, resp2.StatusCode)

	// Verify first stream is still healthy and echoes uplink packet.
	postReq, err := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+"/"+sessionID+"/0", bytes.NewReader([]byte("alive")))
	require.NoError(t, err)
	postReq.Header.Set("Referer", padReferer)
	postResp, err := httpClient.Do(postReq)
	require.NoError(t, err)
	_ = postResp.Body.Close()
	require.Equal(t, http.StatusOK, postResp.StatusCode)

	got := make([]byte, 5)
	_, err = io.ReadFull(resp1.Body, got)
	require.NoError(t, err)
	require.Equal(t, "alive", string(got))
}

func TestUplinkOPTIONSAndCORSPreflight(t *testing.T) {
	ctx := t.Context()

	t.Run("cors_preflight_still_200", func(t *testing.T) {
		server, err := NewServer(ctx, logger.NOP(), option.V2RayXHTTPOptions{Path: "/xhttp"}, nil, echoTransportHandler{})
		require.NoError(t, err)
		defer server.Close()

		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodOptions, "http://example.invalid/xhttp/sess/0", nil)
		req.Header.Set("Origin", "https://app.example")
		req.Header.Set("Access-Control-Request-Method", http.MethodPost)
		server.ServeHTTP(rec, req)
		require.Equal(t, http.StatusOK, rec.Code)
	})

	for _, mode := range []string{"packet-up", "stream-up", "stream-one"} {
		t.Run("uplink_options_"+mode, func(t *testing.T) {
			server, err := NewServer(ctx, logger.NOP(), option.V2RayXHTTPOptions{
				Path: "/xhttp",
				Mode: mode,
			}, nil, echoTransportHandler{})
			require.NoError(t, err)

			ln, err := net.Listen("tcp4", "127.0.0.1:0")
			require.NoError(t, err)
			defer ln.Close()
			go func() { _ = server.Serve(ln) }()
			defer server.Close()

			client, err := NewClient(ctx, N.SystemDialer, M.SocksaddrFromNet(ln.Addr()), option.V2RayXHTTPOptions{
				Path:             "/xhttp",
				Mode:             mode,
				UplinkHTTPMethod: http.MethodOptions,
			}, nil)
			require.NoError(t, err)
			defer client.Close()

			conn, err := client.DialContext(ctx)
			require.NoError(t, err)
			defer conn.Close()

			msg := []byte("options-uplink-" + mode)
			_, err = conn.Write(msg)
			require.NoError(t, err)
			reply := make([]byte, len(msg))
			_, err = io.ReadFull(conn, reply)
			require.NoError(t, err)
			require.Equal(t, msg, reply)
		})
	}
}

type failingThenWorkingRoundTripper struct {
	fail atomic.Bool
	id   int
}

func (f *failingThenWorkingRoundTripper) RoundTrip(*http.Request) (*http.Response, error) {
	if f.fail.Load() {
		return nil, net.ErrClosed
	}
	return &http.Response{
		StatusCode: http.StatusOK,
		Body:       io.NopCloser(bytes.NewReader([]byte("ok"))),
	}, nil
}

func TestXMuxRetiresFailedTransport(t *testing.T) {
	var created atomic.Int32
	manager := newXMuxManager(xmuxConfig{}, func() http.RoundTripper {
		id := int(created.Add(1))
		rt := &failingThenWorkingRoundTripper{id: id}
		if id == 1 {
			rt.fail.Store(true)
		}
		return rt
	})
	defer manager.Close()

	target := &clientTarget{
		config:     &config{uplinkMethod: http.MethodPost, path: "/xhttp", sessionPlacement: placementPath, seqPlacement: placementPath, dataPlacement: placementBody, paddingPlacement: placementQueryInHeader, paddingMethod: "repeat-x", paddingKey: "x_padding", padding: byteRange{100, 100}},
		xmux:       manager,
		requestURL: "http://example.invalid/xhttp",
	}

	c1 := manager.acquireConnection()
	require.NotNil(t, c1)
	err := target.sendPacket(t.Context(), c1, "sess", 0, nil, []byte("hi"), make([]byte, 128))
	require.ErrorIs(t, err, net.ErrClosed)
	manager.doneConnection(c1)

	// Next acquire must receive a fresh transport instead of reusing broken c1.
	c2 := manager.acquireConnection()
	require.NotNil(t, c2)
	require.NotSame(t, c1, c2)
	err = target.sendPacket(t.Context(), c2, "sess", 0, nil, []byte("hi"), make([]byte, 128))
	require.NoError(t, err)
	manager.doneConnection(c2)
	require.Equal(t, int32(2), created.Load())
}

func TestH2ParamsConfigAndValidation(t *testing.T) {
	_, err := newConfig(option.V2RayXHTTPOptions{
		H2Params: option.V2RayXHTTPH2ParamsOptions{MaxConcurrentStreams: -1},
	})
	require.Error(t, err)

	cfg, err := newConfig(option.V2RayXHTTPOptions{
		H2Params: option.V2RayXHTTPH2ParamsOptions{
			MaxConcurrentStreams:          256,
			StrictMaxConcurrentRequests:   true,
			MaxDecoderHeaderTableSize:     65536,
			MaxEncoderHeaderTableSize:     65536,
			MaxReadFrameSize:              32768,
			MaxReceiveBufferPerConnection: 2 << 20,
			MaxReceiveBufferPerStream:     1 << 20,
			SendPingTimeout:               badoption.Duration(20 * time.Second),
			PingTimeout:                   badoption.Duration(10 * time.Second),
			WriteByteTimeout:              badoption.Duration(5 * time.Second),
			PermitProhibitedCipherSuites:  true,
		},
	})
	require.NoError(t, err)

	h2 := cfg.buildHTTP2Config(&http.HTTP2Config{PingTimeout: 15 * time.Second})
	require.Equal(t, 256, h2.MaxConcurrentStreams)
	require.True(t, h2.StrictMaxConcurrentRequests)
	require.Equal(t, 65536, h2.MaxDecoderHeaderTableSize)
	require.Equal(t, 65536, h2.MaxEncoderHeaderTableSize)
	require.Equal(t, 32768, h2.MaxReadFrameSize)
	require.Equal(t, 2<<20, h2.MaxReceiveBufferPerConnection)
	require.Equal(t, 1<<20, h2.MaxReceiveBufferPerStream)
	require.Equal(t, 20*time.Second, h2.SendPingTimeout)
	require.Equal(t, 10*time.Second, h2.PingTimeout)
	require.Equal(t, 5*time.Second, h2.WriteByteTimeout)
	require.True(t, h2.PermitProhibitedCipherSuites)
}

func TestClientALPNNegotiation(t *testing.T) {
	ctx := t.Context()
	seed := httptest.NewTLSServer(nil)
	cert := seed.TLS.Certificates[0]
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: seed.Certificate().Raw})
	seed.Close()

	// Use raw std tls.Listener on the server side so we can explicitly force
	// ALPN = ["h2"] vs ALPN = ["http/1.1"] while the client offers ["h2", "http/1.1"].
	for _, serverALPN := range []string{"h2", "http/1.1"} {
		t.Run("server_alpn_"+serverALPN, func(t *testing.T) {
			server, err := NewServer(ctx, logger.NOP(), option.V2RayXHTTPOptions{
				Path: "/xhttp",
				Mode: "packet-up",
				H2Params: option.V2RayXHTTPH2ParamsOptions{
					MaxConcurrentStreams: 128,
				},
			}, nil, echoTransportHandler{})
			require.NoError(t, err)

			ln, err := tls.Listen("tcp4", "127.0.0.1:0", &tls.Config{
				Certificates: []tls.Certificate{cert},
				NextProtos:   []string{serverALPN},
				MinVersion:   tls.VersionTLS13,
			})
			require.NoError(t, err)
			defer ln.Close()
			go func() { _ = server.Serve(ln) }()
			defer server.Close()

			tlsClient, err := commonTLS.NewClient(ctx, logger.NOP(), "127.0.0.1", option.OutboundTLSOptions{
				Enabled:     true,
				Certificate: []string{string(certPEM)},
				ALPN:        []string{"h2", "http/1.1"},
			})
			require.NoError(t, err)

			client, err := NewClient(ctx, N.SystemDialer, M.SocksaddrFromNet(ln.Addr()), option.V2RayXHTTPOptions{
				Path: "/xhttp",
				Mode: "packet-up",
				H2Params: option.V2RayXHTTPH2ParamsOptions{
					SendPingTimeout: badoption.Duration(25 * time.Second),
				},
			}, tlsClient)
			require.NoError(t, err)
			defer client.Close()

			conn, err := client.DialContext(ctx)
			require.NoError(t, err)
			defer conn.Close()

			msg := []byte("alpn-negotiated-" + serverALPN)
			_, err = conn.Write(msg)
			require.NoError(t, err)
			reply := make([]byte, len(msg))
			_, err = io.ReadFull(conn, reply)
			require.NoError(t, err)
			require.Equal(t, msg, reply)
		})
	}
}
