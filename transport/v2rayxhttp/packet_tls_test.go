package v2rayxhttp

import (
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/sagernet/sing-box/common/dialer"
	"github.com/sagernet/sing-box/common/tls"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"

	"github.com/stretchr/testify/require"
)

func packetTLSTarget(t testing.TB) (*clientTarget, *atomic.Int32) {
	t.Helper()
	count := new(atomic.Int32)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, err := io.Copy(io.Discard, r.Body); err != nil {
			t.Error(err)
		}
		w.WriteHeader(http.StatusOK)
	}))
	server.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			count.Add(1)
		}
	}
	server.StartTLS()
	t.Cleanup(server.Close)
	ctx := t.Context()
	addr := M.SocksaddrFromNet(server.Listener.Addr())
	cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	tlsConfig, err := tls.NewClient(ctx, logger.NOP(), addr.Addr.String(), option.OutboundTLSOptions{Enabled: true, Certificate: []string{string(cert)}, ALPN: []string{"http/1.1"}})
	require.NoError(t, err)
	d, err := dialer.NewDefault(ctx, option.DialerOptions{})
	require.NoError(t, err)
	cfg, err := newConfig(option.V2RayXHTTPOptions{Mode: "packet-up"})
	require.NoError(t, err)
	target, err := newClientTarget(d, addr, cfg, tlsConfig)
	require.NoError(t, err)
	t.Cleanup(target.xmux.Close)
	return target, count
}

func BenchmarkPacketTLSHTTP1(b *testing.B) {
	target, count := packetTLSTarget(b)
	transport := target.xmux.acquireRequest().transport
	payload := make([]byte, 16384)
	scratch := make([]byte, 4096)
	b.ReportAllocs()
	b.ResetTimer()
	for i := range b.N {
		if err := target.sendPacket(b.Context(), transport, "test", uint64(i), nil, payload, scratch); err != nil {
			b.Fatal(err)
		}
	}
	b.ReportMetric(float64(count.Load())/float64(b.N), "connections/op")
}

func TestPacketTLSHTTP1Reuse(t *testing.T) {
	target, count := packetTLSTarget(t)
	transport := target.xmux.acquireRequest().transport
	for i := range 5 {
		require.NoError(t, target.sendPacket(t.Context(), transport, "test", uint64(i), nil, []byte("packet"), nil))
	}
	require.EqualValues(t, 1, count.Load())
}
