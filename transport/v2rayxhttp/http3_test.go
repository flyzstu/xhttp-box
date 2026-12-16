//go:build with_quic

package v2rayxhttp_test

import (
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/sagernet/sing-box/common/tls"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/transport/v2rayxhttp"
	"github.com/sagernet/sing/common/logger"

	"github.com/stretchr/testify/require"
)

func TestXHTTPHTTP3(t *testing.T) {
	for _, mode := range []string{"stream-one", "stream-up", "packet-up"} {
		t.Run(mode, func(t *testing.T) {
			certificate, key, ca := interopCertificate(t)
			serverPort, proxyPort := interopPort(t), interopPort(t)
			targetPort, closeTarget := interopEchoServer(t)
			defer closeTarget()
			userID := interopUUID(t)
			xhttp := option.V2RayXHTTPOptions{
				Path: "/xhttp/", Mode: mode,
				QUIC: option.QUICOptions{
					HTTP2Options:            option.HTTP2Options{MaxConcurrentStreams: 8},
					DisablePathMTUDiscovery: true,
				},
			}

			startInteropBox(t, option.Options{
				Inbounds: []option.Inbound{{
					Type: C.TypeVMess,
					Options: &option.VMessInboundOptions{
						ListenOptions: interopListen(serverPort), Users: []option.VMessUser{{UUID: userID}},
						InboundTLSOptionsContainer: option.InboundTLSOptionsContainer{TLS: &option.InboundTLSOptions{Enabled: true, ServerName: "xhttp.test", CertificatePath: certificate, KeyPath: key, ALPN: []string{"h3"}}},
						Transport:                  interopTransportOptions(xhttp),
					},
				}},
				Outbounds: []option.Outbound{{Type: C.TypeDirect}},
			})
			startInteropBox(t, option.Options{
				Inbounds: []option.Inbound{{Type: C.TypeSOCKS, Options: &option.SocksInboundOptions{ListenOptions: interopListen(proxyPort)}}},
				Outbounds: []option.Outbound{{
					Type: C.TypeVMess,
					Options: &option.VMessOutboundOptions{
						ServerOptions: option.ServerOptions{Server: "127.0.0.1", ServerPort: serverPort}, UUID: userID, Security: "aes-128-gcm",
						OutboundTLSOptionsContainer: option.OutboundTLSOptionsContainer{TLS: &option.OutboundTLSOptions{Enabled: true, ServerName: "xhttp.test", CertificatePath: ca, ALPN: []string{"h3"}}},
						Transport:                   interopTransportOptions(xhttp),
					},
				}},
			})
			interopPingPong(t, proxyPort, targetPort)
		})
	}
}

func TestHTTP3ConcurrentServePacketClose(t *testing.T) {
	tlsConfig, err := tls.NewServer(t.Context(), logger.NOP(), option.InboundTLSOptions{
		Enabled: true, Insecure: true, ALPN: []string{"h3"},
	})
	require.NoError(t, err)
	defer tlsConfig.Close()
	for range 32 {
		server, err := v2rayxhttp.NewServer(t.Context(), logger.NOP(), option.V2RayXHTTPOptions{}, tlsConfig, nil)
		require.NoError(t, err)
		listener, err := net.ListenPacket("udp", "127.0.0.1:0")
		require.NoError(t, err)
		result := make(chan error, 1)
		started := make(chan struct{})
		go func() {
			close(started)
			result <- server.ServePacket(listener)
		}()
		<-started
		closeErr := server.Close()
		select {
		case err = <-result:
			_ = listener.Close()
			require.NoError(t, closeErr)
			require.ErrorIs(t, err, http.ErrServerClosed)
		case <-time.After(2 * time.Second):
			_ = listener.Close()
			t.Fatal("ServePacket did not exit after Close")
		}
	}
}
