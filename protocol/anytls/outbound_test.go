package anytls

import (
	"context"
	"crypto/tls"
	"encoding/pem"
	"io"
	"net"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/transport/anytls"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

type echoHandler struct{}

func (echoHandler) NewConnectionEx(_ context.Context, c net.Conn, _, _ M.Socksaddr, _ N.CloseHandlerFunc) {
	defer c.Close()
	_, _ = io.Copy(c, c)
}

// Exercise the consumer's metadata adapter on both the first and reused stream.
func TestAnyTLSOutboundReuse(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	logger := log.NewNOPFactory().Logger()
	seed := httptest.NewTLSServer(nil)
	cert := seed.TLS.Certificates[0]
	root := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: seed.Certificate().Raw})
	seed.Close()
	ln, err := tls.Listen("tcp4", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	require.NoError(t, err)
	defer ln.Close()
	svc, err := anytls.NewMultiService[string](anytls.ServiceOptions{
		PaddingScheme: anytls.DefaultPaddingScheme,
		Handler:       echoHandler{},
		Logger:        logger,
	})
	require.NoError(t, err)
	require.NoError(t, svc.UpdateUsers([]string{"test"}, []string{"loopback"}))
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			wg.Add(1)
			go func(conn net.Conn) {
				defer wg.Done()
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
				_ = svc.NewConnection(ctx, conn, M.SocksaddrFromNet(conn.RemoteAddr()), nil)
			}(c)
		}
	}()
	addr := M.SocksaddrFromNet(ln.Addr())
	var opts option.AnyTLSOutboundOptions
	opts.Server, opts.ServerPort = addr.Addr.String(), addr.Port
	opts.Password = "loopback"
	opts.TLS = &option.OutboundTLSOptions{Enabled: true, Certificate: []string{string(root)}}
	out, err := NewOutbound(ctx, nil, logger, "test", opts)
	require.NoError(t, err)
	require.Equal(t, "anytls", out.Type())
	scope := adapter.NewScope(ctx, logger)
	defer scope.Close()
	require.NoError(t, scope.Start("anytls", out.(adapter.Lifecycle), adapter.StartStateInitialize))
	echo := func(msg string) {
		c, err := out.DialContext(ctx, "tcp", M.ParseSocksaddr("echo.invalid:443"))
		require.NoError(t, err)
		require.NoError(t, c.SetDeadline(time.Now().Add(5*time.Second)))
		_, err = io.WriteString(c, msg)
		require.NoError(t, err)
		reply := make([]byte, len(msg))
		_, err = io.ReadFull(c, reply)
		require.NoError(t, err)
		require.Equal(t, msg, string(reply))
		require.NoError(t, c.Close())
	}
	echo("first")
	echo("reused")

	keeper := out.(adapter.IdleConnectionKeeper)
	keeper.CloseIdleConnections()
	echo("after-close-idle")

	keeper.SetKeepIdleConnections(false)
	echo("no-keep-idle")
	keeper.SetKeepIdleConnections(true)

	out.(adapter.InterfaceUpdateListener).InterfaceUpdated(ctx)
	echo("after-reset")

	require.NoError(t, scope.Close())
	_ = ln.Close()
	wg.Wait()
}
