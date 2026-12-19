//go:build with_udpx

package udpx

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"os"
	"testing"
	"time"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/udpx/internal/wire"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/stretchr/testify/require"
)

func credentials(t *testing.T) Security {
	dir := t.TempDir()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"localhost"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, pub, key)
	require.NoError(t, err)
	raw, err := x509.MarshalPKCS8PrivateKey(key)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(dir+"/cert", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600))
	require.NoError(t, os.WriteFile(dir+"/key", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: raw}), 0600))
	return Security{CertificatePath: dir + "/cert", CAPath: dir + "/cert", KeyPath: dir + "/key"}
}

type echo struct{ adapter.Router }

func (e echo) RouteConnectionEx(_ context.Context, c net.Conn, md adapter.InboundContext, _ N.CloseHandlerFunc) {
	defer c.Close()
	if md.Destination.String() != "example.org:443" {
		return
	}
	io.Copy(c, c)
}
func (e echo) RoutePacketConnectionEx(_ context.Context, c N.PacketConn, _ adapter.InboundContext, _ N.CloseHandlerFunc) {
	defer c.Close()
	for {
		b := buf.NewPacket()
		dst, err := c.ReadPacket(b)
		if err != nil {
			b.Release()
			return
		}
		if c.WritePacket(b, dst) != nil {
			return
		}
	}
}
func TestLoopback(t *testing.T) {
	sec := credentials(t)
	cfg, err := sec.config(true, "")
	require.NoError(t, err)
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	require.NoError(t, err)
	defer pc.Close()
	l, err := quic.Listen(pc, cfg, settings())
	require.NoError(t, err)
	defer l.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	srv := &server{ctx: ctx, router: echo{}}
	go func() {
		for {
			q, err := l.Accept(ctx)
			if err != nil {
				return
			}
			go srv.serve(q)
		}
	}()
	cc, err := sec.config(false, "localhost")
	require.NoError(t, err)
	clientFor := func(cfg *tls.Config) *client {
		return &client{ctx: ctx, cfg: cfg, dial: N.SystemDialer, addr: M.SocksaddrFromNet(pc.LocalAddr())}
	}
	dst := M.ParseSocksaddr("example.org:443")
	bad := cc.Clone()
	bad.ServerName = "wrong.invalid"
	_, err = clientFor(bad).DialContext(ctx, "tcp", dst)
	require.Error(t, err)
	bad = cc.Clone()
	bad.Certificates = nil
	_, err = clientFor(bad).DialContext(ctx, "tcp", dst)
	require.Error(t, err)
	c := clientFor(cc)
	conn, err := c.DialContext(ctx, "tcp", dst)
	require.NoError(t, err)
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(8 * time.Second))
	check := func() {
		payload := bytes.Repeat([]byte("hello"), 1024)
		_, err = conn.Write(payload)
		require.NoError(t, err)
		got := make([]byte, len(payload))
		_, err = io.ReadFull(conn, got)
		require.NoError(t, err)
		require.Equal(t, payload, got)
	}
	check()
	switched := false
	c.active.Range(func(k, v any) bool {
		q := k.(*quic.Conn)
		old := q.LocalAddr().String()
		require.NoError(t, c.migrate(ctx, q, v.(*paths)))
		check()
		require.NotEqual(t, old, q.LocalAddr().String())
		switched = true
		return false
	})
	require.True(t, switched)
	p, err := c.ListenPacket(ctx, dst)
	require.NoError(t, err)
	defer p.Close()
	p.SetDeadline(time.Now().Add(4 * time.Second))
	_, err = p.WriteTo(make([]byte, 1200), dst)
	require.ErrorIs(t, err, wire.ErrTooLarge)
	_, err = p.WriteTo([]byte("udp"), dst)
	require.NoError(t, err)
	b := make([]byte, 128)
	n, addr, err := p.ReadFrom(b)
	require.NoError(t, err)
	require.Equal(t, dst.String(), addr.String())
	require.Equal(t, "udp", string(b[:n]))
}

func TestRegistryLifecycle(t *testing.T) {
	ctx := t.Context()
	logger := log.NewNOPFactory().Logger()
	scope := adapter.NewScope(ctx, logger)
	defer scope.Close()
	sec := credentials(t)
	sec.FEC = true
	ir, or := inbound.NewRegistry(), outbound.NewRegistry()
	RegisterInbound(ir)
	RegisterOutbound(or)
	in, err := ir.Create(ctx, echo{}, logger, "test-in", Type, &InboundOptions{Security: sec})
	require.NoError(t, err)
	srv := in.(*server)
	require.NoError(t, srv.Start(adapter.StartStateStart, scope))
	addr := M.SocksaddrFromNet(srv.listener.UDPConn().LocalAddr())
	out, err := or.CreateOutbound(ctx, echo{}, logger, "test-out", Type, &OutboundOptions{Security: sec, ServerName: "localhost", ServerOptions: option.ServerOptions{Server: addr.AddrString(), ServerPort: addr.Port}})
	require.NoError(t, err)
	c := out.(*client)
	require.NoError(t, c.Start(adapter.StartStateStart, scope))
	conn, err := c.DialContext(ctx, "tcp", M.ParseSocksaddr("example.org:443"))
	require.NoError(t, err)
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	payload := bytes.Repeat([]byte("q"), 16000)
	_, err = conn.Write(payload)
	require.NoError(t, err)
	got := make([]byte, len(payload))
	_, err = io.ReadFull(conn, got)
	require.NoError(t, err)
	require.Equal(t, payload, got)
}
