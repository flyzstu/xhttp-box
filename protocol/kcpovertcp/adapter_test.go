//go:build linux && with_kcp_over_tcp

package kcpovertcp

import (
	"context"
	"net"
	"testing"

	"github.com/sagernet/sing-box/protocol/kcpovertcp/internal/socks5"

	"github.com/stretchr/testify/require"
)

func TestOptions(t *testing.T) {
	base := Options{PSK: "0123456789abcdef", ServerName: "lab.example"}
	for _, mode := range []string{"client", "server"} {
		c, err := base.build(mode, "192.0.2.1", 40443, 0, "")
		require.NoError(t, err)
		require.Equal(t, 1, c.ConnNum)
		require.Equal(t, 1350, c.KCP.MTU)
	}
	for _, mutate := range []func(*Options){func(o *Options) { o.PSK = "" }, func(o *Options) { o.MTU = 9999 }, func(o *Options) { o.Data = 10 }, func(o *Options) { o.Mode = "bad" }} {
		o := base
		mutate(&o)
		_, err := o.build("client", "192.0.2.1", 40443, 1, "")
		require.Error(t, err)
	}
}

// TestAssociationRejectsTruncation feeds a datagram larger than the caller's
// buffer: the frame layer must report it instead of silently shortening it,
// because a truncated payload is indistinguishable from corrupt data.
func TestAssociationRejectsTruncation(t *testing.T) {
	a, b := net.Pipe()
	defer b.Close()
	assoc := &association{conn: a}
	defer assoc.Close()

	go func() {
		_, _ = b.Write([]byte{0, 6, 1, 192, 0, 2, 1, 0, 53, 't', 'o', 'o', 'b', 'i', 'g'})
	}()
	buf := make([]byte, 2)
	n, _, err := assoc.ReadFrom(buf)
	require.ErrorIs(t, err, socks5.ErrBufferTooSmall)
	require.Zero(t, n)
}

// TestUDPBindNoDestinationWithoutAssociation: an empty bind conn waits until
// closed instead of returning a truncated zero-length datagram or opening an
// association.
func TestUDPBindNoDestinationWithoutAssociation(t *testing.T) {
	pc := newUDPBindConn(context.Background(), func(context.Context, byte, string) (net.Conn, error) {
		t.Fatal("no association expected without a destination")
		return nil, nil
	})
	errCh := make(chan error, 1)
	go func() {
		buf := make([]byte, 8)
		_, _, err := pc.ReadFrom(buf)
		errCh <- err
	}()
	require.NoError(t, pc.Close())
	require.ErrorIs(t, <-errCh, net.ErrClosed)
}
