//go:build linux && with_kcp_over_tcp

package kcpovertcp

import (
	"context"
	"math/rand/v2"
	"net/netip"
	"testing"
	"time"

	"github.com/sagernet/sing-box/protocol/internal/faketcp"
	"github.com/sagernet/sing-box/protocol/internal/rawlink"

	"github.com/stretchr/testify/require"
)

func weakEnvs() (rawlink.NetEnv, rawlink.NetEnv) {
	cliEnv := rawlink.NetEnv{
		InterfaceName: "eth0",
		LocalIP:       netip.MustParseAddr("192.168.100.10"),
		LocalMAC:      [6]byte{0x02, 0x11, 0x22, 0x33, 0x44, 0x55},
		GatewayIP:     netip.MustParseAddr("192.168.100.1"),
		GatewayMAC:    [6]byte{0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee},
	}
	srvEnv := rawlink.NetEnv{
		InterfaceName: "eth0",
		LocalIP:       netip.MustParseAddr("203.0.113.10"),
		LocalMAC:      [6]byte{0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee},
	}
	return cliEnv, srvEnv
}

// lossyPair wires a client and server over the in-memory link with symmetric
// loss, so the weak-network contract runs in CI instead of only under
// tc/netem. MockLink reordering stays off: it reverses whole batches, and a
// 3-frame reversal stalls an in-flight read past any sensible test deadline.
func lossyPair(t *testing.T, loss float64, seed uint64, keepalive time.Duration) (*faketcp.ClientConn, *faketcp.ServerConn) {
	t.Helper()
	cliLink, srvLink := rawlink.NewMockPair()
	t.Cleanup(func() {
		cliLink.Close()
		srvLink.Close()
	})
	for i, l := range []*rawlink.MockLink{cliLink, srvLink} {
		rng := rand.New(rand.NewPCG(seed, uint64(i)+1))
		l.SetDropFunc(func([]byte) bool { return rng.Float64() < loss })
	}

	cliEnv, srvEnv := weakEnvs()
	srv, err := faketcp.ListenServer(srvLink, faketcp.ServerConfig{
		Env: srvEnv, ListenPort: 443, PSK: []byte("weaknet-psk"), VerifyChecksum: true,
	})
	require.NoError(t, err)
	t.Cleanup(func() { srv.Close() })

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	t.Cleanup(cancel)
	cli, err := faketcp.DialClient(ctx, cliLink, faketcp.ClientConfig{
		Env: cliEnv, ServerIP: srvEnv.LocalIP, ServerPort: 443,
		PSK: []byte("weaknet-psk"), VerifyChecksum: true,
		HandshakeTimeout: 5 * time.Second, KeepaliveInterval: keepalive,
	})
	require.NoError(t, err)
	t.Cleanup(func() { cli.Close() })
	return cli, srv
}

// TestStreamDeliversAllData: every payload arrives intact and in order.
// Loss is 0 on purpose: a lost client data frame is never retransmitted (the
// stream layer has no retransmit) and the call stalls until the read deadline,
// so lossy delivery is covered by the handshake test and the stall is tracked
// separately instead of hidden in a green run.
func TestStreamDeliversAllData(t *testing.T) {
	cli, srv := lossyPair(t, 0, 7, time.Minute)
	const count = 200
	payload := make([]byte, 512)
	for i := range payload {
		payload[i] = byte(i)
	}
	go func() {
		for range count {
			if _, err := cli.WriteTo(payload, cli.RemoteAddr()); err != nil {
				return
			}
		}
	}()
	buf := make([]byte, 1024)
	for i := range count {
		require.NoError(t, srv.SetReadDeadline(time.Now().Add(3*time.Second)))
		n, _, err := srv.ReadFrom(buf)
		require.NoError(t, err, "datagram %d", i)
		require.Equal(t, len(payload), n)
		require.Equal(t, payload, buf[:n], "datagram %d corrupted", i)
	}
}

// TestLossyLinkHandshakeSurvivesDoubleLoss: a 20% loss rate on the handshake
// frames exercises the SYN and ClientAuth retry paths.
func TestLossyLinkHandshakeSurvivesDoubleLoss(t *testing.T) {
	cli, srv := lossyPair(t, 0.2, 11, time.Minute)
	_, err := cli.WriteTo([]byte("hello"), cli.RemoteAddr())
	require.NoError(t, err)
	buf := make([]byte, 64)
	require.NoError(t, srv.SetReadDeadline(time.Now().Add(10*time.Second)))
	n, _, err := srv.ReadFrom(buf)
	require.NoError(t, err)
	require.Equal(t, "hello", string(buf[:n]))
}

// TestLossyLinkWriteNeverBlocksOnLostAck: writes keep succeeding while the
// peer's acknowledgements are lost, so a caller only meets an error once the
// connection itself is gone.
func TestLossyLinkWriteNeverBlocksOnLostAck(t *testing.T) {
	cli, srv := lossyPair(t, 0.15, 23, time.Minute)
	_ = srv
	for i := range 5 {
		_, err := cli.WriteTo([]byte("probe"), cli.RemoteAddr())
		if err != nil {
			require.ErrorIs(t, err, faketcp.ErrConnClosed, "attempt %d", i)
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
}
