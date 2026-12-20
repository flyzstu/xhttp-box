//go:build linux && with_udpx

package udpx

import (
	"bytes"
	"context"
	"crypto/rand"
	"io"
	"testing"
	"time"

	"github.com/sagernet/sing-box/protocol/internal/crypto"
	"github.com/sagernet/sing-box/protocol/internal/faketcp"
	"github.com/sagernet/sing-box/protocol/internal/rawlink"
)

func TestFakeTCPCarrierLoopbackBrutal(t *testing.T) {
	cLink, sLink := rawlink.NewMockPair()
	defer cLink.Close()
	defer sLink.Close()

	clientEnv := rawlink.NetEnv{
		InterfaceName: "mock0",
		LocalIP:       [4]byte{10, 0, 0, 2},
		LocalMAC:      [6]byte{0x02, 0, 0, 0, 0, 2},
		GatewayMAC:    [6]byte{0x02, 0, 0, 0, 0, 1},
	}
	serverEnv := rawlink.NetEnv{
		InterfaceName: "mock0",
		LocalIP:       [4]byte{10, 0, 0, 1},
		LocalMAC:      [6]byte{0x02, 0, 0, 0, 0, 1},
		GatewayMAC:    [6]byte{0x02, 0, 0, 0, 0, 2},
	}

	psk := []byte("udpx-faketcp-test-psk-0123456789")
	sc, err := faketcp.ListenServer(sLink, faketcp.ServerConfig{
		Env:            serverEnv,
		ListenPort:     58443,
		PSK:            psk,
		Cipher:         "chacha20-poly1305",
		TLS:            crypto.TLSOptions{Enabled: true, ServerNames: []string{"cache1-hkg1.steamcontent.com"}},
		VerifyChecksum: true,
		PendingLimit:   64,
		PendingTimeout: 5 * time.Second,
		SessionTimeout: 30 * time.Second,
	})
	if err != nil {
		t.Fatalf("ListenServer: %v", err)
	}
	defer sc.Close()

	mux := faketcp.NewClientMux(cLink, false)
	defer mux.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	fc, err := faketcp.DialClientOnMux(ctx, mux, faketcp.ClientConfig{
		Env:               clientEnv,
		ServerIP:          serverEnv.LocalIP,
		ServerPort:        58443,
		PSK:               psk,
		Cipher:            "chacha20-poly1305",
		TLS:               crypto.TLSOptions{Enabled: true, SNI: "cache1-hkg1.steamcontent.com"},
		VerifyChecksum:    true,
		KeepaliveInterval: 5 * time.Second,
		HandshakeTimeout:  5 * time.Second,
	})
	if err != nil {
		t.Fatalf("DialClientOnMux: %v", err)
	}
	defer fc.Close()

	cPacketIO := newFakeTCPClientLink(fc)
	defer cPacketIO.Close()

	sPacketIO := newFakeTCPServerLink(sc, fc.LocalAddr(), nil)
	defer sPacketIO.Close()

	go func() {
		var buf [2048]byte
		for {
			n, _, rerr := sc.ReadFrom(buf[:])
			if rerr != nil {
				return
			}
			cp := make([]byte, n)
			copy(cp, buf[:n])
			sPacketIO.deliver(cp)
		}
	}()

	sTr, err := newSession(sPacketIO, false, false, "brutal")
	if err != nil {
		t.Fatalf("server newSession: %v", err)
	}
	defer sTr.Close()

	cTr, err := newSession(cPacketIO, true, false, "brutal")
	if err != nil {
		t.Fatalf("client newSession: %v", err)
	}
	defer cTr.Close()

	// Echo server stream
	errCh := make(chan error, 1)
	go func() {
		st, aerr := sTr.AcceptStream(ctx)
		if aerr != nil {
			errCh <- aerr
			return
		}
		defer st.Close()
		_, cerr := io.Copy(st, st)
		errCh <- cerr
	}()

	st, err := cTr.OpenStream(ctx)
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}
	defer st.Close()

	payload := make([]byte, 256*1024)
	if _, err := rand.Read(payload); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}

	writeDone := make(chan error, 1)
	go func() {
		_, werr := st.Write(payload)
		writeDone <- werr
	}()

	got := make([]byte, len(payload))
	if _, err := io.ReadFull(st, got); err != nil {
		t.Fatalf("ReadFull: %v", err)
	}
	if err := <-writeDone; err != nil {
		t.Fatalf("Write: %v", err)
	}
	if !bytes.Equal(payload, got) {
		t.Fatalf("echo mismatch")
	}
}
