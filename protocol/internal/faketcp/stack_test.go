//go:build linux && (with_kcp_over_tcp || with_udpx)

package faketcp

import (
	"bytes"
	"context"
	"encoding/binary"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/sing-box/protocol/internal/crypto"
	"github.com/sagernet/sing-box/protocol/internal/packet"
	"github.com/sagernet/sing-box/protocol/internal/rawlink"
)

func TestOSStackHeaderRealismV4(t *testing.T) {
	for _, tc := range []struct {
		name        string
		fingerprint string
		wantTTL     uint8
		wantScale   int8
		wantSYNWin  uint16
	}{
		{"v4-chrome-windows", "chrome", 128, 8, packet.LinuxSYNWindowV4},
		{"v4-firefox-windows", "firefox", 128, 8, packet.LinuxSYNWindowV4},
		{"v4-safari-darwin", "safari", 64, 6, 65535},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cliLink, srvLink := rawlink.NewMockPair()
			defer cliLink.Close()
			defer srvLink.Close()
			cliEnv, srvEnv := testEnvs()

			var mu sync.Mutex
			var synRaw, synAckRaw []byte
			cliLink.SetOnWrite(func(raw []byte) {
				var pf packet.ParsedFrame
				if packet.ParseFrame(raw, true, &pf) == nil && pf.Flags == packet.FlagSYN {
					mu.Lock()
					if synRaw == nil {
						synRaw = append([]byte(nil), raw...)
					}
					mu.Unlock()
				}
			})
			srvLink.SetOnWrite(func(raw []byte) {
				var pf packet.ParsedFrame
				if packet.ParseFrame(raw, true, &pf) == nil && pf.Flags == (packet.FlagSYN|packet.FlagACK) {
					mu.Lock()
					if synAckRaw == nil {
						synAckRaw = append([]byte(nil), raw...)
					}
					mu.Unlock()
				}
			})

			srv, err := ListenServer(srvLink, ServerConfig{
				Env: srvEnv, ListenPort: 443, PSK: []byte("psk"), VerifyChecksum: true,
			})
			if err != nil {
				t.Fatalf("ListenServer: %v", err)
			}
			defer srv.Close()

			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			cli, err := DialClient(ctx, cliLink, ClientConfig{
				Env: cliEnv, ServerIP: srvEnv.LocalIP, ServerPort: 443, PSK: []byte("psk"),
				TLS:            crypto.TLSOptions{Fingerprint: tc.fingerprint},
				VerifyChecksum: true,
			})
			if err != nil {
				t.Fatalf("DialClient: %v", err)
			}
			defer cli.Close()

			mu.Lock()
			cSYN := synRaw
			sSYNACK := synAckRaw
			mu.Unlock()
			if len(cSYN) == 0 || len(sSYNACK) == 0 {
				t.Fatalf("missing SYN (%dB) or SYN-ACK (%dB)", len(cSYN), len(sSYNACK))
			}

			var cParsed, sParsed packet.ParsedFrame
			if err := packet.ParseFrame(cSYN, true, &cParsed); err != nil {
				t.Fatalf("ParseFrame(SYN): %v", err)
			}
			if got := cSYN[22]; got != tc.wantTTL {
				t.Errorf("client SYN TTL = %d, want %d", got, tc.wantTTL)
			}
			if cParsed.Window != tc.wantSYNWin {
				t.Errorf("client SYN Window = %d, want %d", cParsed.Window, tc.wantSYNWin)
			}
			cOffer := packet.ParseTCPOptions(cParsed.Options)
			if cOffer.Scale != tc.wantScale || !cOffer.SACK || cOffer.MSS != packet.MaxTCPPayload {
				t.Errorf("client SYN offer = %+v, want Scale=%d SACK=true MSS=%d", cOffer, tc.wantScale, packet.MaxTCPPayload)
			}

			if err := packet.ParseFrame(sSYNACK, true, &sParsed); err != nil {
				t.Fatalf("ParseFrame(SYN-ACK): %v", err)
			}
			if got := sSYNACK[22]; got != serverProfileLinux.ttl {
				t.Errorf("server SYN-ACK TTL = %d, want %d", got, serverProfileLinux.ttl)
			}
			if ipID := binary.BigEndian.Uint16(sSYNACK[18:20]); ipID != 0 {
				t.Errorf("server IPv4 SYN-ACK IP ID = %d, want 0 (Linux kernel behavior)", ipID)
			}
			if sParsed.Window != packet.LinuxSYNWindowV4 {
				t.Errorf("server IPv4 SYN-ACK window = %d, want %d", sParsed.Window, packet.LinuxSYNWindowV4)
			}
			sOffer := packet.ParseTCPOptions(sParsed.Options)
			if sOffer.Scale != 7 || !sOffer.SACK || sOffer.MSS != packet.MaxTCPPayload {
				t.Errorf("server SYN-ACK offer = %+v, want Scale=7 SACK=true MSS=%d", sOffer, packet.MaxTCPPayload)
			}
			// Linux SYN-ACK option order: MSS (4B), NOP,NOP,SACKPerm (4B), NOP,WScale (4B).
			if len(sParsed.Options) != 12 || sParsed.Options[0] != 2 || sParsed.Options[6] != 4 || sParsed.Options[9] != 3 {
				t.Errorf("server SYN-ACK options not in Linux order: %x", sParsed.Options)
			}
		})
	}
}

func TestServerSYNACKEchoesOnlyOfferedOptions(t *testing.T) {
	cliLink, srvLink := rawlink.NewMockPair()
	defer cliLink.Close()
	defer srvLink.Close()
	cliEnv, srvEnv := testEnvs()

	srv, err := ListenServer(srvLink, ServerConfig{
		Env: srvEnv, ListenPort: 443, PSK: []byte("psk"), VerifyChecksum: true,
	})
	if err != nil {
		t.Fatalf("ListenServer: %v", err)
	}
	defer srv.Close()

	// Send a bare SYN with ONLY MSS (no SACK, no WScale).
	tpl := packet.NewHeaderTemplate(cliEnv.LocalMAC[:], srvEnv.LocalMAC[:], cliEnv.LocalIP, srvEnv.LocalIP, 43210, 443)
	var synBuf [packet.MaxFrameSize]byte
	mssOnly := []byte{0x02, 0x04, 0x05, 0xB4}
	n := tpl.BuildSYNWithOpts(synBuf[:], 1000, 64240, mssOnly, 1)
	if err := cliLink.WritePacketData(synBuf[:n]); err != nil {
		t.Fatalf("WritePacketData: %v", err)
	}

	raw, err := cliLink.ZeroCopyReadPacketData()
	if err != nil {
		t.Fatalf("ReadPacketData: %v", err)
	}
	var pf packet.ParsedFrame
	if err := packet.ParseFrame(raw, true, &pf); err != nil {
		t.Fatalf("ParseFrame: %v", err)
	}
	if pf.Flags != packet.FlagSYN|packet.FlagACK {
		t.Fatalf("reply flags = 0x%x, want SYN|ACK", pf.Flags)
	}
	offer := packet.ParseTCPOptions(pf.Options)
	if offer.MSS != 1460 || offer.SACK || offer.Scale != -1 {
		t.Errorf("server SYN-ACK should echo only MSS, got %+v (raw opts=%x)", offer, pf.Options)
	}
	if len(pf.Options) != 4 {
		t.Errorf("server SYN-ACK option length = %d, want 4", len(pf.Options))
	}
}

func TestTCPWindowAutoTuningGrowth(t *testing.T) {
	var wt tcpWindowTracker
	wt.init(64128, 3<<20, 7)

	if got := wt.windowBytes(); got != 64128 {
		t.Fatalf("initial windowBytes = %d, want 64128", got)
	}
	w0 := wt.advertise(0, 1024, 0)
	if w0 == 0 || w0 > 600 {
		t.Fatalf("initial scaled window = %d, want ~501", w0)
	}

	// Simulate receiving ~2 MiB of data -> window should auto-tune smoothly up to 3 MiB.
	for i := 0; i < 1600; i++ {
		wt.onRecv(1350)
	}
	if got := wt.windowBytes(); got != 3<<20 {
		t.Errorf("auto-tuned windowBytes = %d, want %d", got, 3<<20)
	}
	w1 := wt.advertise(0, 1024, 1000)
	if w1 <= w0 {
		t.Errorf("expected scaled window to grow: w0=%d, w1=%d", w0, w1)
	}

	// Without peer WScale, window must clamp to <= 65535.
	var noScale tcpWindowTracker
	noScale.init(262656, 16<<20, 8)
	noScale.setNegotiatedScale(8, -1)
	if noScale.windowBytes() > 65535 {
		t.Errorf("unscaled windowBytes = %d, want <= 65535", noScale.windowBytes())
	}
}

func TestTCPWindowAdvertiseAccountsForUnreadAndQueue(t *testing.T) {
	var wt tcpWindowTracker
	wt.init(1<<20, 4<<20, 8)
	base := wt.advertise(0, 1024, 100)
	if base == 0 {
		t.Fatal("advertise returned 0")
	}
	wt.onRecv(1 << 18) // quarter of current window
	withUnread := wt.advertise(0, 1024, 100)
	if withUnread >= base {
		t.Errorf("window with unread bytes = %d, want < base %d", withUnread, base)
	}
	// After the unread bytes are accounted for once, advertise recovers.
	after := wt.advertise(0, 1024, 100)
	if after <= withUnread {
		t.Errorf("window after draining unread = %d, want > %d", after, withUnread)
	}
	// Queue occupancy reduces the advertised window without underflowing.
	queued := wt.advertise(1024, 1024, 100)
	if queued == 0 || queued > after {
		t.Errorf("window with full rx queue = %d, want in (0, %d]", queued, after)
	}
}

func TestTLSFlightProfileEndToEnd(t *testing.T) {
	cliLink, srvLink := rawlink.NewMockPair()
	defer cliLink.Close()
	defer srvLink.Close()
	cliEnv, srvEnv := testEnvs()

	srv, err := ListenServer(srvLink, ServerConfig{
		Env: srvEnv, ListenPort: 443, PSK: []byte("tls-profile-psk"), Cipher: "aes-256-gcm",
		TLS:            crypto.TLSOptions{Enabled: true, ServerNames: []string{"www.microsoft.com"}},
		VerifyChecksum: true,
	})
	if err != nil {
		t.Fatalf("ListenServer: %v", err)
	}
	defer srv.Close()

	srv.SetTLSFlights([]crypto.TLSFlightProfile{{
		CipherSuite: 0x1301,
		HasCCS:      true,
		RecordSizes: []int{888, 1234, 567},
	}})
	if srv.TLSFlightCount() != 1 {
		t.Fatalf("TLSFlightCount = %d, want 1", srv.TLSFlightCount())
	}

	var mu sync.Mutex
	var authSegs [][]byte
	srvLink.SetOnWrite(func(raw []byte) {
		var pf packet.ParsedFrame
		if packet.ParseFrame(raw, false, &pf) == nil && len(pf.Payload) > 0 {
			mu.Lock()
			if len(authSegs) < 4 {
				authSegs = append(authSegs, append([]byte(nil), pf.Payload...))
			}
			mu.Unlock()
		}
	})

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	cli, err := DialClient(ctx, cliLink, ClientConfig{
		Env: cliEnv, ServerIP: srvEnv.LocalIP, ServerPort: 443, PSK: []byte("tls-profile-psk"), Cipher: "aes-256-gcm",
		TLS:            crypto.TLSOptions{Enabled: true, SNI: "www.microsoft.com", Fingerprint: "chrome"},
		VerifyChecksum: true,
	})
	if err != nil {
		t.Fatalf("DialClient: %v", err)
	}
	defer cli.Close()

	// Verify bidirectional data flows cleanly after sampled TLS handshake.
	msg := bytes.Repeat([]byte{0x77}, 1024)
	if _, err := cli.WriteTo(msg, cli.RemoteAddr()); err != nil {
		t.Fatalf("WriteTo: %v", err)
	}
	buf := make([]byte, 1600)
	n, from, err := srv.ReadFrom(buf)
	if err != nil || !bytes.Equal(buf[:n], msg) {
		t.Fatalf("srv.ReadFrom mismatch: n=%d err=%v", n, err)
	}
	if _, err := srv.WriteTo(msg, from); err != nil {
		t.Fatalf("srv.WriteTo: %v", err)
	}
	n, _, err = cli.ReadFrom(buf)
	if err != nil || !bytes.Equal(buf[:n], msg) {
		t.Fatalf("cli.ReadFrom mismatch: n=%d err=%v", n, err)
	}

	// Verify ServerHello flight carried our exact sampled record lengths [888, 1234, 567].
	mu.Lock()
	var full bytes.Buffer
	for _, s := range authSegs {
		full.Write(s)
	}
	mu.Unlock()
	raw := full.Bytes()
	var appLens []int
	for len(raw) >= 5 && len(appLens) < 3 {
		rt := raw[0]
		rl := int(binary.BigEndian.Uint16(raw[3:5]))
		if 5+rl > len(raw) {
			break
		}
		if rt == crypto.TLSRecordAppData {
			appLens = append(appLens, rl)
		}
		raw = raw[5+rl:]
	}
	want := []int{888, 1234, 567}
	if len(appLens) != len(want) || appLens[0] != want[0] || appLens[1] != want[1] || appLens[2] != want[2] {
		t.Errorf("observed AppData record lengths = %v, want %v", appLens, want)
	}
}
