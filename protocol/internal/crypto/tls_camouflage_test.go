//go:build linux && (with_kcp_over_tcp || with_udpx)

// Adapted from filefox/kcp-over-tcp v1.0.0 (AGPL-3.0), 2026-12-16. Local imports and build constraints.
package crypto

import (
	"bytes"
	"crypto/mlkem"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"sort"
	"strings"
	"testing"
	"time"
)

func TestTLSClientHelloParsedByStdlibCryptoTLS(t *testing.T) {
	psk := []byte("reality-style-psk")
	for _, fp := range []string{"chrome", "firefox", "safari"} {
		t.Run(fp, func(t *testing.T) {
			opts := TLSOptions{
				Enabled:     true,
				SNI:         "www.microsoft.com",
				ALPN:        []string{"h2", "http/1.1"},
				Fingerprint: fp,
			}
			_, chBytes, err := NewTLSClientHandshake(psk, 1001, 2002, opts)
			if err != nil {
				t.Fatalf("NewTLSClientHandshake(%s): %v", fp, err)
			}
			if fp == "chrome" {
				// Chrome 155 ClientHello (~1923..2019B across 2 TCP segments due to X25519MLKEM768,
				// trust_anchors, and BoringGREASEECH 144/176/208/240B payload family).
				if len(chBytes) < 1900 || len(chBytes) > 2050 {
					t.Fatalf("unexpected Chrome 155 ClientHello record length: %d bytes", len(chBytes))
				}
			} else if len(chBytes) > 1460 {
				t.Fatalf("ClientHello too large for single TCP segment: %d bytes", len(chBytes))
			}

			// Feed our camouflaged ClientHello into Go's real crypto/tls.Server and
			// verify stdlib parses SNI, ALPN, and TLS 1.3 version with zero format errors!
			c1, c2 := net.Pipe()
			defer c1.Close()
			defer c2.Close()

			var gotInfo *tls.ClientHelloInfo
			errStop := errors.New("captured")
			srv := tls.Server(c2, &tls.Config{
				GetConfigForClient: func(chi *tls.ClientHelloInfo) (*tls.Config, error) {
					gotInfo = chi
					return nil, errStop
				},
			})

			go func() {
				_, _ = c1.Write(chBytes)
				buf := make([]byte, 256)
				_, _ = c1.Read(buf)
			}()
			_ = c2.SetDeadline(time.Now().Add(2 * time.Second))
			err = srv.Handshake()
			if !errors.Is(err, errStop) {
				t.Fatalf("stdlib crypto/tls failed to parse ClientHello (%s): %v", fp, err)
			}
			if gotInfo == nil {
				t.Fatalf("GetConfigForClient was not invoked")
			}
			if gotInfo.ServerName != "www.microsoft.com" {
				t.Errorf("parsed SNI = %q, want www.microsoft.com", gotInfo.ServerName)
			}
			hasTLS13 := false
			for _, v := range gotInfo.SupportedVersions {
				if v == tls.VersionTLS13 {
					hasTLS13 = true
				}
			}
			if !hasTLS13 {
				t.Errorf("stdlib did not see TLS 1.3 in SupportedVersions: %x", gotInfo.SupportedVersions)
			}
			if len(gotInfo.SupportedProtos) < 2 || gotInfo.SupportedProtos[0] != "h2" {
				t.Errorf("unexpected ALPN: %v", gotInfo.SupportedProtos)
			}
		})
	}
}

func TestTLSHandshakeSNIAllowlistAndDataCamouflage(t *testing.T) {
	psk := []byte("tls-camouflage-psk")
	cliOpts := TLSOptions{
		Enabled:     true,
		SNI:         "www.apple.com",
		ALPN:        []string{"h2", "http/1.1"},
		Fingerprint: "chrome",
	}
	srvOpts := TLSOptions{
		Enabled:     true,
		ServerNames: []string{"www.apple.com", "www.microsoft.com"},
	}

	isnC, isnS := uint32(0x12345678), uint32(0x9ABCDEF0)
	ch, clientHello, err := NewTLSClientHandshake(psk, isnC, isnS, cliOpts)
	if err != nil {
		t.Fatalf("NewTLSClientHandshake: %v", err)
	}

	// Reject disallowed SNI
	if _, _, err := ServerHandleTLSClientHello(psk, isnC, isnS, clientHello, "aes-256-gcm", TLSOptions{
		Enabled:     true,
		ServerNames: []string{"only.allowed.example"},
	}); !errors.Is(err, ErrSNINotAllowed) {
		t.Fatalf("expected ErrSNINotAllowed, got %v", err)
	}

	// Reject replay under different isnS
	if _, _, err := ServerHandleTLSClientHello(psk, isnC, isnS+1, clientHello, "aes-256-gcm", srvOpts); !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("expected ErrAuthFailed on different isnS, got %v", err)
	}

	// Complete handshake
	serverFlight, srvCipher, err := ServerHandleTLSClientHello(psk, isnC, isnS, clientHello, "aes-256-gcm", srvOpts)
	if err != nil {
		t.Fatalf("ServerHandleTLSClientHello: %v", err)
	}
	if len(serverFlight) > 1460 {
		t.Fatalf("ServerHello flight too large for single segment: %d bytes", len(serverFlight))
	}

	cliCipher, err := ch.Complete(serverFlight, "aes-256-gcm")
	if err != nil {
		t.Fatalf("Complete: %v", err)
	}

	// Verify wire format looks like TLS 1.3 Application Data AND counter bytes are masked (not plaintext 00000001/00000002)
	var wire1, wire2, plain [1600]byte
	msg := []byte("secret kcp payload inside TLS 1.3 ApplicationData")
	n1, err := cliCipher.SealInto(wire1[:], msg)
	if err != nil {
		t.Fatalf("SealInto 1: %v", err)
	}
	n2, err := cliCipher.SealInto(wire2[:], msg)
	if err != nil {
		t.Fatalf("SealInto 2: %v", err)
	}

	if wire1[0] != TLSRecordAppData || wire1[1] != 0x03 || wire1[2] != 0x03 {
		t.Fatalf("wire1 does not start with TLS 1.3 AppData header: %x", wire1[:5])
	}
	if int(binary.BigEndian.Uint16(wire1[3:5])) != n1-5 {
		t.Fatalf("TLS record length mismatch: hdr=%d actual=%d", binary.BigEndian.Uint16(wire1[3:5]), n1-5)
	}
	// Counter bytes [5:13] must be masked (differ across packets even in high bytes [5:11])
	if bytes.Equal(wire1[5:11], wire2[5:11]) {
		t.Fatalf("counter header protection failed: high 6 bytes identical (%x)", wire1[5:11])
	}

	// Decrypt out of order (packet 2 then packet 1)
	out2, err := srvCipher.OpenInto(plain[:], wire2[:n2])
	if err != nil || !bytes.Equal(out2, msg) {
		t.Fatalf("OpenInto 2 failed: %v", err)
	}
	out1, err := srvCipher.OpenInto(plain[:], wire1[:n1])
	if err != nil || !bytes.Equal(out1, msg) {
		t.Fatalf("OpenInto 1 failed: %v", err)
	}
	// Replay rejected
	if _, err := srvCipher.OpenInto(plain[:], wire1[:n1]); !errors.Is(err, ErrReplay) {
		t.Fatalf("expected ErrReplay, got %v", err)
	}
	// Tampering TLS record header breaks AAD verification
	bad := append([]byte(nil), wire2[:n2]...)
	bad[1] = 0x04
	if _, err := srvCipher.OpenInto(plain[:], bad); err == nil {
		t.Fatalf("expected tampered TLS header to fail")
	}
}

func TestTLSSealOpenZeroAllocs(t *testing.T) {
	var k, hp [32]byte
	var iv [12]byte
	tx, _ := NewTLSSessionCipher("aes-256-gcm", k, iv, hp, k, iv, hp)
	rx, _ := NewTLSSessionCipher("aes-256-gcm", k, iv, hp, k, iv, hp)

	var wire [1600]byte
	var plain [1600]byte
	input := make([]byte, 1350)

	allocs := testing.AllocsPerRun(500, func() {
		n, err := tx.SealInto(wire[:], input)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := rx.OpenInto(plain[:], wire[:n]); err != nil {
			t.Fatal(err)
		}
	})
	if allocs != 0 {
		t.Errorf("TLS SealInto+OpenInto allocs = %v, want 0", allocs)
	}
}

func TestParseServerHelloFlightRejectsTruncatedBody(t *testing.T) {
	for _, hsLen := range []int{0, 1, 2 + NonceLen} {
		// Build a 5-byte TLS Handshake record header + 39-byte payload whose
		// inner handshake length is shorter than 2+NonceLen+1 (35 bytes).
		payload := make([]byte, 4+2+32+1)
		payload[0] = TLSHandshakeServerHello
		payload[1] = byte(hsLen >> 16)
		payload[2] = byte(hsLen >> 8)
		payload[3] = byte(hsLen)

		rec := make([]byte, 5+len(payload))
		rec[0] = TLSRecordHandshake
		rec[1] = 0x03
		rec[2] = 0x03
		binary.BigEndian.PutUint16(rec[3:5], uint16(len(payload)))
		copy(rec[5:], payload)

		_, err := parseServerHelloFlight(rec)
		if !errors.Is(err, ErrInvalidTLSRecord) {
			t.Fatalf("hsLen=%d: expected ErrInvalidTLSRecord, got %v", hsLen, err)
		}
	}
}

func BenchmarkTLSSealOpenAESGCM(b *testing.B) {
	var k, hp [32]byte
	var iv [12]byte
	tx, _ := NewTLSSessionCipher("aes-256-gcm", k, iv, hp, k, iv, hp)
	rx, _ := NewTLSSessionCipher("aes-256-gcm", k, iv, hp, k, iv, hp)
	var wire [1600]byte
	var plain [1600]byte
	input := make([]byte, 1350)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		n, _ := tx.SealInto(wire[:], input)
		_, _ = rx.OpenInto(plain[:], wire[:n])
	}
}

func isTestGREASE(v uint16) bool {
	return (v&0x0f0f) == 0x0a0a && (v>>8) == (v&0xff)
}

func computeClientHelloJA4(t *testing.T, record []byte) string {
	t.Helper()
	hs := record[5:]
	off := 4 + 2 + 32 // type+len+legacy_version+random
	sidLen := int(hs[off])
	off += 1 + sidLen
	csLen := int(binary.BigEndian.Uint16(hs[off : off+2]))
	off += 2
	var ciphers []uint16
	for i := 0; i < csLen; i += 2 {
		c := binary.BigEndian.Uint16(hs[off+i : off+i+2])
		if !isTestGREASE(c) {
			ciphers = append(ciphers, c)
		}
	}
	off += csLen
	compLen := int(hs[off])
	off += 1 + compLen
	extTotal := int(binary.BigEndian.Uint16(hs[off : off+2]))
	off += 2
	extsRaw := hs[off : off+extTotal]

	var extIDs []uint16
	var sigAlgs []uint16
	extCount := 0
	sniFlag := "i"
	firstALPN := "00"
	for len(extsRaw) >= 4 {
		et := binary.BigEndian.Uint16(extsRaw[0:2])
		el := int(binary.BigEndian.Uint16(extsRaw[2:4]))
		eb := extsRaw[4 : 4+el]
		extsRaw = extsRaw[4+el:]
		if isTestGREASE(et) {
			continue
		}
		extCount++
		if et != tlsExtServerName && et != tlsExtALPN {
			extIDs = append(extIDs, et)
		}
		switch et {
		case tlsExtServerName:
			sniFlag = "d"
		case tlsExtALPN:
			if len(eb) >= 4 {
				pLen := int(eb[2])
				proto := string(eb[3 : 3+pLen])
				if len(proto) >= 2 {
					firstALPN = proto[:1] + proto[len(proto)-1:]
				}
			}
		case tlsExtSignatureAlgorithms:
			sLen := int(binary.BigEndian.Uint16(eb[0:2]))
			for i := 0; i < sLen; i += 2 {
				sa := binary.BigEndian.Uint16(eb[2+i : 4+i])
				if !isTestGREASE(sa) {
					sigAlgs = append(sigAlgs, sa)
				}
			}
		}
	}

	sort.Slice(ciphers, func(i, j int) bool { return ciphers[i] < ciphers[j] })
	cStrs := make([]string, len(ciphers))
	for i, c := range ciphers {
		cStrs[i] = fmt.Sprintf("%04x", c)
	}
	cHash := sha256.Sum256([]byte(strings.Join(cStrs, ",")))

	sort.Slice(extIDs, func(i, j int) bool { return extIDs[i] < extIDs[j] })
	eStrs := make([]string, len(extIDs))
	for i, e := range extIDs {
		eStrs[i] = fmt.Sprintf("%04x", e)
	}
	saStrs := make([]string, len(sigAlgs))
	for i, sa := range sigAlgs {
		saStrs[i] = fmt.Sprintf("%04x", sa)
	}
	eHashInput := strings.Join(eStrs, ",") + "_" + strings.Join(saStrs, ",")
	eHash := sha256.Sum256([]byte(eHashInput))

	return fmt.Sprintf("t13%s%02d%02d%s_%s_%s",
		sniFlag, len(ciphers), extCount, firstALPN,
		hex.EncodeToString(cHash[:])[:12],
		hex.EncodeToString(eHash[:])[:12],
	)
}

func TestChrome155FingerprintAndJA4(t *testing.T) {
	psk := []byte("chrome155-test-psk")
	opts := TLSOptions{
		Enabled:     true,
		SNI:         "www.example.com",
		ALPN:        []string{"h2", "http/1.1"},
		Fingerprint: "chrome",
	}
	_, rec, err := NewTLSClientHandshake(psk, 1001, 2002, opts)
	if err != nil {
		t.Fatalf("NewTLSClientHandshake: %v", err)
	}

	// Exact JA4 match with refraction-networking/utls HelloChrome_155 & Xray hellochrome_155.
	const wantJA4 = "t13d1517h2_8daaf6152771_cb7bf5808d99"
	if got := computeClientHelloJA4(t, rec); got != wantJA4 {
		t.Fatalf("Chrome 155 JA4 = %q, want %q", got, wantJA4)
	}

	hs := rec[5:]
	off := 4 + 2 + 32
	off += 1 + int(hs[off])
	csLen := int(binary.BigEndian.Uint16(hs[off : off+2]))
	off += 2 + csLen
	off += 1 + int(hs[off])
	extTotal := int(binary.BigEndian.Uint16(hs[off : off+2]))
	off += 2
	exts := hs[off : off+extTotal]

	seen := map[uint16][]byte{}
	count := 0
	for len(exts) >= 4 {
		et := binary.BigEndian.Uint16(exts[0:2])
		el := int(binary.BigEndian.Uint16(exts[2:4]))
		seen[et] = exts[4 : 4+el]
		exts = exts[4+el:]
		count++
	}
	if count != 19 {
		t.Fatalf("expected 19 extensions (2 GREASE + 17), got %d", count)
	}
	if _, hasPad := seen[tlsExtPadding]; hasPad {
		t.Fatal("Chrome 155 must not include RFC 7685 padding extension (0x0015)")
	}
	if _, hasOldALPS := seen[tlsExtALPS]; hasOldALPS {
		t.Fatal("Chrome 155 must use new ALPS codepoint (0x44cd), not legacy 0x4469")
	}
	if alps, ok := seen[tlsExtALPSNew]; !ok || !bytes.Equal(alps, []byte{0x00, 0x03, 0x02, 'h', '2'}) {
		t.Fatalf("unexpected ALPS new extension: ok=%v body=%x", ok, alps)
	}
	if ta, ok := seen[tlsExtTrustAnchors]; !ok || len(ta) != 186 {
		t.Fatalf("unexpected trust_anchors extension: ok=%v len=%d (want 186)", ok, len(ta))
	}
	ech, ok := seen[tlsExtEncryptedClientHello]
	if !ok || len(ech) < 42 || ech[0] != 0x00 {
		t.Fatalf("unexpected GREASE ECH extension: ok=%v len=%d", ok, len(ech))
	}
	echPayLen := int(binary.BigEndian.Uint16(ech[40:42]))
	if echPayLen != 144 && echPayLen != 176 && echPayLen != 208 && echPayLen != 240 {
		t.Fatalf("GREASE ECH payload len = %d, want one of {144,176,208,240}", echPayLen)
	}
	if 42+echPayLen != len(ech) {
		t.Fatalf("GREASE ECH len mismatch: header+payload=%d, extLen=%d", 42+echPayLen, len(ech))
	}

	ks := seen[tlsExtKeyShare][2:]
	var hybridShare, x25519Share []byte
	for len(ks) >= 4 {
		grp := binary.BigEndian.Uint16(ks[0:2])
		kl := int(binary.BigEndian.Uint16(ks[2:4]))
		switch grp {
		case tlsGroupX25519MLKEM768:
			hybridShare = ks[4 : 4+kl]
		case tlsGroupX25519:
			x25519Share = ks[4 : 4+kl]
		}
		ks = ks[4+kl:]
	}
	if len(hybridShare) != 1216 || len(x25519Share) != 32 {
		t.Fatalf("unexpected key shares: hybrid=%d x25519=%d", len(hybridShare), len(x25519Share))
	}
	if _, err := mlkem.NewEncapsulationKey768(hybridShare[:1184]); err != nil {
		t.Fatalf("invalid ML-KEM-768 encapsulation key in X25519MLKEM768 share: %v", err)
	}
	if bytes.Equal(hybridShare[1184:], x25519Share) {
		t.Fatal("X25519 share inside X25519MLKEM768 must be independent from standalone X25519 share")
	}

	saBody := seen[tlsExtSignatureAlgorithms]
	if len(saBody) != 26 || !isTestGREASE(binary.BigEndian.Uint16(saBody[2:4])) ||
		binary.BigEndian.Uint16(saBody[4:6]) != tlsSigMLDSA44 ||
		binary.BigEndian.Uint16(saBody[6:8]) != tlsSigMLDSA65 ||
		binary.BigEndian.Uint16(saBody[8:10]) != tlsSigMLDSA87 {
		t.Fatalf("unexpected Chrome 155 signature_algorithms: %x", saBody)
	}

	// Per Xray-core #7539, ALPS must be omitted when ALPN is solely ["http/1.1"].
	_, h1Rec, err := NewTLSClientHandshake(psk, 1002, 2003, TLSOptions{
		Enabled:     true,
		SNI:         "www.example.com",
		ALPN:        []string{"http/1.1"},
		Fingerprint: "chrome",
	})
	if err != nil {
		t.Fatalf("NewTLSClientHandshake(http/1.1): %v", err)
	}
	hs = h1Rec[5:]
	off = 4 + 2 + 32
	off += 1 + int(hs[off])
	csLen = int(binary.BigEndian.Uint16(hs[off : off+2]))
	off += 2 + csLen
	off += 1 + int(hs[off])
	extTotal = int(binary.BigEndian.Uint16(hs[off : off+2]))
	off += 2
	exts = hs[off : off+extTotal]
	for len(exts) >= 4 {
		et := binary.BigEndian.Uint16(exts[0:2])
		el := int(binary.BigEndian.Uint16(exts[2:4]))
		if et == tlsExtALPSNew || et == tlsExtALPS {
			t.Fatalf("ALPS extension (0x%04x) must be omitted when ALPN is single http/1.1", et)
		}
		exts = exts[4+el:]
	}
}
