//go:build linux && (with_kcp_over_tcp || with_udpx)

package crypto

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"errors"
	"math/big"
	"net"
	"testing"
	"time"
)

func selfSignedTLSConfig(t *testing.T) *tls.Config {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "probe.example.com"},
		DNSNames:     []string{"probe.example.com"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
		NextProtos:   []string{"h2", "http/1.1"},
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
	}
}

func TestProbeSiteTLSAgainstRealGoTLS13Server(t *testing.T) {
	ln, err := tls.Listen("tcp", "127.0.0.1:0", selfSignedTLSConfig(t))
	if err != nil {
		t.Fatalf("tls.Listen: %v", err)
	}
	defer ln.Close()

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
				_ = conn.(*tls.Conn).Handshake()
			}(c)
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	profiles, err := ProbeSiteTLS(ctx, ln.Addr().String(), "probe.example.com", []string{"h2", "http/1.1"}, 3)
	if err != nil {
		t.Fatalf("ProbeSiteTLS failed: %v", err)
	}
	if len(profiles) != 3 {
		t.Fatalf("got %d profiles, want 3", len(profiles))
	}
	for i, p := range profiles {
		if !isValidTLS13Cipher(p.CipherSuite) {
			t.Errorf("profile[%d] invalid cipher 0x%04x", i, p.CipherSuite)
		}
		if len(p.RecordSizes) == 0 {
			t.Errorf("profile[%d] empty RecordSizes", i)
		}
		if p.RecordSizes[0] < AuthTagLen || p.RecordSizes[0] > maxSampledFirstAppRecord {
			t.Errorf("profile[%d] first record size %d out of 1-RTT bounds [%d,%d]",
				i, p.RecordSizes[0], AuthTagLen, maxSampledFirstAppRecord)
		}
	}

	// Verify the sampled profile produces a valid 1-RTT ServerHello flight whose
	// Segment 1 completes authentication immediately.
	store := NewTLSFlightStore()
	store.Set(profiles)
	if store.Count() != 3 {
		t.Fatalf("store.Count() = %d, want 3", store.Count())
	}

	psk := []byte("probe-psk")
	opts := TLSOptions{
		Enabled:     true,
		SNI:         "probe.example.com",
		ServerNames: []string{"probe.example.com"},
		Fingerprint: "chrome",
		Flights:     store,
	}
	cliHS, ch, err := NewTLSClientHandshake(psk, 1000, 2000, opts)
	if err != nil {
		t.Fatalf("NewTLSClientHandshake: %v", err)
	}
	flight, srvCipher, err := ServerHandleTLSClientHello(psk, 1000, 2000, ch, "aes-256-gcm", opts)
	if err != nil {
		t.Fatalf("ServerHandleTLSClientHello: %v", err)
	}

	// Check Segment 1 alone completes 1-RTT handshake!
	segs := SplitTLSRecordsForTCP(flight, 1360)
	if len(segs) == 0 {
		t.Fatal("SplitTLSRecordsForTCP returned empty segments")
	}
	cliCipher, err := cliHS.Complete(segs[0], "aes-256-gcm")
	if err != nil {
		t.Fatalf("cliHS.Complete(seg1) failed: %v (seg1 len=%d)", err, len(segs[0]))
	}
	// Verify wire cipher_suite in ServerHello matches sampled profile.
	shRecLen := int(binary.BigEndian.Uint16(flight[3:5]))
	if shRecLen < 4+2+32+1+32+2 {
		t.Fatalf("unexpected ServerHello record len %d", shRecLen)
	}
	wireSuite := binary.BigEndian.Uint16(flight[5+4+2+32+1+32 : 5+4+2+32+1+32+2])
	if wireSuite != profiles[0].CipherSuite {
		t.Errorf("wire ServerHello cipher = 0x%04x, want sampled 0x%04x", wireSuite, profiles[0].CipherSuite)
	}

	// Bidirectional data check
	var sealedBuf, plainBuf [256]byte
	n, err := cliCipher.SealInto(sealedBuf[:], []byte("sampled-flight-ok"))
	if err != nil {
		t.Fatalf("SealInto: %v", err)
	}
	plain, err := srvCipher.OpenInto(plainBuf[:], sealedBuf[:n])
	if err != nil || string(plain) != "sampled-flight-ok" {
		t.Fatalf("OpenInto: plain=%q err=%v", plain, err)
	}
}

func TestTLSFlightStoreBehavior(t *testing.T) {
	var nilStore *TLSFlightStore
	if nilStore.Count() != 0 {
		t.Errorf("nil store Count = %d, want 0", nilStore.Count())
	}
	if _, ok := nilStore.Pick(); ok {
		t.Error("nil store Pick succeeded")
	}
	nilStore.Set([]TLSFlightProfile{{CipherSuite: tlsCipherAES128GCM, RecordSizes: []int{500}}})

	store := NewTLSFlightStore()
	if store.Count() != 0 {
		t.Fatalf("new store Count = %d, want 0", store.Count())
	}
	if _, ok := store.Pick(); ok {
		t.Fatal("empty store Pick succeeded")
	}

	// Invalid profiles are dropped; an all-invalid Set clears the store.
	store.Set([]TLSFlightProfile{
		{CipherSuite: 0x002f, RecordSizes: []int{500}},
		{CipherSuite: tlsCipherAES128GCM},
	})
	if store.Count() != 0 {
		t.Fatalf("store with invalid profiles Count = %d, want 0", store.Count())
	}

	p1 := TLSFlightProfile{CipherSuite: tlsCipherAES128GCM, HasCCS: true, RecordSizes: []int{600}}
	p2 := TLSFlightProfile{CipherSuite: tlsCipherChaCha20Poly1305, HasCCS: false, RecordSizes: []int{700, 300}}
	store.Set([]TLSFlightProfile{p1, p2})
	if store.Count() != 2 {
		t.Fatalf("store Count = %d, want 2", store.Count())
	}
	got1, ok := store.Pick()
	if !ok || got1.CipherSuite != tlsCipherAES128GCM {
		t.Fatalf("Pick #1 = (%+v, %v)", got1, ok)
	}
	got2, ok := store.Pick()
	if !ok || got2.CipherSuite != tlsCipherChaCha20Poly1305 {
		t.Fatalf("Pick #2 = (%+v, %v)", got2, ok)
	}
	got3, ok := store.Pick()
	if !ok || got3.CipherSuite != tlsCipherAES128GCM {
		t.Fatalf("Pick #3 = (%+v, %v)", got3, ok)
	}

	// Clearing with nil/invalid restores the built-in fallback.
	store.Set(nil)
	if store.Count() != 0 {
		t.Errorf("cleared store Count = %d, want 0", store.Count())
	}
	if _, ok := store.Pick(); ok {
		t.Error("cleared store Pick succeeded")
	}
}

func TestNormalizeFlightProfileEdgeCases(t *testing.T) {
	// 1. Single huge coalesced record (3600B) -> split cleanly, preserving total volume.
	p, ok := normalizeFlightProfile(TLSFlightProfile{
		CipherSuite: tlsCipherAES128GCM,
		HasCCS:      true,
		RecordSizes: []int{3600},
	})
	if !ok {
		t.Fatal("expected valid normalized profile")
	}
	sum := 0
	for _, s := range p.RecordSizes {
		sum += s
	}
	if sum != 3600 {
		t.Errorf("total bytes = %d, want 3600 (records=%v)", sum, p.RecordSizes)
	}
	if p.RecordSizes[0] > maxSampledFirstAppRecord || p.RecordSizes[0] < AuthTagLen {
		t.Errorf("first record %d out of bounds", p.RecordSizes[0])
	}

	// 2. Tiny first record (22B EncryptedExtensions) + medium second record (900B) -> coalesced.
	p2, ok := normalizeFlightProfile(TLSFlightProfile{
		CipherSuite: tlsCipherAES256GCM,
		HasCCS:      true,
		RecordSizes: []int{22, 900, 300},
	})
	if !ok {
		t.Fatal("expected valid normalized profile for tiny first record")
	}
	if p2.RecordSizes[0] != 922 || len(p2.RecordSizes) != 2 || p2.RecordSizes[1] != 300 {
		t.Errorf("unexpected coalesced records: %v", p2.RecordSizes)
	}

	// 3. Tiny first record (22B) + huge second record (2000B) -> first bumped to minSampledFirstAppRecord, second deducted.
	p3, ok := normalizeFlightProfile(TLSFlightProfile{
		CipherSuite: tlsCipherChaCha20Poly1305,
		HasCCS:      false,
		RecordSizes: []int{22, 2000},
	})
	if !ok {
		t.Fatal("expected valid normalized profile")
	}
	if p3.RecordSizes[0] != minSampledFirstAppRecord {
		t.Errorf("first record = %d, want %d", p3.RecordSizes[0], minSampledFirstAppRecord)
	}
	sum3 := 0
	for _, s := range p3.RecordSizes {
		sum3 += s
	}
	if sum3 != 2022 {
		t.Errorf("total bytes = %d, want 2022 (records=%v)", sum3, p3.RecordSizes)
	}

	// 4. Invalid cipher suite or empty records rejected.
	if _, ok := normalizeFlightProfile(TLSFlightProfile{CipherSuite: 0x002f, RecordSizes: []int{500}}); ok {
		t.Error("expected non-TLS1.3 cipher suite to be rejected")
	}
	if _, ok := normalizeFlightProfile(TLSFlightProfile{CipherSuite: tlsCipherAES128GCM}); ok {
		t.Error("expected empty RecordSizes to be rejected")
	}
	if _, ok := normalizeFlightProfile(TLSFlightProfile{CipherSuite: tlsCipherAES128GCM, RecordSizes: []int{-1, 0}}); ok {
		t.Error("expected non-positive RecordSizes to be rejected")
	}
}

func TestProbeSiteTLSMockDialerError(t *testing.T) {
	dialErr := errors.New("mock dial refused")
	calls := 0
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		calls++
		return nil, dialErr
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	_, err := probeSiteTLSWithDialer(ctx, dial, "example.invalid:443", "example.invalid", nil, 2)
	if !errors.Is(err, dialErr) {
		t.Fatalf("probe error = %v, want wrapped dial error", err)
	}
	if calls != 2 {
		t.Errorf("dial calls = %d, want 2", calls)
	}
}

func TestProbeSiteTLSFallsBackToBuiltInFlight(t *testing.T) {
	psk := []byte("fallback-psk")
	opts := TLSOptions{
		Enabled:     true,
		SNI:         "www.microsoft.com",
		ServerNames: []string{"www.microsoft.com"},
		Fingerprint: "chrome",
	}
	cliHS, ch, err := NewTLSClientHandshake(psk, 42, 99, opts)
	if err != nil {
		t.Fatalf("NewTLSClientHandshake: %v", err)
	}
	flight, _, err := ServerHandleTLSClientHello(psk, 42, 99, ch, "aes-256-gcm", opts)
	if err != nil {
		t.Fatalf("ServerHandleTLSClientHello: %v", err)
	}
	if len(flight) > 1460 {
		t.Fatalf("built-in flight = %d bytes, want <= 1460", len(flight))
	}
	if _, err := cliHS.Complete(flight, "aes-256-gcm"); err != nil {
		t.Fatalf("Complete(built-in flight): %v", err)
	}
}
