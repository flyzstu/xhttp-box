package sniff_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"testing"

	"github.com/sagernet/sing-box/common/sniff"
	"github.com/sagernet/sing/common/bufio"
)

type helloOpts struct {
	noSNI        bool
	grease       bool
	ech          bool
	noExt        bool
	sessionIDLen int
}

// buildTestClientHello assembles a ClientHello handshake record with the
// requested shape. Deterministic; never captured from live traffic.
func buildTestClientHello(sni string, opts helloOpts) []byte {
	var body bytes.Buffer
	body.Write([]byte{0x03, 0x03}) // legacy_version
	body.Write(make([]byte, 32))   // random
	body.WriteByte(byte(opts.sessionIDLen))
	body.Write(make([]byte, opts.sessionIDLen))
	if opts.grease {
		body.Write([]byte{0x00, 0x04, 0x0a, 0x0a, 0x13, 0x01}) // GREASE + one real cipher
	} else {
		body.Write([]byte{0x00, 0x02, 0x13, 0x01}) // one real cipher
	}
	body.Write([]byte{0x01, 0x00}) // compression: null
	if !opts.noExt {
		var exts bytes.Buffer
		writeExt := func(extensionType uint16, data []byte) {
			exts.Write([]byte{byte(extensionType >> 8), byte(extensionType)})
			exts.Write([]byte{byte(len(data) >> 8), byte(len(data))})
			exts.Write(data)
		}
		if sni != "" && !opts.noSNI {
			name := []byte(sni)
			entry := append([]byte{0x00, byte(len(name) >> 8), byte(len(name))}, name...)
			list := append([]byte{byte(len(entry) >> 8), byte(len(entry))}, entry...)
			writeExt(0x0000, list) // server_name
		}
		if opts.grease {
			writeExt(0x1a1a, nil) // GREASE extension
		}
		if opts.ech {
			writeExt(0xfe0d, []byte{0x00}) // encrypted_client_hello
		}
		body.Write([]byte{byte(exts.Len() >> 8), byte(exts.Len())})
		body.Write(exts.Bytes())
	}
	var handshake bytes.Buffer
	handshake.WriteByte(0x01) // client_hello
	bodyLen := body.Len()
	handshake.Write([]byte{byte(bodyLen >> 16), byte(bodyLen >> 8), byte(bodyLen)})
	handshake.Write(body.Bytes())
	record := []byte{0x16, 0x03, 0x01, byte(handshake.Len() >> 8), byte(handshake.Len())}
	return append(record, handshake.Bytes()...)
}

// stdTLSHello runs the complete crypto/tls parser - the pre-optimization
// behavior of TLSClientHello - as the differential oracle.
func stdTLSHello(input []byte) (sni string, identified bool, err error) {
	var clientHello *tls.ClientHelloInfo
	err = tls.Server(bufio.NewReadOnlyConn(bytes.NewReader(input)), &tls.Config{
		GetConfigForClient: func(argHello *tls.ClientHelloInfo) (*tls.Config, error) {
			clientHello = argHello
			return nil, nil
		},
	}).HandshakeContext(context.Background())
	if clientHello != nil {
		return clientHello.ServerName, true, nil
	}
	return "", false, err
}

// checkLightParity verifies the fast path never disagrees with the complete
// parser: helloComplete implies the full parser identifies the same SNI and
// helloNeedMore implies the full parser also needs more data.
func checkLightParity(t *testing.T, input []byte, sni string, outcome int) {
	t.Helper()
	stdSNI, stdOK, stdErr := stdTLSHello(input)
	switch outcome {
	case int(sniff.HelloComplete):
		if !stdOK {
			t.Fatalf("light parser extracted sni %q but the full parser failed: %v", sni, stdErr)
		}
		if stdSNI != sni {
			t.Fatalf("light parser sni %q != full parser sni %q", sni, stdSNI)
		}
	case int(sniff.HelloNeedMore):
		if stdOK {
			t.Fatalf("light parser needs more data but the full parser identified %q", stdSNI)
		}
		if stdErr != nil && !errors.Is(stdErr, io.EOF) && !errors.Is(stdErr, io.ErrUnexpectedEOF) {
			t.Fatalf("light parser needs more data but the full parser failed definitively: %v", stdErr)
		}
	}
}

func TestLightClientHelloParity(t *testing.T) {
	canonical := buildTestClientHello("example.org", helloOpts{})
	alertRecord := []byte{0x15, 0x03, 0x03, 0x00, 0x00, 0x00}
	oldRecordVersion := buildTestClientHello("example.org", helloOpts{})
	oldRecordVersion[1], oldRecordVersion[2] = 0x02, 0x00
	serverHelloMsg := buildTestClientHello("example.org", helloOpts{})
	serverHelloMsg[5] = 0x02

	testCases := []struct {
		name        string
		input       []byte
		wantOutcome int
		sni         string
	}{
		{"canonical", canonical, int(sniff.HelloComplete), "example.org"},
		{"no SNI", buildTestClientHello("", helloOpts{}), int(sniff.HelloComplete), ""},
		{"GREASE", buildTestClientHello("grease.example", helloOpts{grease: true}), int(sniff.HelloComplete), "grease.example"},
		{"ECH defers to full parser", buildTestClientHello("ech.example", helloOpts{ech: true}), int(sniff.HelloUncertain), ""},
		{"no extensions section", buildTestClientHello("x.example", helloOpts{noExt: true}), int(sniff.HelloUncertain), ""},
		{"session id over 32", buildTestClientHello("x.example", helloOpts{sessionIDLen: 50}), int(sniff.HelloUncertain), ""},
		{"alert record", alertRecord, int(sniff.HelloUncertain), ""},
		{"old record version", oldRecordVersion, int(sniff.HelloUncertain), ""},
		{"server hello message", serverHelloMsg, int(sniff.HelloUncertain), ""},
		{"truncated record header", canonical[:3], int(sniff.HelloNeedMore), ""},
		{"truncated record body", canonical[:len(canonical)/2], int(sniff.HelloNeedMore), ""},
		{"truncated before last byte", canonical[:len(canonical)-1], int(sniff.HelloNeedMore), ""},
		{"HTTP request", []byte("GET / HTTP/1.1\r\n\r\n"), int(sniff.HelloUncertain), ""},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			sni, outcome := sniff.ParseClientHelloSNI(bytes.NewReader(tc.input), &bytes.Buffer{})
			if int(outcome) != tc.wantOutcome {
				t.Fatalf("outcome = %d, want %d", int(outcome), tc.wantOutcome)
			}
			if tc.wantOutcome == int(sniff.HelloComplete) && sni != tc.sni {
				t.Fatalf("sni = %q, want %q", sni, tc.sni)
			}
			checkLightParity(t, tc.input, sni, int(outcome))
		})
	}
}

func TestLightClientHelloRealCapture(t *testing.T) {
	hello := captureTLSClientHello("real.example")
	stdSNI, stdOK, stdErr := stdTLSHello(hello)
	if !stdOK || stdSNI != "real.example" {
		t.Fatalf("full parser on captured hello: sni=%q ok=%v err=%v", stdSNI, stdOK, stdErr)
	}
	sni, outcome := sniff.ParseClientHelloSNI(bytes.NewReader(hello), &bytes.Buffer{})
	if outcome != sniff.HelloComplete {
		t.Fatalf("light parser outcome = %d on a complete captured ClientHello, want complete", int(outcome))
	}
	if sni != "real.example" {
		t.Fatalf("light parser sni = %q, want real.example", sni)
	}
}

type helloExt struct {
	typ     uint16
	content []byte
}

// helloWithExts assembles a ClientHello carrying the given extensions in
// order, without any implicit SNI.
func helloWithExts(exts ...helloExt) []byte {
	var body bytes.Buffer
	body.Write([]byte{0x03, 0x03})
	body.Write(make([]byte, 32))
	body.WriteByte(0)
	body.Write([]byte{0x00, 0x02, 0x13, 0x01})
	body.Write([]byte{0x01, 0x00})
	var extsBuf bytes.Buffer
	for _, ext := range exts {
		extsBuf.Write([]byte{byte(ext.typ >> 8), byte(ext.typ)})
		extsBuf.Write([]byte{byte(len(ext.content) >> 8), byte(len(ext.content))})
		extsBuf.Write(ext.content)
	}
	body.Write([]byte{byte(extsBuf.Len() >> 8), byte(extsBuf.Len())})
	body.Write(extsBuf.Bytes())
	var handshake bytes.Buffer
	handshake.WriteByte(0x01)
	bodyLen := body.Len()
	handshake.Write([]byte{byte(bodyLen >> 16), byte(bodyLen >> 8), byte(bodyLen)})
	handshake.Write(body.Bytes())
	record := []byte{0x16, 0x03, 0x01, byte(handshake.Len() >> 8), byte(handshake.Len())}
	return append(record, handshake.Bytes()...)
}

func helloWithExt(typ uint16, content []byte) []byte {
	return helloWithExts(helloExt{0x0000, sniList("example.org")}, helloExt{typ, content})
}

func sniList(sni string) []byte {
	name := []byte(sni)
	entry := append([]byte{0x00, byte(len(name) >> 8), byte(len(name))}, name...)
	return append([]byte{byte(len(entry) >> 8), byte(len(entry))}, entry...)
}

// TestExtensionValidationMirrorsCryptoTLS pins the calibrated acceptance
// mirrors: a hello the fast path accepts must be accepted by crypto/tls
// (checked by checkLightParity), and everything else defers to it.
func TestExtensionValidationMirrorsCryptoTLS(t *testing.T) {
	testCases := []struct {
		name         string
		input        []byte
		wantComplete bool
	}{
		{"psk garbage", helloWithExt(0x0029, []byte("0000000000000000")), false},
		{"supported versions odd", helloWithExt(0x002b, []byte{0x03, 0x03, 0x04}), false},
		{"supported versions L2", helloWithExt(0x002b, []byte{0x02, 0x03, 0x04}), true},
		{"supported versions empty", helloWithExt(0x002b, []byte{0x00}), false},
		{"key share empty", helloWithExt(0x0033, []byte{0x00, 0x00}), true},
		{"key share entry", helloWithExt(0x0033, []byte{0x00, 0x06, 0x00, 0x1d, 0x00, 0x02, 0x01, 0x02}), true},
		{"key share odd key", helloWithExt(0x0033, []byte{0x00, 0x05, 0x00, 0x1d, 0x00, 0x01, 0x01}), true},
		{"key share truncated", helloWithExt(0x0033, []byte{0x00, 0x05, 0x00, 0x1d, 0x00, 0x02}), false},
		{"alpn ok", helloWithExt(0x0010, []byte{0x00, 0x03, 0x02, 'h', '2'}), true},
		{"alpn garbage", helloWithExt(0x0010, []byte{0x00, 0x02, 0x02}), false},
		{"alpn zero proto", helloWithExt(0x0010, []byte{0x00, 0x01, 0x00}), false},
		{"status request chrome", helloWithExt(0x0005, []byte{0x01, 0x00, 0x00, 0x00, 0x00}), true},
		{"status request entries", helloWithExt(0x0005, []byte{0x01, 0x00, 0x03, 0x00, 0x01, 'a', 0x00, 0x00}), true},
		{"status request garbage", helloWithExt(0x0005, []byte{0x01, 0x02, 0x03}), false},
		{"padding garbage", helloWithExt(0x0015, []byte{0x01, 0x02, 0x03}), true},
		{"ticket garbage", helloWithExt(0x0023, []byte{0x01, 0x02, 0x03}), true},
		{"ems empty", helloWithExt(0x0017, nil), true},
		{"ems garbage", helloWithExt(0x0017, []byte{0x01}), false},
		{"renego ok", helloWithExt(0xff01, []byte{0x01, 0x00}), true},
		{"renego garbage", helloWithExt(0xff01, []byte{0x01}), false},
		{"groups ok", helloWithExt(0x000a, []byte{0x00, 0x02, 0x00, 0x1d}), true},
		{"groups odd", helloWithExt(0x000a, []byte{0x00, 0x01, 0x00}), false},
		{"points ok", helloWithExt(0x000b, []byte{0x01, 0x00}), true},
		{"points empty", helloWithExt(0x000b, []byte{0x00}), false},
		{"sigalgs ok", helloWithExt(0x000d, []byte{0x00, 0x02, 0x04, 0x03}), true},
		{"sigalgs odd", helloWithExt(0x000d, []byte{0x00, 0x01, 0x00}), false},
		{"psk modes ok", helloWithExt(0x002d, []byte{0x01, 0x01}), true},
		{"psk modes trailing", helloWithExt(0x002d, []byte{0x00, 0x00}), false},
		{"early data empty", helloWithExt(0x002a, nil), true},
		{"early data garbage", helloWithExt(0x002a, []byte{0x01}), false},
		{"sct empty", helloWithExt(0x0012, nil), true},
		{"sct garbage", helloWithExt(0x0012, []byte{0x01}), false},
		{"cookie ok", helloWithExt(0x002c, []byte{0x00, 0x01, 0x01}), true},
		{"cookie empty", helloWithExt(0x002c, []byte{0x00, 0x00}), false},
		{"cookie garbage", helloWithExt(0x002c, []byte{0x01}), false},
		{"sni name type 1", helloWithExts(helloExt{0x0000, []byte{0x00, 0x05, 0x01, 0x00, 0x02, 'x', 'y'}}), false},
		{"sni trailing dot", helloWithExts(helloExt{0x0000, sniList("example.org.")}), false},
		{"sni only dot", helloWithExts(helloExt{0x0000, sniList(".")}), false},
		{"sni leading dot", helloWithExts(helloExt{0x0000, sniList(".example.org")}), true},
		{"duplicate extensions", helloWithExts(helloExt{0x000a, []byte{0x00, 0x02, 0x00, 0x1d}}, helloExt{0x000a, []byte{0x00, 0x02, 0x00, 0x17}}), false},
		{"unknown ext garbage", helloWithExt(0x1234, []byte{0xde, 0xad}), true},
	}
	wantSNIs := map[string]string{"sni leading dot": ".example.org"}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			sni, outcome := sniff.ParseClientHelloSNI(bytes.NewReader(tc.input), &bytes.Buffer{})
			if tc.wantComplete {
				if outcome != sniff.HelloComplete {
					t.Fatalf("outcome = %d, want complete", int(outcome))
				}
				wantSNI := wantSNIs[tc.name]
				if wantSNI == "" {
					wantSNI = "example.org"
				}
				if sni != wantSNI {
					t.Fatalf("sni = %q, want %q", sni, wantSNI)
				}
			} else if outcome == sniff.HelloComplete {
				t.Fatalf("fast path claimed complete (sni %q) where it must defer", sni)
			}
			checkLightParity(t, tc.input, sni, int(outcome))
		})
	}
}

// FuzzLightClientHelloParity differential-tests the light parser against the
// complete crypto/tls parser on arbitrary input.
func FuzzLightClientHelloParity(f *testing.F) {
	canonical := buildTestClientHello("example.org", helloOpts{})
	f.Add(canonical)
	f.Add(buildTestClientHello("example.org", helloOpts{grease: true}))
	f.Add(buildTestClientHello("example.org", helloOpts{ech: true}))
	f.Add(buildTestClientHello("", helloOpts{}))
	f.Add(canonical[:len(canonical)/2])
	f.Add([]byte{})
	f.Add([]byte{0x16, 0x03, 0x01})
	f.Add([]byte("GET / HTTP/1.1\r\n\r\n"))
	f.Fuzz(func(t *testing.T, input []byte) {
		sni, outcome := sniff.ParseClientHelloSNI(bytes.NewReader(input), &bytes.Buffer{})
		checkLightParity(t, input, sni, int(outcome))
	})
}
