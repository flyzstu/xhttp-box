package sniff_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/sniff"
	"github.com/sagernet/sing/common/buf"
)

func TestHTTPPrefixState(t *testing.T) {
	testCases := []struct {
		name  string
		input string
		want  int
	}{
		{"complete request", "GET /index.html HTTP/1.1\r\nHost: example.org\r\n\r\n", int(sniff.HTTPComplete)},
		{"complete without headers", "GET / HTTP/1.1\r\n\r\n", int(sniff.HTTPComplete)},
		{"blank lines before request line", "\r\n\r\nGET / HTTP/1.1\r\n\r\n", int(sniff.HTTPComplete)},
		{"continuation line", "GET / HTTP/1.1\r\nHost: a\r\n\tb\r\n\r\n", int(sniff.HTTPComplete)},
		{"truncated request line", "GET /inde", int(sniff.HTTPIncomplete)},
		{"truncated header line", "GET / HTTP/1.1\r\nHo", int(sniff.HTTPIncomplete)},
		{"request line only", "GET / HTTP/1.1\r\n", int(sniff.HTTPIncomplete)},
		{"header started", "GET / HTTP/1.1\r\nHost: a\r\n", int(sniff.HTTPIncomplete)},
		{"version prefix", "GET / HTT", int(sniff.HTTPIncomplete)},
		{"invalid method", "BAD@METHOD / HTTP/1.1\r\n", int(sniff.HTTPInvalid)},
		{"invalid method tail", "BAD@METH", int(sniff.HTTPInvalid)},
		{"binary garbage", "\x16\x03\x01\x00\x05\x01", int(sniff.HTTPInvalid)},
		{"bad version", "GET / x\r\n", int(sniff.HTTPInvalid)},
		{"bad version tail", "GET / xyz", int(sniff.HTTPInvalid)},
		{"empty target", "GET  / HTTP/1.1\r\n", int(sniff.HTTPInvalid)},
		{"header without colon", "GET / HTTP/1.1\r\nHo Ho\r\n\r\n", int(sniff.HTTPInvalid)},
		{"control char in target", "GET /\x00 HTTP/1.1\r\n", int(sniff.HTTPInvalid)},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			if got := int(sniff.HTTPPrefixState([]byte(tc.input))); got != tc.want {
				t.Fatalf("httpPrefixState(%q) = %d, want %d", tc.input, got, tc.want)
			}
		})
	}
}

func TestStreamGatesSkipProvableNonMatches(t *testing.T) {
	tlsHello := benchTLSHello()
	httpGet := buildHTTPGet()
	dnsQuery := buildDNSQueryTCP()
	sshBanner := buildSSHBanner()
	rdpPayload := []byte{0x03, 0x00, 0x00, 0x13, 0x0E, 0xE0, 0, 0, 0, 0, 0, 0x01, 0x00, 0x08, 0, 0, 0, 0, 0}
	btPayload := append([]byte{19}, []byte("BitTorrent protocol")...)

	testCases := []struct {
		name    string
		sniffer sniff.StreamSniffer
		payload []byte
		skip    bool
	}{
		{"TLS on HTTP", sniff.TLSClientHello, httpGet, true},
		{"TLS on SSH", sniff.TLSClientHello, sshBanner, true},
		{"TLS on DNS", sniff.TLSClientHello, dnsQuery, true},
		{"TLS on RDP", sniff.TLSClientHello, rdpPayload, true},
		{"TLS on TLS", sniff.TLSClientHello, tlsHello, false},
		{"HTTP on TLS", sniff.HTTPHost, tlsHello, true},
		{"HTTP on SSH", sniff.HTTPHost, sshBanner, true},
		{"HTTP on RDP", sniff.HTTPHost, rdpPayload, true},
		{"HTTP on HTTP", sniff.HTTPHost, httpGet, false},
		{"DNS on unknown", sniff.StreamDomainNameQuery, buildUnknownPayload(), true},
		{"SSH on HTTP", sniff.SSH, httpGet, true},
		{"SSH on SSH", sniff.SSH, sshBanner, false},
		{"BitTorrent on HTTP", sniff.BitTorrent, httpGet, true},
		{"BitTorrent on BitTorrent", sniff.BitTorrent, btPayload, false},
		{"RDP on HTTP", sniff.RDP, httpGet, true},
		{"RDP on RDP", sniff.RDP, rdpPayload, false},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			head := tc.payload
			if len(head) > sniff.GateHeadLen {
				head = head[:sniff.GateHeadLen]
			}
			skip, _ := sniff.SnifferSkip(tc.sniffer, head)
			if skip != tc.skip {
				t.Fatalf("snifferSkip on %d bytes = %v, want %v", len(head), skip, tc.skip)
			}
		})
	}
}

// FuzzGateNeverLosesIdentification checks the gate safety property: a skipped
// sniffer must never identify the stream, no matter what follows the head
// window.
func FuzzGateNeverLosesIdentification(f *testing.F) {
	for _, payload := range gateSeedPayloads() {
		f.Add(payload)
	}
	sniffers := gateSeedSniffers()
	f.Fuzz(func(t *testing.T, stream []byte) {
		head := stream
		if len(head) > sniff.GateHeadLen {
			head = head[:sniff.GateHeadLen]
		}
		for _, sniffer := range sniffers {
			if skip, _ := sniff.SnifferSkip(sniffer, head); !skip {
				continue
			}
			metadata := &adapter.InboundContext{}
			_ = sniffer(context.Background(), metadata, bytes.NewReader(stream))
			if metadata.Protocol != "" || metadata.Domain != "" {
				t.Fatalf("gate skipped a sniffer that identifies %q/%q on %x", metadata.Protocol, metadata.Domain, stream)
			}
		}
	})
}

func gateSeedPayloads() [][]byte {
	return [][]byte{
		buildHTTPGet(),
		benchTLSHello(),
		buildDNSQueryTCP(),
		buildSSHBanner(),
		buildUnknownPayload(),
		[]byte("BAD@METHOD / HTTP/1.1\r\nHost: x\r\n\r\n"),
		{0x16, 0x03, 0x01, 0x00, 0x05, 0x01, 0x00, 0x00, 0x01},
		{},
		{0x47},
	}
}

func gateSeedSniffers() []sniff.StreamSniffer {
	return []sniff.StreamSniffer{
		sniff.TLSClientHello,
		sniff.HTTPHost,
		sniff.StreamDomainNameQuery,
		sniff.BitTorrent,
		sniff.SSH,
		sniff.RDP,
	}
}

// countingConn replays fixed chunks, counts reads and reports io.EOF when the
// chunks are exhausted.
type countingConn struct {
	chunks [][]byte
	reads  int
}

func (c *countingConn) Read(p []byte) (int, error) {
	c.reads++
	if len(c.chunks) == 0 {
		return 0, io.EOF
	}
	n := copy(p, c.chunks[0])
	if n < len(c.chunks[0]) {
		c.chunks[0] = c.chunks[0][n:]
		return n, nil
	}
	c.chunks = c.chunks[1:]
	return n, nil
}

func (c *countingConn) Write(p []byte) (int, error)      { return len(p), nil }
func (c *countingConn) Close() error                     { return nil }
func (c *countingConn) LocalAddr() net.Addr              { return benchAddr{} }
func (c *countingConn) RemoteAddr() net.Addr             { return benchAddr{} }
func (c *countingConn) SetDeadline(time.Time) error      { return nil }
func (c *countingConn) SetReadDeadline(time.Time) error  { return nil }
func (c *countingConn) SetWriteDeadline(time.Time) error { return nil }

func TestPeekStreamFastFailOnInvalidPrefix(t *testing.T) {
	garbage := []byte("BAD@METHOD / HTTP/1.1\r\nHost: x\r\n\r\n")
	conn := &countingConn{chunks: [][]byte{garbage, garbage, garbage}}
	metadata := &adapter.InboundContext{}
	sniffBuffer := buf.New()
	defer sniffBuffer.Release()
	err := sniff.PeekStream(context.Background(), metadata, conn, nil, sniffBuffer, time.Second, benchStreamSniffers()...)
	if err == nil {
		t.Fatal("expected an error for invalid traffic")
	}
	if errors.Is(err, sniff.ErrNeedMoreData) {
		t.Fatalf("invalid request must fail definitively, got need-more: %v", err)
	}
	if conn.reads != 1 {
		t.Fatalf("expected exactly one read before the definitive failure, got %d", conn.reads)
	}
}

func TestPeekStreamRetriesAcrossReads(t *testing.T) {
	conn := &countingConn{chunks: [][]byte{
		[]byte("GET / HTTP/1.1\r\nHo"),
		[]byte("st: example.org\r\n\r\n"),
	}}
	metadata := &adapter.InboundContext{}
	sniffBuffer := buf.New()
	defer sniffBuffer.Release()
	if err := sniff.PeekStream(context.Background(), metadata, conn, nil, sniffBuffer, time.Second, benchStreamSniffers()...); err != nil {
		t.Fatal(err)
	}
	if metadata.Domain != "example.org" {
		t.Fatalf("unexpected domain %q", metadata.Domain)
	}
	if conn.reads != 2 {
		t.Fatalf("expected exactly two reads, got %d", conn.reads)
	}
}
