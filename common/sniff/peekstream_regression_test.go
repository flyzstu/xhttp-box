package sniff_test

import (
	"bytes"
	"context"
	"net"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/sniff"
	"github.com/sagernet/sing/common/buf"
)

// Regression tests for common/sniff/sniff.go PeekStream.
//
// Baseline bug: every sniffer shared one *bytes.Reader (and the buffer
// readers) without rewinding, so a sniffer that ran after a failing sniffer
// only saw the unread remainder of the stream. Observed: the same
// "GET /index.html ... Host: example.org" succeeds with HTTPHost alone but
// fails when TLSClientHello runs before it in the sniffer list.

func peekOnce(t *testing.T, chunks [][]byte, buffers []*buf.Buffer, sniffers ...sniff.StreamSniffer) (*adapter.InboundContext, *buf.Buffer, error) {
	t.Helper()
	var metadata adapter.InboundContext
	buffer := buf.New()
	t.Cleanup(buffer.Release)
	conn := newBenchConn(chunks...)
	err := sniff.PeekStream(context.Background(), &metadata, conn, buffers, buffer, 0, sniffers...)
	return &metadata, buffer, err
}

func TestPeekStream_SingleSnifferStillWorks(t *testing.T) {
	metadata, _, err := peekOnce(t, [][]byte{buildHTTPGet()}, nil, sniff.HTTPHost)
	if err != nil {
		t.Fatal(err)
	}
	if metadata.Domain != "example.org" {
		t.Fatal("unexpected domain: ", metadata.Domain)
	}
}

func TestPeekStream_SnifferAfterFailedSniffer(t *testing.T) {
	testCases := []struct {
		name         string
		payload      []byte
		sniffers     []sniff.StreamSniffer
		wantDomain   string
		wantProtocol string
	}{
		{
			name:       "HTTP after TLS",
			payload:    buildHTTPGet(),
			sniffers:   []sniff.StreamSniffer{sniff.TLSClientHello, sniff.HTTPHost},
			wantDomain: "example.org",
		},
		{
			name:       "HTTP after TLS and DNS",
			payload:    buildHTTPGet(),
			sniffers:   []sniff.StreamSniffer{sniff.TLSClientHello, sniff.StreamDomainNameQuery, sniff.HTTPHost},
			wantDomain: "example.org",
		},
		{
			name:         "SSH after TLS",
			payload:      buildSSHBanner(),
			sniffers:     []sniff.StreamSniffer{sniff.TLSClientHello, sniff.SSH},
			wantProtocol: "ssh",
		},
		{
			name:         "DNS after TLS and HTTP",
			payload:      buildDNSQueryTCP(),
			sniffers:     []sniff.StreamSniffer{sniff.TLSClientHello, sniff.HTTPHost, sniff.StreamDomainNameQuery},
			wantProtocol: "dns",
		},
		{
			name:       "Full chain",
			payload:    buildHTTPGet(),
			sniffers:   benchStreamSniffers(),
			wantDomain: "example.org",
		},
	}
	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			metadata, _, err := peekOnce(t, [][]byte{testCase.payload}, nil, testCase.sniffers...)
			if err != nil {
				t.Fatal(err)
			}
			if testCase.wantDomain != "" && metadata.Domain != testCase.wantDomain {
				t.Fatal("unexpected domain: ", metadata.Domain)
			}
			if testCase.wantProtocol != "" && metadata.Protocol != testCase.wantProtocol {
				t.Fatal("unexpected protocol: ", metadata.Protocol)
			}
		})
	}
}

func TestPeekStream_InputBufferReplay(t *testing.T) {
	payload := buildHTTPGet()
	head := buf.New()
	defer head.Release()
	if _, err := head.Write(payload[:12]); err != nil {
		t.Fatal(err)
	}
	tail := payload[12:]
	metadata, _, err := peekOnce(t, [][]byte{tail}, []*buf.Buffer{head}, benchStreamSniffers()...)
	if err != nil {
		t.Fatal(err)
	}
	if metadata.Domain != "example.org" {
		t.Fatal("unexpected domain: ", metadata.Domain)
	}
}

func TestPeekStream_CrossReadRetry(t *testing.T) {
	t.Run("HTTP 1-byte chunks", func(t *testing.T) {
		metadata, _, err := peekOnce(t, splitChunks(buildHTTPGet(), 1), nil, benchStreamSniffers()...)
		if err != nil {
			t.Fatal(err)
		}
		if metadata.Domain != "example.org" {
			t.Fatal("unexpected domain: ", metadata.Domain)
		}
	})
	t.Run("DNS 16-byte chunks", func(t *testing.T) {
		metadata, _, err := peekOnce(t, splitChunks(buildDNSQueryTCP(), 16), nil, benchStreamSniffers()...)
		if err != nil {
			t.Fatal(err)
		}
		if metadata.Protocol != "dns" {
			t.Fatal("unexpected protocol: ", metadata.Protocol)
		}
	})
	t.Run("HTTP with buffer replay plus chunks", func(t *testing.T) {
		payload := buildHTTPGet()
		head := buf.New()
		defer head.Release()
		if _, err := head.Write(payload[:8]); err != nil {
			t.Fatal(err)
		}
		metadata, _, err := peekOnce(t, splitChunks(payload[8:], 3), []*buf.Buffer{head}, benchStreamSniffers()...)
		if err != nil {
			t.Fatal(err)
		}
		if metadata.Domain != "example.org" {
			t.Fatal("unexpected domain: ", metadata.Domain)
		}
	})
}

type dripConn struct {
	chunks [][]byte
	delay  time.Duration
}

func (c *dripConn) Read(p []byte) (int, error) {
	if c.delay > 0 {
		time.Sleep(c.delay)
	}
	if len(c.chunks) == 0 {
		return 0, net.ErrClosed
	}
	n := copy(p, c.chunks[0])
	c.chunks = c.chunks[1:]
	return n, nil
}
func (c *dripConn) Write(p []byte) (int, error)      { return len(p), nil }
func (c *dripConn) Close() error                     { return nil }
func (c *dripConn) LocalAddr() net.Addr              { return benchAddr{} }
func (c *dripConn) RemoteAddr() net.Addr             { return benchAddr{} }
func (c *dripConn) SetDeadline(time.Time) error      { return nil }
func (c *dripConn) SetReadDeadline(time.Time) error  { return nil }
func (c *dripConn) SetWriteDeadline(time.Time) error { return nil }

func TestPeekStream_Timeout(t *testing.T) {
	t.Run("no data returns before deadline excess", func(t *testing.T) {
		// a pipe with no writer blocks until the read deadline
		_, server := net.Pipe()
		defer server.Close()
		var metadata adapter.InboundContext
		buffer := buf.New()
		defer buffer.Release()
		start := time.Now()
		err := sniff.PeekStream(context.Background(), &metadata, server, nil, buffer, 50*time.Millisecond, benchStreamSniffers()...)
		elapsed := time.Since(start)
		if err == nil {
			t.Fatal("expected timeout error")
		}
		if elapsed > 2*time.Second {
			t.Fatal("timeout not honored: ", elapsed)
		}
	})
	t.Run("slow drip still identified within timeout", func(t *testing.T) {
		payload := buildHTTPGet()
		conn := &dripConn{chunks: splitChunks(payload, 2), delay: 2 * time.Millisecond}
		var metadata adapter.InboundContext
		buffer := buf.New()
		defer buffer.Release()
		start := time.Now()
		err := sniff.PeekStream(context.Background(), &metadata, conn, nil, buffer, 500*time.Millisecond, benchStreamSniffers()...)
		elapsed := time.Since(start)
		if err != nil {
			t.Fatal(err)
		}
		if metadata.Domain != "example.org" {
			t.Fatal("unexpected domain: ", metadata.Domain)
		}
		if elapsed >= 500*time.Millisecond {
			t.Fatal("drip exceeded timeout budget: ", elapsed)
		}
	})
}

func TestPeekStream_FirstPacketReplay(t *testing.T) {
	// Unknown traffic: sniffing must fail without consuming the payload, so
	// the caller can forward the first packet bytes unchanged.
	payload := buildUnknownPayload()
	metadata, buffer, err := peekOnce(t, [][]byte{payload}, nil, benchStreamSniffers()...)
	if err == nil {
		t.Fatal("expected sniff failure for unknown traffic")
	}
	if metadata.Domain != "" || metadata.Protocol != "" {
		t.Fatal("unknown traffic misidentified: ", metadata.Domain, "/", metadata.Protocol)
	}
	if !bytes.Equal(buffer.Bytes(), payload) {
		t.Fatalf("payload not preserved for replay: got %d bytes, want %d", buffer.Len(), len(payload))
	}
	t.Run("with input buffers", func(t *testing.T) {
		head := buf.New()
		defer head.Release()
		if _, err := head.Write(payload[:10]); err != nil {
			t.Fatal(err)
		}
		metadata, buffer, err := peekOnce(t, [][]byte{payload[10:]}, []*buf.Buffer{head}, benchStreamSniffers()...)
		if err == nil {
			t.Fatal("expected sniff failure for unknown traffic")
		}
		if metadata.Domain != "" || metadata.Protocol != "" {
			t.Fatal("unknown traffic misidentified")
		}
		if !bytes.Equal(buffer.Bytes(), payload[10:]) {
			t.Fatal("conn payload not preserved for replay")
		}
		if head.Len() != 10 {
			t.Fatal("input buffer mutated")
		}
	})
}
