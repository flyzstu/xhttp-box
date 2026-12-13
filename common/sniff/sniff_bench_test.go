package sniff_test

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/sniff"
	"github.com/sagernet/sing/common/buf"

	mDNS "github.com/miekg/dns"
)

// Reproducible sniff benchmarks. Payloads are generated once (deterministic),
// never captured from live traffic. Run with:
//
//	go test ./common/sniff -run '^$' -bench . -benchmem -count 5

type benchAddr struct{}

func (benchAddr) Network() string { return "bench" }
func (benchAddr) String() string  { return "bench" }

// benchConn replays fixed chunks as reads. A read returns at most one chunk.
type benchConn struct {
	chunks    [][]byte
	readIndex int
	remaining []byte
}

func newBenchConn(chunks ...[]byte) *benchConn {
	return &benchConn{chunks: chunks}
}

func (c *benchConn) Read(p []byte) (int, error) {
	for len(c.remaining) == 0 {
		if c.readIndex >= len(c.chunks) {
			return 0, io.EOF
		}
		c.remaining = c.chunks[c.readIndex]
		c.readIndex++
	}
	n := copy(p, c.remaining)
	c.remaining = c.remaining[n:]
	return n, nil
}

func (c *benchConn) Write(p []byte) (int, error) { return len(p), nil }
func (c *benchConn) Close() error                { return nil }
func (c *benchConn) LocalAddr() net.Addr         { return benchAddr{} }
func (c *benchConn) RemoteAddr() net.Addr        { return benchAddr{} }
func (c *benchConn) SetDeadline(time.Time) error      { return nil }
func (c *benchConn) SetReadDeadline(time.Time) error  { return nil }
func (c *benchConn) SetWriteDeadline(time.Time) error { return nil }

func (c *benchConn) reset() {
	c.readIndex = 0
	c.remaining = nil
}

// captureTLSClientHello performs a real crypto/tls handshake against a pipe and
// returns the raw TLS record carrying the ClientHello (with SNI).
func captureTLSClientHello(sni string) []byte {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	go func() {
		conn := tls.Client(client, &tls.Config{
			ServerName:         sni,
			InsecureSkipVerify: true, //nolint:gosec // benchmark fixture
			MinVersion:         tls.VersionTLS12,
		})
		_ = conn.Handshake()
	}()
	var hello []byte
	tmp := make([]byte, 32*1024)
	_ = server.SetReadDeadline(time.Now().Add(5 * time.Second))
	for {
		n, err := server.Read(tmp)
		hello = append(hello, tmp[:n]...)
		if err != nil {
			break
		}
		if len(hello) >= 5 {
			recordLen := int(binary.BigEndian.Uint16(hello[3:5]))
			if len(hello) >= 5+recordLen {
				break
			}
		}
	}
	if len(hello) < 5 {
		panic("failed to capture TLS client hello")
	}
	return hello
}

func buildHTTPGet() []byte {
	return []byte("GET /index.html HTTP/1.1\r\nHost: example.org\r\nUser-Agent: xhttp-box-bench\r\nAccept: */*\r\n\r\n")
}

func buildSSHBanner() []byte {
	return []byte("SSH-2.0-OpenSSH_9.6\r\n")
}

func buildDNSQueryTCP() []byte {
	msg := new(mDNS.Msg)
	msg.SetQuestion("example.org.", mDNS.TypeA)
	wire, err := msg.Pack()
	if err != nil {
		panic(err)
	}
	packet := make([]byte, 2+len(wire))
	binary.BigEndian.PutUint16(packet[:2], uint16(len(wire)))
	copy(packet[2:], wire)
	return packet
}

// buildUnknownPayload builds traffic no sniffer accepts. The leading zero
// length field makes the DNS sniffer reject it deterministically.
func buildUnknownPayload() []byte {
	payload := make([]byte, 64)
	for i := range payload {
		payload[i] = 0xEE
	}
	payload[0], payload[1] = 0, 0
	return payload
}

func splitChunks(payload []byte, size int) [][]byte {
	var chunks [][]byte
	for len(payload) > 0 {
		n := size
		if n > len(payload) {
			n = len(payload)
		}
		chunks = append(chunks, payload[:n])
		payload = payload[n:]
	}
	return chunks
}

var (
	tlsHelloOnce sync.Once
	tlsHelloData []byte
	quicOnce     sync.Once
	quicPackets  [][]byte
)

func benchTLSHello() []byte {
	tlsHelloOnce.Do(func() {
		tlsHelloData = captureTLSClientHello("example.org")
	})
	return tlsHelloData
}

// benchQUICPackets captures real quic-go UDP datagrams carrying a TLS
// ClientHello split across QUIC Initial packets (CRYPTO frames accumulate in
// metadata.SniffContext). It returns the packet prefix up to and including the
// datagram that completes the ClientHello, like one connection's UDP stream.
func benchQUICPackets(tb testing.TB) [][]byte {
	quicOnce.Do(func() {
		udpConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
		if err != nil {
			quicPackets = nil
			return
		}
		defer udpConn.Close()
		serverAddr := udpConn.LocalAddr().(*net.UDPAddr)
		packetsChan := make(chan [][]byte, 1)
		go func() {
			var packets [][]byte
			_ = udpConn.SetReadDeadline(time.Now().Add(3 * time.Second))
			for range 5 {
				p := make([]byte, 2048)
				n, _, err := udpConn.ReadFromUDP(p)
				if err != nil {
					break
				}
				packets = append(packets, p[:n])
			}
			packetsChan <- packets
		}()
		clientConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
		if err != nil {
			quicPackets = nil
			return
		}
		defer clientConn.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_, _ = quic.Dial(ctx, clientConn, serverAddr, &tls.Config{
			ServerName:         "example.org",
			InsecureSkipVerify: true, //nolint:gosec // benchmark fixture
			NextProtos:         []string{"h3"},
		}, &quic.Config{})
		select {
		case packets := <-packetsChan:
			var shared adapter.InboundContext
			for i, packet := range packets {
				if sniff.QUICClientHello(context.Background(), &shared, packet) == nil && shared.Domain != "" {
					quicPackets = packets[:i+1]
					return
				}
			}
		case <-time.After(5 * time.Second):
		}
	})
	if quicPackets == nil {
		tb.Skip("failed to capture QUIC initial packets")
	}
	return quicPackets
}

func benchStreamSniffers() []sniff.StreamSniffer {
	// production default order (route/route.go actionSniff)
	return []sniff.StreamSniffer{
		sniff.TLSClientHello,
		sniff.HTTPHost,
		sniff.StreamDomainNameQuery,
		sniff.BitTorrent,
		sniff.SSH,
		sniff.RDP,
	}
}

// runPeekStream measures one stream identification workload and reports
// identify-rate (share of iterations that yielded Domain or Protocol). The
// multi-sniffer cases report 0.000 on the baseline because PeekStream shares
// one consumed bytes.Reader across sniffers (fixed in the next commit); the
// workload itself is identical before and after. Unknown traffic must stay
// unidentified in both.
func runPeekStream(b *testing.B, conn *benchConn, metadata *adapter.InboundContext, sniffers []sniff.StreamSniffer, expectUnknown bool) {
	ctx := context.Background()
	identified := 0
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		conn.reset()
		metadata.Protocol = ""
		metadata.Domain = ""
		metadata.Client = ""
		sniffBuffer := buf.New()
		_ = sniff.PeekStream(ctx, metadata, conn, nil, sniffBuffer, 0, sniffers...)
		sniffBuffer.Release()
		if metadata.Domain != "" || metadata.Protocol != "" {
			identified++
		}
	}
	b.ReportMetric(float64(identified)/float64(b.N), "identify-rate")
	if expectUnknown && identified != 0 {
		b.Fatal("unknown traffic was misidentified")
	}
}

func BenchmarkPeekStream(b *testing.B) {
	tlsHello := benchTLSHello()
	httpGet := buildHTTPGet()
	dnsQuery := buildDNSQueryTCP()
	sshBanner := buildSSHBanner()
	unknown := buildUnknownPayload()

	sniffers := benchStreamSniffers()

	b.Run("TLS", func(b *testing.B) {
		runPeekStream(b, newBenchConn(tlsHello), &adapter.InboundContext{}, sniffers, false)
	})
	b.Run("HTTP", func(b *testing.B) {
		runPeekStream(b, newBenchConn(httpGet), &adapter.InboundContext{}, sniffers, false)
	})
	b.Run("HTTP-HTTPOnly", func(b *testing.B) {
		runPeekStream(b, newBenchConn(httpGet), &adapter.InboundContext{}, []sniff.StreamSniffer{sniff.HTTPHost}, false)
	})
	b.Run("DNS", func(b *testing.B) {
		runPeekStream(b, newBenchConn(dnsQuery), &adapter.InboundContext{}, sniffers, false)
	})
	b.Run("SSH", func(b *testing.B) {
		runPeekStream(b, newBenchConn(sshBanner), &adapter.InboundContext{}, sniffers, false)
	})
	b.Run("Unknown", func(b *testing.B) {
		runPeekStream(b, newBenchConn(unknown), &adapter.InboundContext{}, sniffers, true)
	})
	b.Run("HTTP-Fragmented-16B", func(b *testing.B) {
		runPeekStream(b, newBenchConn(splitChunks(httpGet, 16)...), &adapter.InboundContext{}, sniffers, false)
	})
	b.Run("TLS-Fragmented-64B", func(b *testing.B) {
		runPeekStream(b, newBenchConn(splitChunks(tlsHello, 64)...), &adapter.InboundContext{}, sniffers, false)
	})
	b.Run("TLS-Fragmented-1B", func(b *testing.B) {
		runPeekStream(b, newBenchConn(splitChunks(tlsHello, 1)...), &adapter.InboundContext{}, sniffers, false)
	})
	b.Run("HTTP-Fragmented-1B", func(b *testing.B) {
		runPeekStream(b, newBenchConn(splitChunks(httpGet, 1)...), &adapter.InboundContext{}, sniffers, false)
	})
	b.Run("DNS-Fragmented-1B", func(b *testing.B) {
		runPeekStream(b, newBenchConn(splitChunks(dnsQuery, 1)...), &adapter.InboundContext{}, sniffers, false)
	})
	b.Run("TLS-NoSNI", func(b *testing.B) {
		runPeekStream(b, newBenchConn(buildTestClientHello("", helloOpts{})), &adapter.InboundContext{}, sniffers, false)
	})
	b.Run("TLS-ECHFallback", func(b *testing.B) {
		// the light parser defers ECH to the full crypto/tls parser
		runPeekStream(b, newBenchConn(buildTestClientHello("ech.example", helloOpts{ech: true})), &adapter.InboundContext{}, sniffers, false)
	})
	b.Run("HTTP-BadMethod", func(b *testing.B) {
		runPeekStream(b, newBenchConn([]byte("BAD@METHOD / HTTP/1.1\r\nHost: x\r\n\r\n")), &adapter.InboundContext{}, sniffers, true)
	})
}

func BenchmarkPeekPacket(b *testing.B) {
	dnsMsg := new(mDNS.Msg)
	dnsMsg.SetQuestion("example.org.", mDNS.TypeA)
	dnsWire, err := dnsMsg.Pack()
	if err != nil {
		b.Fatal(err)
	}

	b.Run("DNS", func(b *testing.B) {
		ctx := context.Background()
		b.ReportAllocs()
		b.ResetTimer()
		for b.Loop() {
			var metadata adapter.InboundContext
			if err := sniff.PeekPacket(ctx, &metadata, dnsWire, sniff.DomainNameQuery); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("QUIC", func(b *testing.B) {
		packets := benchQUICPackets(b)
		ctx := context.Background()
		b.ReportAllocs()
		b.ResetTimer()
		for b.Loop() {
			var metadata adapter.InboundContext
			var err error
			for _, packet := range packets {
				err = sniff.QUICClientHello(ctx, &metadata, packet)
			}
			if err != nil {
				b.Fatal("QUICClientHello: ", err)
			}
			if metadata.Domain != "example.org" {
				b.Fatal("unexpected domain: ", metadata.Domain)
			}
		}
	})
}
