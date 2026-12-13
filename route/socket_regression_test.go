package route

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	R "github.com/sagernet/sing-box/route/rule"
	SBufio "github.com/sagernet/sing/common/bufio"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	mDNS "github.com/miekg/dns"
)

// This fixture is copied unchanged into the benchmark baseline for local-only
// comparisons. It exercises production sniff/rule code and real target services;
// it does not run Box inbound/outbound lifecycle or sample private traffic.
type socketMetric struct {
	Case                 string  `json:"case"`
	Samples              int     `json:"samples"`
	Identified           int     `json:"identified"`
	RouteConsistent      int     `json:"route_consistent"`
	SniffNS              []int64 `json:"sniff_ns"`
	RouteNS              []int64 `json:"route_ns"`
	ConnectionsPerSecond float64 `json:"connections_per_second"`
}

type socketOutcome struct {
	metadata  adapter.InboundContext
	index     int
	sniffTime time.Duration
	routeTime time.Duration
	err       error
}

type socketChunkConn struct {
	net.Conn
	chunk int
}

func (c socketChunkConn) Read(p []byte) (int, error) {
	if c.chunk > 0 && len(p) > c.chunk {
		p = p[:c.chunk]
	}
	return c.Conn.Read(p)
}

func socketSamples(t *testing.T) int {
	t.Helper()
	if value := os.Getenv("PERF_SOCKET_SAMPLES"); value != "" {
		n, err := strconv.Atoi(value)
		if err != nil || n < 1 || n > 1000 {
			t.Fatal("invalid PERF_SOCKET_SAMPLES")
		}
		return n
	}
	return 8
}

func socketRouter(t *testing.T) *Router {
	t.Helper()
	router, _ := newBenchRouter(t, benchRouterOptions{ruleCount: 29})
	// Time sniff separately from routing, preserving the remaining 28 rules and
	// real headless matchers in all 19 deterministic rule sets.
	router.rules = router.rules[1:]
	return router
}

func socketRuleIndex(t *testing.T, router *Router, metadata adapter.InboundContext) int {
	t.Helper()
	selected, index, _, _, err := router.matchRule(context.Background(), &metadata, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if selected == nil {
		return -1
	}
	return index
}

func (m *socketMetric) record(t *testing.T, router *Router, got socketOutcome, protocol, domain string, want adapter.InboundContext) {
	t.Helper()
	if got.err != nil {
		t.Fatal(got.err)
	}
	identified := got.metadata.Protocol == protocol && got.metadata.Domain == domain
	if identified {
		m.Identified++
	}
	consistent := got.index == socketRuleIndex(t, router, want)
	if consistent {
		m.RouteConsistent++
	}
	if os.Getenv("PERF_SOCKET_LEGACY") != "1" && (!identified || !consistent) {
		t.Fatalf("protocol=%q domain=%q rule=%d; want protocol=%q domain=%q rule=%d", got.metadata.Protocol, got.metadata.Domain, got.index, protocol, domain, socketRuleIndex(t, router, want))
	}
	m.SniffNS = append(m.SniffNS, int64(got.sniffTime))
	m.RouteNS = append(m.RouteNS, int64(got.routeTime))
}

func (m *socketMetric) report(t *testing.T, started time.Time) {
	t.Helper()
	m.ConnectionsPerSecond = float64(m.Samples) / time.Since(started).Seconds()
	encoded, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	t.Log("SOCKET_METRIC " + string(encoded))
}

func socketEcho(t *testing.T) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var workers sync.WaitGroup
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			workers.Go(func() {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
				_, _ = io.Copy(conn, conn)
			})
		}
	}()
	t.Cleanup(func() { _ = listener.Close(); <-done; workers.Wait() })
	return listener.Addr().String()
}

func socketTCPProxy(t *testing.T, router *Router, target string, chunk int) (string, <-chan socketOutcome) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	result := make(chan socketOutcome, 1)
	done := make(chan struct{})
	t.Cleanup(func() { _ = listener.Close(); <-done })
	go func() {
		defer close(done)
		var outcome socketOutcome
		defer func() { result <- outcome }()
		conn, err := listener.Accept()
		if err != nil {
			outcome.err = err
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
		metadata := adapter.InboundContext{Network: N.NetworkTCP, Source: M.SocksaddrFromNet(conn.RemoteAddr()), Destination: M.ParseSocksaddr(target)}
		started := time.Now()
		buffer, _, err := router.actionSniff(context.Background(), &metadata, &R.RuleActionSniff{Timeout: 500 * time.Millisecond}, socketChunkConn{conn, chunk}, nil, nil, nil)
		outcome.sniffTime = time.Since(started)
		if buffer != nil {
			defer buffer.Release()
		}
		if err != nil {
			outcome.err = err
			return
		}
		started = time.Now()
		selected, index, buffers, packets, err := router.matchRule(context.Background(), &metadata, nil, nil)
		outcome.routeTime = time.Since(started)
		for _, b := range buffers {
			b.Release()
		}
		N.ReleaseMultiPacketBuffer(packets)
		outcome.metadata, outcome.index = metadata, index
		if selected == nil {
			outcome.index = -1
		}
		if err != nil {
			outcome.err = err
			return
		}
		upstream, err := net.DialTimeout("tcp", target, time.Second)
		if err != nil {
			outcome.err = err
			return
		}
		defer upstream.Close()
		_ = upstream.SetDeadline(time.Now().Add(3 * time.Second))
		// Send every sniffed byte before reading the live connection again.
		if buffer != nil {
			if _, err = io.Copy(upstream, bytes.NewReader(buffer.Bytes())); err != nil {
				outcome.err = err
				return
			}
		}
		copied := make(chan struct{})
		go func() { _, _ = io.Copy(upstream, conn); _ = upstream.(*net.TCPConn).CloseWrite(); close(copied) }()
		_, _ = io.Copy(conn, upstream)
		_ = conn.Close()
		_ = upstream.Close()
		<-copied
	}()
	return listener.Addr().String(), result
}

func TestSocketTCPRegression(t *testing.T) {
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "local-response:"+r.Host) })
	httpTarget := httptest.NewServer(handler)
	defer httpTarget.Close()
	tlsTarget := httptest.NewTLSServer(handler)
	defer tlsTarget.Close()
	echoTarget := socketEcho(t)
	dnsTarget := socketDNSServer(t, "tcp")
	for _, tc := range []struct {
		name, protocol, domain, target string
		chunk                          int
	}{
		{"HTTP", C.ProtocolHTTP, "hit-last.test", httpTarget.Listener.Addr().String(), 0},
		{"HTTP-Fragmented-16B", C.ProtocolHTTP, "hit-last.test", httpTarget.Listener.Addr().String(), 16},
		{"HTTP-Fragmented-1B", C.ProtocolHTTP, "hit-last.test", httpTarget.Listener.Addr().String(), 1},
		{"TLS", C.ProtocolTLS, "hit-last.test", tlsTarget.Listener.Addr().String(), 0},
		{"TLS-Fragmented-64B", C.ProtocolTLS, "hit-last.test", tlsTarget.Listener.Addr().String(), 64},
		{"TLS-Fragmented-1B", C.ProtocolTLS, "hit-last.test", tlsTarget.Listener.Addr().String(), 1},
		{"TLS-NoSNI", C.ProtocolTLS, "", tlsTarget.Listener.Addr().String(), 0},
		{"DNS", C.ProtocolDNS, "", dnsTarget, 0},
		{"DNS-Fragmented-1B", C.ProtocolDNS, "", dnsTarget, 1},
		{"SSH", C.ProtocolSSH, "", echoTarget, 0},
		{"Unknown", "", "", echoTarget, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			router := socketRouter(t)
			metric := socketMetric{Case: tc.name, Samples: socketSamples(t)}
			started := time.Now()
			for range metric.Samples {
				address, result := socketTCPProxy(t, router, tc.target, tc.chunk)
				if tc.protocol == C.ProtocolDNS {
					query := new(mDNS.Msg)
					query.SetQuestion("hit-last.test.", mDNS.TypeA)
					response, _, err := (&mDNS.Client{Net: "tcp", Timeout: 2 * time.Second}).Exchange(query, address)
					if err != nil {
						t.Fatal(err)
					}
					if response.Id != query.Id || len(response.Answer) != 1 {
						t.Fatal("DNS response changed", response)
					}
				} else {
					conn, err := net.DialTimeout("tcp", address, time.Second)
					if err != nil {
						t.Fatal(err)
					}
					_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
					stream := conn
					if tc.protocol == C.ProtocolTLS {
						client := tls.Client(conn, &tls.Config{ServerName: tc.domain, InsecureSkipVerify: true}) // local httptest certificate
						if err = client.Handshake(); err != nil {
							_ = conn.Close()
							t.Fatal(err)
						}
						stream = client
					}
					if tc.protocol == C.ProtocolHTTP || tc.protocol == C.ProtocolTLS {
						_, err = io.WriteString(stream, "GET / HTTP/1.1\r\nHost: hit-last.test\r\nConnection: close\r\n\r\n")
						if tc.protocol == C.ProtocolHTTP {
							_ = conn.(*net.TCPConn).CloseWrite()
						}
						if err != nil {
							t.Fatal(err)
						}
						response, err := http.ReadResponse(bufio.NewReader(stream), nil)
						if err != nil {
							_ = conn.Close()
							t.Fatal(err)
						}
						body, err := io.ReadAll(response.Body)
						_ = response.Body.Close()
						if err != nil || string(body) != "local-response:hit-last.test" {
							t.Fatal("HTTP replay changed", string(body), err)
						}
					} else {
						payload := []byte("SSH-2.0-local-fixture\r\n")
						if tc.protocol == "" {
							payload = bytes.Repeat([]byte{0xff, 0x71, 0x9a, 0x80}, 16)
						}
						if _, err = conn.Write(payload); err != nil {
							t.Fatal(err)
						}
						_ = conn.(*net.TCPConn).CloseWrite()
						response, err := io.ReadAll(conn)
						if err != nil || !bytes.Equal(response, payload) {
							t.Fatal("first bytes changed", response, err)
						}
					}
					_ = stream.Close()
				}
				got := <-result
				want := adapter.InboundContext{Network: N.NetworkTCP, Destination: M.ParseSocksaddr(tc.target), Protocol: tc.protocol, Domain: tc.domain}
				metric.record(t, router, got, tc.protocol, tc.domain, want)
			}
			metric.report(t, started)
		})
	}
}

func socketDNSServer(t *testing.T, network string) string {
	t.Helper()
	handler := mDNS.HandlerFunc(func(w mDNS.ResponseWriter, q *mDNS.Msg) {
		response := new(mDNS.Msg)
		response.SetReply(q)
		response.Answer = []mDNS.RR{&mDNS.A{Hdr: mDNS.RR_Header{Name: q.Question[0].Name, Rrtype: mDNS.TypeA, Class: mDNS.ClassINET, Ttl: 60}, A: net.IPv4(127, 0, 0, 1)}}
		_ = w.WriteMsg(response)
	})
	server := &mDNS.Server{Handler: handler}
	var address string
	if network == "tcp" {
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		server.Listener = listener
		address = listener.Addr().String()
	} else {
		conn, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		server.PacketConn = conn
		address = conn.LocalAddr().String()
	}
	ready := make(chan struct{})
	done := make(chan error, 1)
	server.NotifyStartedFunc = func() { close(ready) }
	go func() { done <- server.ActivateAndServe() }()
	<-ready
	t.Cleanup(func() {
		_ = server.Shutdown()
		if err := <-done; err != nil {
			t.Error(err)
		}
	})
	return address
}

// One client per proxy makes UDP source association unambiguous. Buffered
// Initial datagrams are forwarded in arrival order, then the live socket relays.
func socketUDPProxy(t *testing.T, router *Router, target string) (string, <-chan socketOutcome) {
	t.Helper()
	incoming, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	upstream, err := net.Dial("udp", target)
	if err != nil {
		t.Fatal(err)
	}
	result := make(chan socketOutcome, 1)
	done := make(chan struct{})
	t.Cleanup(func() { _ = incoming.Close(); _ = upstream.Close(); <-done })
	go func() {
		defer close(done)
		var outcome socketOutcome
		metadata := adapter.InboundContext{Network: N.NetworkUDP, Destination: M.ParseSocksaddr(target)}
		started := time.Now()
		_, packets, err := router.actionSniff(context.Background(), &metadata, &R.RuleActionSniff{Timeout: time.Second}, nil, SBufio.NewPacketConn(incoming), nil, nil)
		outcome.sniffTime = time.Since(started)
		defer N.ReleaseMultiPacketBuffer(packets)
		outcome.metadata = metadata
		if err != nil {
			outcome.err = err
			result <- outcome
			return
		}
		started = time.Now()
		selected, index, buffers, more, err := router.matchRule(context.Background(), &metadata, nil, nil)
		outcome.routeTime = time.Since(started)
		for _, b := range buffers {
			b.Release()
		}
		N.ReleaseMultiPacketBuffer(more)
		outcome.index = index
		if selected == nil {
			outcome.index = -1
		}
		if err != nil {
			outcome.err = err
			result <- outcome
			return
		}
		if len(packets) == 0 {
			outcome.err = E.New("no sniffed datagrams")
			result <- outcome
			return
		}
		peer := packets[0].Destination.UDPAddr()
		for _, packet := range packets {
			if _, err = upstream.Write(packet.Buffer.Bytes()); err != nil {
				outcome.err = err
				result <- outcome
				return
			}
		}
		result <- outcome
		replies := make(chan struct{})
		go func() {
			defer close(replies)
			p := make([]byte, 65535)
			for {
				n, err := upstream.Read(p)
				if err != nil {
					return
				}
				if _, err = incoming.WriteTo(p[:n], peer); err != nil {
					return
				}
			}
		}()
		p := make([]byte, 65535)
		for {
			n, addr, err := incoming.ReadFrom(p)
			if err != nil {
				break
			}
			if addr.String() != peer.String() {
				continue
			}
			if _, err = upstream.Write(p[:n]); err != nil {
				break
			}
		}
		_ = upstream.Close()
		<-replies
	}()
	return incoming.LocalAddr().String(), result
}

func TestSocketUDPRegression(t *testing.T) {
	t.Run("DNS", func(t *testing.T) {
		router := socketRouter(t)
		target := socketDNSServer(t, "udp")
		metric := socketMetric{Case: "UDP-DNS", Samples: socketSamples(t)}
		started := time.Now()
		for range metric.Samples {
			address, result := socketUDPProxy(t, router, target)
			query := new(mDNS.Msg)
			query.SetQuestion("hit-last.test.", mDNS.TypeA)
			response, _, err := (&mDNS.Client{Net: "udp", Timeout: time.Second}).Exchange(query, address)
			if err != nil {
				t.Fatal(err)
			}
			if response.Id != query.Id || len(response.Answer) != 1 {
				t.Fatal("UDP DNS response changed")
			}
			metric.record(t, router, <-result, C.ProtocolDNS, "", adapter.InboundContext{Network: N.NetworkUDP, Destination: M.ParseSocksaddr(target), Protocol: C.ProtocolDNS})
		}
		metric.report(t, started)
	})
	t.Run("QUIC", func(t *testing.T) {
		certificate := httptest.NewTLSServer(http.NotFoundHandler())
		defer certificate.Close()
		server, err := quic.ListenAddr("127.0.0.1:0", &tls.Config{Certificates: certificate.TLS.Certificates, NextProtos: []string{"socket-test"}}, &quic.Config{})
		if err != nil {
			t.Fatal(err)
		}
		defer server.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		done := make(chan error, 1)
		count := socketSamples(t)
		go func() {
			for range count {
				conn, err := server.Accept(ctx)
				if err != nil {
					done <- err
					return
				}
				stream, err := conn.AcceptStream(ctx)
				if err != nil {
					done <- err
					return
				}
				payload, err := io.ReadAll(stream)
				if err == nil {
					_, err = stream.Write(payload)
				}
				_ = stream.Close()
				if err != nil {
					done <- err
					return
				}
			}
			done <- nil
		}()
		router := socketRouter(t)
		metric := socketMetric{Case: "QUIC", Samples: count}
		started := time.Now()
		for range count {
			address, result := socketUDPProxy(t, router, server.Addr().String())
			client, err := quic.DialAddr(ctx, address, &tls.Config{ServerName: "hit-last.test", InsecureSkipVerify: true, NextProtos: []string{"socket-test"}}, &quic.Config{})
			if err != nil {
				t.Fatal(err)
			}
			stream, err := client.OpenStreamSync(ctx)
			if err != nil {
				t.Fatal(err)
			}
			payload := []byte("QUIC local application request")
			if _, err = stream.Write(payload); err != nil {
				t.Fatal(err)
			}
			_ = stream.Close()
			response, err := io.ReadAll(stream)
			if err != nil || !bytes.Equal(response, payload) {
				t.Fatal("QUIC replay changed", string(response), err)
			}
			_ = client.CloseWithError(0, "")
			metric.record(t, router, <-result, C.ProtocolQUIC, "hit-last.test", adapter.InboundContext{Network: N.NetworkUDP, Destination: M.ParseSocksaddr(server.Addr().String()), Protocol: C.ProtocolQUIC, Domain: "hit-last.test"})
		}
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		metric.report(t, started)
	})
}
