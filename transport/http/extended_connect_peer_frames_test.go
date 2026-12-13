package http

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"golang.org/x/net/http2/hpack"

	"github.com/stretchr/testify/require"
)

// extendedConnectPeer is an HTTP/2 peer that parses frames itself, so whether
// its first SETTINGS frame announces SETTINGS_ENABLE_CONNECT_PROTOCOL is the
// only thing that varies. It lives outside this package's build: a plain build
// runs exactly the same cases as the badlinkname build.
type extendedConnectPeer struct {
	announce    bool
	head        atomic.Pointer[[]byte]
	tunnelled   chan struct{}
	tunnelOnce  sync.Once
	connections atomic.Int32
}

func (p *extendedConnectPeer) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	conn, buffered, err := http.NewResponseController(writer).Hijack()
	if err != nil {
		panic(err)
	}
	p.serve(&bufferedConn{Conn: conn, reader: buffered})
	conn.Close()
}

type bufferedConn struct {
	net.Conn
	reader io.Reader
}

func (c *bufferedConn) Read(buffer []byte) (int, error) {
	return c.reader.Read(buffer)
}

// NewClientConn serves the connection with frames directly: Transport.
// NewClientConn never falls back to the HTTP/1 handler that ServeHTTP is, so
// without this the peer would look like a plain HTTP/2 server that never
// sends a SETTINGS frame.
func (p *extendedConnectPeer) NewClientConn(conn net.Conn, _ func()) (http.RoundTripper, error) {
	go p.serve(conn)
	return peerRoundTripper{}, nil
}

type peerRoundTripper struct{}

func (peerRoundTripper) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, http.ErrNotSupported
}

func (peerRoundTripper) Close() error { return nil }

// CloseIdleConnections keeps Transport.NewClientConn IDs stable; DialContext
// is borrowed by httptest-style setups and must not be called here.
func (peerRoundTripper) CloseIdleConnections() {}

// AltProto advertises that the connection speaks HTTP/2 with prior knowledge:
// Transport.NewClientConn only wraps the conn in an HTTP/2 client for an
// "http" scheme when the RoundTripper says it handles that scheme.
func (peerRoundTripper) AltProto() map[string]http.RoundTripper {
	return map[string]http.RoundTripper{"http": peerRoundTripper{}}
}

const (
	peerFrameData                    = 0x0
	peerFrameHeaders                 = 0x1
	peerFrameSettings                = 0x4
	peerFrameGoAway                  = 0x7
	peerFlagEndStream                = 0x1
	peerFlagAck                      = 0x1
	peerFlagEndHeaders               = 0x4
	peerSettingEnableConnectProtocol = 0x8
)

func (p *extendedConnectPeer) serve(conn net.Conn) {
	p.connections.Add(1)
	defer conn.Close()
	preface := make([]byte, len(http2Preface))
	if _, err := io.ReadFull(conn, preface); err != nil {
		return
	}
	// MAX_HEADER_LIST_SIZE keeps the client from resetting the stream after
	// the headers; ENABLE_CONNECT_PROTOCOL is the variable under test.
	settings := []byte{0x00, 0x06, 0x00, 0x00, 0x10, 0x00}
	if p.announce {
		settings = append(settings, 0x00, 0x08, 0x00, 0x00, 0x00, 0x01)
	}
	settingsFrame := peerFrame(peerFrameSettings, 0, 0, settings)
	if _, err := conn.Write(settingsFrame); err != nil {
		return
	}
	totalFrames := 0
	for index := 0; ; index++ {
		totalFrames++
		frame, err := peerReadFrame(conn)
		if err != nil {
			return
		}
		switch frame.frameType {
		case peerFrameSettings:
			if frame.flags&peerFlagAck == 0 {
				if _, err := conn.Write(peerFrame(peerFrameSettings, peerFlagAck, 0, nil)); err != nil {
					return
				}
			}
		case peerFrameHeaders:
			if frame.streamID%2 != 1 {
				continue // trailers of the request stream
			}
			p.head.Store(&frame.payload)
			if !p.announce || !peerHeaderHasProtocol(frame.payload) {
				// The peer answers the capability question by refusing the
				// stream: GOAWAY(NO_ERROR) ends the connection.
				_, _ = conn.Write(peerFrame(peerFrameGoAway, 0, 0, []byte{0, 0, 0, 0, 0, 0, 0, 1, 0}))
				return
			}
			// ":status: 200" as a literal with the static index, which any
			// dynamic table state can carry; no END_STREAM: the tunnel is
			// open.
			if _, err := conn.Write(peerFrame(peerFrameHeaders, peerFlagEndHeaders, frame.streamID, []byte{0x48, 0x03, '2', '0', '0'})); err != nil {
				return
			}
			p.tunnelOnce.Do(func() { close(p.tunnelled) })
		case peerFrameData:
			if frame.streamID%2 == 0 {
				continue
			}
			if len(frame.payload) == 0 {
				continue
			}
			if _, err := conn.Write(peerFrame(peerFrameData, frame.flags&peerFlagEndStream, frame.streamID, frame.payload)); err != nil {
				return
			}
		case peerFrameGoAway:
			return
		}
	}
}

type peerFrameRecord struct {
	frameType byte
	flags     byte
	streamID  uint32
	payload   []byte
}

func peerReadFrame(conn net.Conn) (peerFrameRecord, error) {
	var header [9]byte
	if _, err := io.ReadFull(conn, header[:]); err != nil {
		return peerFrameRecord{}, err
	}
	record := peerFrameRecord{
		frameType: header[3],
		flags:     header[4],
		streamID:  uint32(header[5]&0x7f)<<24 | uint32(header[6])<<16 | uint32(header[7])<<8 | uint32(header[8]),
	}
	length := int(header[0])<<16 | int(header[1])<<8 | int(header[2])
	record.payload = make([]byte, length)
	if _, err := io.ReadFull(conn, record.payload); err != nil {
		return peerFrameRecord{}, err
	}
	// CONTINUATION frames are folded into the header block they continue.
	for record.frameType == peerFrameHeaders && record.flags&0x4 == 0 {
		continuation, err := peerReadFrame(conn)
		if err != nil {
			return peerFrameRecord{}, err
		}
		if continuation.frameType != 0x9 {
			return continuation, nil
		}
		record.payload = append(record.payload, continuation.payload...)
		if continuation.flags&0x4 != 0 {
			break
		}
	}
	return record, nil
}

func peerFrame(frameType byte, flags byte, streamID uint32, payload []byte) []byte {
	frame := make([]byte, 9+len(payload))
	frame[0] = byte(len(payload) >> 16)
	frame[1] = byte(len(payload) >> 8)
	frame[2] = byte(len(payload))
	frame[3] = frameType
	frame[4] = flags
	frame[5] = byte(streamID >> 24 & 0x7f)
	frame[6] = byte(streamID >> 16)
	frame[7] = byte(streamID >> 8)
	frame[8] = byte(streamID)
	copy(frame[9:], payload)
	return frame
}

// peerHeaderHasProtocol reports whether an HPACK block carries the
// ":protocol" field. Fields can be written with any dynamic table state, so
// the block is decoded rather than pattern-matched: names that decode to
// ":protocol" are what the client sent.
func peerHeaderHasProtocol(block []byte) bool {
	decoder := hpack.NewDecoder(4096, func(field hpack.HeaderField) {})
	decoder.SetEmitFunc(func(field hpack.HeaderField) {})
	fields := make([]hpack.HeaderField, 0, 8)
	decoder.SetEmitFunc(func(field hpack.HeaderField) {
		fields = append(fields, field)
	})
	if _, err := decoder.Write(block); err != nil {
		return false
	}
	for _, field := range fields {
		if field.Name == ":protocol" {
			return true
		}
	}
	return false
}

// startFramesPeer serves the frame peer over TLS/ALPN h2 and returns it with
// the certificate pool a client needs to trust it.
func startFramesPeer(t *testing.T, announce bool) (*extendedConnectPeer, string, *x509.CertPool, *tls.Certificate) {
	t.Helper()
	certificate := generatePeerCertificate(t)
	pool := x509.NewCertPool()
	pool.AddCert(certificate.Leaf)
	peer := &extendedConnectPeer{
		announce:  announce,
		tunnelled: make(chan struct{}),
	}
	serverTLS := &tls.Config{Certificates: []tls.Certificate{certificate}, NextProtos: []string{"h2"}}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() {
		listener.Close()
	})
	go func() {
		for {
			conn, acceptErr := listener.Accept()
			if acceptErr != nil {
				return
			}
			serverConn := tls.Server(conn, serverTLS)
			go func() {
				// The peer only speaks HTTP/2: a client that did not negotiate
				// it fails to connect, which keeps the cases honest about the
				// transport under test.
				handshakeErr := serverConn.Handshake()
				if handshakeErr != nil || serverConn.ConnectionState().NegotiatedProtocol != "h2" {
					serverConn.Close()
					return
				}
				peer.serve(serverConn)
			}()
		}
	}()
	return peer, listener.Addr().String(), pool, &certificate
}

// generatePeerCertificate makes a self-signed certificate for example.org.
func generatePeerCertificate(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "example.org"},
		DNSNames:     []string{"example.org"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)
	leaf, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}
}

// newPeerClient builds a tunnel client whose HTTP/2 branch talks to the peer.
func newPeerClient(t *testing.T, peerAddress string, rootCAs *x509.CertPool, serverName string, disableVersionFallback bool) *Client {
	t.Helper()
	client, err := NewClient(ClientOptions{
		Server:                 M.ParseSocksaddr(peerAddress),
		Dialer:                 &testTLSDialer{Dialer: nil, rootCAs: rootCAs, serverName: serverName},
		HTTP1Dialer:            N.SystemDialer,
		Version:                2,
		DisableVersionFallback: disableVersionFallback,
	})
	require.NoError(t, err)
	t.Cleanup(func() {
		client.Close()
	})
	return client
}

func peerRoundTrip(t *testing.T, conn io.ReadWriteCloser, payload string) {
	t.Helper()
	_, err := conn.Write([]byte(payload))
	require.NoError(t, err)
	buffer := make([]byte, len(payload))
	_, err = io.ReadFull(conn, buffer)
	require.NoError(t, err)
	require.Equal(t, payload, string(buffer))
}

// TestExtendedConnectPeerAccepts pins the client on its own: a build whose
// own server cannot announce extended CONNECT still sends the request to a
// peer that does, the peer sees the ":protocol" field, and the tunnel
// carries bytes both ways.
func TestExtendedConnectPeerAccepts(t *testing.T) {
	peer, peerAddress, pool, _ := startFramesPeer(t, true)
	client := newPeerClient(t, peerAddress, pool, "example.org", true)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, err := client.OpenTunnel(ctx, "connect-udp", "/.well-known/masque/udp/127.0.0.1/1/")
	require.NoError(t, err)
	defer conn.Close()
	select {
	case <-peer.tunnelled:
	case <-ctx.Done():
		t.Fatal("the tunnel was not established")
	}
	require.True(t, peerHeaderHasProtocol(*peer.head.Load()), "the peer must receive :protocol")
	peerRoundTrip(t, conn, "extended connect payload")
}

// TestExtendedConnectPeerRejects pins the other answer: a peer whose first
// SETTINGS frame does not enable extended CONNECT never receives the
// request, because the stdlib client reports the missing capability before
// writing any HEADERS frame; the client surfaces that as the version
// fallback signal instead of retrying on the same connection.
func TestExtendedConnectPeerRejects(t *testing.T) {
	peer, peerAddress, pool, _ := startFramesPeer(t, false)
	client := newPeerClient(t, peerAddress, pool, "example.org", true)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, err := client.OpenTunnel(ctx, "connect-udp", "/.well-known/masque/udp/127.0.0.1/1/")
	require.ErrorIs(t, err, errExtendedConnectUnsupported)
	time.Sleep(100 * time.Millisecond)
	require.Nil(t, peer.head.Load(), "the client must not send a request the peer cannot answer")
	require.Positive(t, peer.connections.Load())
}
