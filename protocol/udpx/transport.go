//go:build with_udpx

package udpx

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"os"
	"time"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/sing-box/protocol/udpx/internal/contract"
	"github.com/sagernet/sing-box/protocol/udpx/internal/session"
	"github.com/sagernet/sing-box/protocol/udpx/internal/wire"
)

const (
	tcpALPN      = "udpx/3/tcp"
	udpALPN      = "udpx/3/udp"
	setupTimeout = 10 * time.Second
)

type Security struct {
	CertificatePath string `json:"certificate_path"`
	KeyPath         string `json:"key_path"`
	CAPath          string `json:"ca_path"`
	FEC             bool   `json:"fec,omitempty"`
}

func (o Security) config(server bool, name string) (*tls.Config, error) {
	cert, err := tls.LoadX509KeyPair(o.CertificatePath, o.KeyPath)
	if err != nil {
		return nil, err
	}
	pem, err := os.ReadFile(o.CAPath)
	if err != nil {
		return nil, err
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem) {
		return nil, errors.New("udpx: invalid CA")
	}
	cfg := &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}, SessionTicketsDisabled: true}
	if server {
		cfg.ClientAuth = tls.RequireAndVerifyClientCert
		cfg.ClientCAs = roots
		cfg.NextProtos = []string{tcpALPN, udpALPN}
	} else {
		if name == "" {
			return nil, errors.New("udpx: server_name required")
		}
		cfg.RootCAs = roots
		cfg.ServerName = name
	}
	return cfg, nil
}
func settings() *quic.Config {
	return &quic.Config{EnableDatagrams: true, InitialPacketSize: 1280, MaxIncomingStreams: 1, MaxIncomingUniStreams: -1, HandshakeIdleTimeout: setupTimeout, MaxIdleTimeout: 100 * time.Second}
}

type clock struct{}
type timer struct{ *time.Timer }

func (clock) Now() time.Time                          { return time.Now() }
func (clock) NewTimer(d time.Duration) contract.Timer { return timer{time.NewTimer(d)} }
func (t timer) C() <-chan time.Time                   { return t.Timer.C }

type link struct{ q *quic.Conn }

func (l link) Close() error { return l.q.CloseWithError(0, "") }
func (l link) Send(ctx context.Context, p contract.Packet) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if p.Path != 0 || len(p.Bytes) > wire.MaxDatagramSize {
		return net.ErrClosed
	}
	// QUIC queues can block when the path stops draining.
	stop := context.AfterFunc(ctx, func() { l.Close() })
	defer stop()
	if err := l.q.SendDatagram(p.Bytes); err != nil {
		l.Close()
		return errors.Join(net.ErrClosed, err)
	}
	return nil
}
func (l link) Receive(ctx context.Context) (contract.Packet, error) {
	for {
		b, err := l.q.ReceiveDatagram(ctx)
		if err != nil {
			return contract.Packet{}, err
		}
		if len(b) > 0 && b[0] == wire.VersionM2 {
			return contract.Packet{Bytes: b}, nil
		}
	}
}
func establish(ctx context.Context, q *quic.Conn, client, fec bool) (session.Experiment, error) {
	state := q.ConnectionState()
	if len(state.TLS.VerifiedChains) == 0 || !state.SupportsDatagrams.Remote || state.Used0RTT || (state.TLS.NegotiatedProtocol != tcpALPN && state.TLS.NegotiatedProtocol != udpALPN) {
		return nil, errors.New("udpx: incompatible handshake")
	}
	if err := q.SendDatagram(make([]byte, wire.MaxDatagramSize)); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, setupTimeout)
	defer cancel()
	var ctrl *quic.Stream
	var err error
	if client {
		ctrl, err = q.OpenStreamSync(ctx)
	} else {
		ctrl, err = q.AcceptStream(ctx)
	}
	if err != nil {
		return nil, err
	}
	deadline, _ := ctx.Deadline()
	ctrl.SetDeadline(deadline)
	stop := context.AfterFunc(ctx, func() { ctrl.CancelRead(1); ctrl.CancelWrite(1) })
	defer stop()
	defer ctrl.Close()
	if _, err = ctrl.Write([]byte{wire.VersionM2}); err != nil {
		return nil, err
	}
	var b [1]byte
	if _, err = io.ReadFull(ctrl, b[:]); err != nil {
		return nil, err
	}
	if b[0] != wire.VersionM2 {
		return nil, wire.ErrVersion
	}
	tr := session.NewM2(client, link{q}, clock{})
	if !fec {
		if err = tr.SetFEC(0, 0); err != nil {
			tr.Close()
			return nil, err
		}
	}
	return tr, nil
}
