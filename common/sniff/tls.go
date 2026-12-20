package sniff

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing/common/bufio"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
)

func TLSClientHello(ctx context.Context, metadata *adapter.InboundContext, reader io.Reader) error {
	// Fast path: a complete, canonical ClientHello is parsed directly for its
	// SNI without a crypto/tls handshake. Truncated input reports
	// ErrNeedMoreData for the cross-read retry. Everything else falls back to
	// the complete parser below, which stays the authority on acceptance.
	var capture bytes.Buffer
	if sni, outcome := parseClientHelloSNI(reader, &capture); outcome == helloComplete {
		metadata.Protocol = C.ProtocolTLS
		if domain := M.ParseSocksaddrHostPort(sni, 0).Fqdn; domain != "" {
			metadata.Domain = domain
		}
		return nil
	} else if outcome == helloNeedMore {
		return E.Cause1(ErrNeedMoreData, io.ErrUnexpectedEOF)
	}
	reader = io.MultiReader(bytes.NewReader(capture.Bytes()), reader)
	var clientHello *tls.ClientHelloInfo
	err := tls.Server(bufio.NewReadOnlyConn(reader), &tls.Config{
		GetConfigForClient: func(argHello *tls.ClientHelloInfo) (*tls.Config, error) {
			clientHello = argHello
			return nil, nil
		},
	}).HandshakeContext(ctx)
	if clientHello != nil {
		metadata.Protocol = C.ProtocolTLS
		if domain := M.ParseSocksaddrHostPort(clientHello.ServerName, 0).Fqdn; domain != "" {
			metadata.Domain = domain
		}
		return nil
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return E.Cause1(ErrNeedMoreData, err)
	} else {
		return err
	}
}
