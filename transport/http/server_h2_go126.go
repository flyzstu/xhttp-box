//go:build !go1.27

package http

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
)

// Go 1.26 skips preface detection on any ConnectionState provider, but
// dispatches ALPN only for *tls.Conn. The buffered connection is neither
// raw TLS nor plaintext. Use the bundled server's preface handoff directly.
type prefaceConn struct{ net.Conn }

func (c prefaceConn) UnencryptedNetConn() net.Conn { return c.Conn }

type contextualHandler struct {
	http.Handler
	ctx context.Context
}

func (h contextualHandler) BaseContext() context.Context { return h.ctx }

func serveBufferedTLS(ctx context.Context, server *http.Server, conn net.Conn) error {
	// Serve installs the protocol handlers before its first Accept.
	if err := server.Serve(&singleConnListener{}); !errors.Is(err, net.ErrClosed) {
		return err
	}
	handoff := server.TLSNextProto["unencrypted_http2"]
	if handoff == nil {
		return errors.New("HTTP/2 preface handoff unavailable")
	}
	handoff(server, tls.Client(prefaceConn{conn}, &tls.Config{}), contextualHandler{server.Handler, ctx})
	return nil
}

const consumeTLSPreface = true
