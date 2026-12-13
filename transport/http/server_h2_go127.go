//go:build go1.27

package http

import (
	"context"
	"net"
	"net/http"
)

// Go 1.27 dispatches the buffered TLS connection via Server.Serve.
const consumeTLSPreface = false

func serveBufferedTLS(context.Context, *http.Server, net.Conn) error { return http.ErrNotSupported }
