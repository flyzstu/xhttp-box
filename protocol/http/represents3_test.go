package http

import (
	"context"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter/outbound"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"
)

func TestRepresents3(t *testing.T) {
	registry := outbound.NewRegistry()
	RegisterOutbound(registry)
	raw, ok := registry.CreateOptions("represents3")
	if !ok {
		t.Fatal("missing registration")
	}
	opts := raw.(*option.HTTPOutboundOptions)
	opts.Server = "127.0.0.1"
	ctx := context.Background()
	create := func() (*Outbound, error) {
		obj, err := newRepresents3(ctx, nil, log.NewNOPFactory().Logger(), "test", *opts)
		if err != nil {
			return nil, err
		}
		return obj.(*Outbound), nil
	}
	for _, v := range []int{0, 1, 2} {
		opts.Version = v
		h, err := create()
		if err != nil {
			t.Fatal(err)
		}
		defer h.client.Close()
		if h.Type() != C.TypeRepresents3 || len(h.Network()) != 1 || h.Network()[0] != "tcp" {
			t.Fatal(h.Type(), h.Network())
		}
		if _, err = h.ListenPacket(ctx, M.Socksaddr{}); err == nil {
			t.Fatal("accepted UDP")
		}
		if _, err = h.DialContext(ctx, "udp", M.Socksaddr{}); err == nil {
			t.Fatal("dialed UDP")
		}
	}
	opts.Version = 3
	if _, err := create(); err == nil {
		t.Fatal("accepted HTTP/3")
	}
	opts.Version = 0
	opts.TLS = &option.OutboundTLSOptions{}
	if _, err := create(); err == nil {
		t.Fatal("accepted plaintext")
	}
}

func TestRepresents3Connect(t *testing.T) {
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor != 2 || r.Method != "CONNECT" || r.Host != "example.org:443" || r.Header.Get("Proxy-Authorization") != "Basic dTpw" {
			t.Errorf("unexpected request %s %s %s", r.Proto, r.Method, r.Host)
			w.WriteHeader(400)
			return
		}
		w.WriteHeader(200)
		w.(http.Flusher).Flush()
		b := make([]byte, 4)
		if _, err := io.ReadFull(r.Body, b); err != nil {
			t.Error(err)
			return
		}
		w.Write(b)
		w.(http.Flusher).Flush()
	}))
	server.EnableHTTP2 = true
	server.StartTLS()
	defer server.Close()
	addr := M.ParseSocksaddr(server.Listener.Addr().String())
	var opts option.HTTPOutboundOptions
	opts.Server = addr.Addr.String()
	opts.ServerPort = addr.Port
	opts.Username, opts.Password = "u", "p"
	cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	opts.TLS = &option.OutboundTLSOptions{Enabled: true, Certificate: []string{string(cert)}}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	obj, err := newRepresents3(ctx, nil, log.NewNOPFactory().Logger(), "test", opts)
	if err != nil {
		t.Fatal(err)
	}
	defer obj.(*Outbound).client.Close()
	conn, err := obj.DialContext(ctx, "tcp", M.ParseSocksaddr("example.org:443"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err = conn.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 4)
	if _, err = io.ReadFull(conn, b); err != nil || string(b) != "ping" {
		t.Fatal(err, string(b))
	}
}
