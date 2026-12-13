package v2rayxhttp

import (
	"context"
	"errors"
	"net/http"
	"testing"

	"github.com/sagernet/sing-box/option"

	"github.com/stretchr/testify/require"
)

type xmuxTestTransport struct{}

func (xmuxTestTransport) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, errors.New("not used")
}

func newTestXMux(config xmuxConfig) *xmuxManager {
	return newXMuxManager(config, func() http.RoundTripper { return xmuxTestTransport{} })
}

func TestXMuxMaxConnections(t *testing.T) {
	manager := newTestXMux(xmuxConfig{maxConnections: byteRange{from: 4, to: 4}})
	clients := map[*xmuxClient]struct{}{}
	for range 32 {
		client := manager.acquireConnection()
		clients[client] = struct{}{}
		manager.doneConnection(client)
	}
	require.Len(t, clients, 4)
}

func TestXMuxReuseAndRequestBudgets(t *testing.T) {
	t.Run("connection reuse", func(t *testing.T) {
		manager := newTestXMux(xmuxConfig{maxReuse: byteRange{from: 2, to: 2}})
		clients := map[*xmuxClient]struct{}{}
		for range 64 {
			client := manager.acquireConnection()
			clients[client] = struct{}{}
			manager.doneConnection(client)
		}
		require.Len(t, clients, 32)
	})
	t.Run("request budget", func(t *testing.T) {
		manager := newTestXMux(xmuxConfig{maxRequests: byteRange{from: 2, to: 2}})
		clients := map[*xmuxClient]struct{}{}
		for range 64 {
			client := manager.acquireConnection()
			clients[client] = struct{}{}
			manager.doneConnection(client)
		}
		require.Len(t, clients, 32)
	})
	t.Run("packet request rotates after budget", func(t *testing.T) {
		manager := newTestXMux(xmuxConfig{maxRequests: byteRange{from: 2, to: 2}})
		first := manager.acquireConnection() // consumes the stream-down request
		require.True(t, manager.consumePacketRequest(first))
		require.False(t, manager.consumePacketRequest(first))
		second := manager.acquireRequest()
		require.NotSame(t, first, second)
		manager.doneConnection(first)
	})
}

func TestXMuxMaxConcurrency(t *testing.T) {
	manager := newTestXMux(xmuxConfig{maxConcurrency: byteRange{from: 2, to: 2}})
	clients := map[*xmuxClient]struct{}{}
	for range 64 {
		client := manager.acquireConnection()
		clients[client] = struct{}{}
	}
	require.Len(t, clients, 32)
}

func TestXMuxConfigValidation(t *testing.T) {
	_, err := newXMuxConfig(option.V2RayXHTTPXmuxOptions{
		MaxConcurrency: option.V2RayXHTTPRange{From: 1, To: 1},
		MaxConnections: option.V2RayXHTTPRange{From: 1, To: 1},
	})
	require.Error(t, err)
	_, err = NewClient(context.Background(), nil, option.ServerOptions{}.Build(), option.V2RayXHTTPOptions{
		XMUX: option.V2RayXHTTPXmuxOptions{HKeepAlivePeriod: -1},
	}, nil)
	require.Error(t, err)
}

func TestXMuxRotationAndClose(t *testing.T) {
	m := newTestXMux(xmuxConfig{maxReuse: byteRange{1, 1}})
	first := m.acquireConnection()
	for range 1000 {
		c := m.acquireConnection()
		m.doneConnection(c)
	}
	require.Len(t, m.clients, 1)
	require.True(t, first.retired)
	m.doneConnection(first)
	last := m.clients[0]
	m.Close()
	require.Empty(t, m.clients)
	require.Nil(t, m.acquireConnection())
	require.Nil(t, m.acquireRequest())
	require.False(t, m.consumePacketRequest(last))
}

// acquireRequest (packet-up) must return a client even when xmux is
// unconfigured (maxConcurrency == 0) and another client holds a logical
// connection: the eligible subset must ignore concurrency for packet requests.
func TestXMuxPacketRequestWithZeroMaxConcurrency(t *testing.T) {
	m := newTestXMux(xmuxConfig{})
	a := m.acquireConnection()
	require.NotNil(t, a)
	b := m.acquireRequest()
	require.NotNil(t, b)
	require.Equal(t, a, b) // only one live client, still reused
	budget := newTestXMux(xmuxConfig{maxConcurrency: byteRange{2, 2}})
	c := budget.acquireConnection()
	d := budget.acquireRequest()
	require.NotNil(t, d)
	require.Equal(t, c, d)
	budget.doneConnection(c)
	budget.Close()
	m.doneConnection(a)
	m.Close()
}
