package v2rayxhttp

import (
	"io"
	"net/http"
	"sync"
	"time"

	"github.com/sagernet/sing-box/option"
	E "github.com/sagernet/sing/common/exceptions"
)

// xmuxConfig mirrors Xray's XHTTP client-reuse budgets. A zero range means
// unlimited (or disabled for the corresponding limit).
type xmuxConfig struct {
	maxConcurrency, maxConnections     byteRange
	maxReuse, maxRequests, maxReusable byteRange
	keepAlivePeriod                    time.Duration
}

func newXMuxConfig(options option.V2RayXHTTPXmuxOptions) (xmuxConfig, error) {
	if options.MaxConcurrency.To != 0 && options.MaxConnections.To != 0 {
		return xmuxConfig{}, E.New("xhttp xmux max_concurrency and max_connections are mutually exclusive")
	}
	config := xmuxConfig{
		maxConcurrency: optionalRange(options.MaxConcurrency),
		maxConnections: optionalRange(options.MaxConnections),
		maxReuse:       optionalRange(options.CMaxReuseTimes),
		maxRequests:    optionalRange(options.HMaxRequestTimes),
		maxReusable:    optionalRange(options.HMaxReusableSecs),
	}
	for _, value := range []byteRange{config.maxConcurrency, config.maxConnections, config.maxReuse, config.maxRequests, config.maxReusable} {
		if value.to != 0 && (!value.valid() || value.from < 0) {
			return xmuxConfig{}, E.New("invalid xhttp xmux range")
		}
	}
	if options.HKeepAlivePeriod < 0 {
		return xmuxConfig{}, E.New("invalid xhttp xmux h_keep_alive_period")
	}
	config.keepAlivePeriod = time.Duration(options.HKeepAlivePeriod) * time.Second
	return config, nil
}

func optionalRange(value option.V2RayXHTTPRange) byteRange {
	if value.To == 0 {
		return byteRange{}
	}
	return byteRange{from: value.From, to: value.To}
}

type xmuxClient struct {
	transport http.RoundTripper
	running   int
	// remainingReuse counts future logical-connection assignments. -1 means
	// unlimited. remainingRequests uses the same convention for HTTP requests.
	remainingReuse, remainingRequests int
	unusableAt                        time.Time
	retired                           bool
}

type xmuxManager struct {
	access                         sync.Mutex
	config                         xmuxConfig
	maxConcurrency, maxConnections int
	newTransport                   func() http.RoundTripper
	clients                        []*xmuxClient
	closed                         bool
}

func newXMuxManager(config xmuxConfig, newTransport func() http.RoundTripper) *xmuxManager {
	return &xmuxManager{
		config:         config,
		maxConcurrency: config.maxConcurrency.random(),
		maxConnections: config.maxConnections.random(),
		newTransport:   newTransport,
	}
}

func (m *xmuxManager) acquireConnection() *xmuxClient {
	m.access.Lock()
	defer m.access.Unlock()
	client := m.pickLocked(true)
	if client == nil {
		return nil
	}
	client.running++
	m.consumeRequestLocked(client)
	return client
}

// acquireRequest may select a different HTTP client once the logical
// connection's initial client has spent its request budget (packet-up).
func (m *xmuxManager) acquireRequest() *xmuxClient {
	m.access.Lock()
	defer m.access.Unlock()
	client := m.pickLocked(false)
	if client == nil {
		return nil
	}
	m.consumeRequestLocked(client)
	return client
}

func (m *xmuxManager) consumeRequest(client *xmuxClient) {
	m.access.Lock()
	defer m.access.Unlock()
	m.consumeRequestLocked(client)
}

// consumePacketRequest keeps packet-up uploads on their current client until
// its HTTP-request or time budget is spent, matching Xray's dynamic uploader.
func (m *xmuxManager) consumePacketRequest(client *xmuxClient) bool {
	m.access.Lock()
	defer m.access.Unlock()
	if m.closed || client.retired || client.remainingRequests == 0 || (!client.unusableAt.IsZero() && !time.Now().Before(client.unusableAt)) {
		client.retired = true
		if client.running == 0 {
			closeIdleConnections(client.transport)
		}
		return false
	}
	m.consumeRequestLocked(client)
	return true
}

func (m *xmuxManager) consumeRequestLocked(client *xmuxClient) {
	if client.remainingRequests > 0 {
		client.remainingRequests--
	}
}

func (m *xmuxManager) retire(client *xmuxClient) {
	if client == nil {
		return
	}
	m.access.Lock()
	alreadyRetired := client.retired
	client.retired = true
	for i, c := range m.clients {
		if c == client {
			last := len(m.clients) - 1
			m.clients[i] = m.clients[last]
			m.clients[last] = nil
			m.clients = m.clients[:last]
			break
		}
	}
	running := client.running
	m.access.Unlock()
	if !alreadyRetired || running == 0 {
		closeIdleConnections(client.transport)
	}
}

func (m *xmuxManager) doneConnection(client *xmuxClient) {
	m.access.Lock()
	if client.running > 0 {
		client.running--
	}
	shouldClose := client.retired && client.running == 0
	m.access.Unlock()
	if shouldClose {
		closeIdleConnections(client.transport)
	}
}

func (m *xmuxManager) pickLocked(connection bool) *xmuxClient {
	if m.closed {
		return nil
	}
	var now time.Time
	if m.config.maxReusable.to > 0 {
		now = time.Now()
	}
	// Retired clients remain owned by their live connections until doneConnection.
	live := m.clients[:0]
	eligible := 0
	var client *xmuxClient
	for _, c := range m.clients {
		if c.retired {
			continue
		}
		if c.remainingReuse == 0 || c.remainingRequests == 0 || (!c.unusableAt.IsZero() && !now.Before(c.unusableAt)) {
			c.retired = true
			if c.running == 0 {
				closeIdleConnections(c.transport)
			}
			continue
		}
		live = append(live, c)
		if !connection || m.maxConcurrency == 0 || c.running < m.maxConcurrency {
			eligible++
			client = c
		}
	}
	clear(m.clients[len(live):])
	m.clients = live
	if eligible == 0 || len(live) < m.maxConnections {
		return m.newClientLocked()
	}
	if eligible > 1 {
		index := byteRange{to: int32(eligible - 1)}.random()
		if eligible == len(live) {
			client = live[index]
		} else {
			for _, c := range live {
				if c.running >= m.maxConcurrency {
					continue
				}
				if index == 0 {
					client = c
					break
				}
				index--
			}
		}
	}
	if connection && client.remainingReuse > 0 {
		client.remainingReuse--
	}
	return client
}

func (m *xmuxManager) newClientLocked() *xmuxClient {
	client := &xmuxClient{transport: m.newTransport(), remainingReuse: -1, remainingRequests: -1}
	if value := m.config.maxReuse.random(); value > 0 {
		client.remainingReuse = value - 1
	}
	if value := m.config.maxRequests.random(); value > 0 {
		client.remainingRequests = value
	}
	if value := m.config.maxReusable.random(); value > 0 {
		client.unusableAt = time.Now().Add(time.Duration(value) * time.Second)
	}
	m.clients = append(m.clients, client)
	return client
}

func (m *xmuxManager) Close() {
	m.access.Lock()
	if m.closed {
		m.access.Unlock()
		return
	}
	m.closed = true
	clients := m.clients
	m.clients = nil
	for _, client := range clients {
		client.retired = true
	}
	m.access.Unlock()
	for _, client := range clients {
		closeTransport(client.transport)
	}
}

func closeIdleConnections(transport http.RoundTripper) {
	if pool, ok := transport.(interface{ CloseIdleConnections() }); ok {
		pool.CloseIdleConnections()
	}
}

func closeTransport(transport http.RoundTripper) {
	closeIdleConnections(transport)
	if closer, ok := transport.(io.Closer); ok {
		_ = closer.Close()
	}
}
