//go:build linux && with_kcp_over_tcp

// Adapted from filefox/kcp-over-tcp v1.0.0 (AGPL-3.0), 2026-12-16. Local imports and build constraints.
package faketcp

import (
	"sync"

	"github.com/sagernet/sing-box/protocol/kcpovertcp/internal/packet"
	"github.com/sagernet/sing-box/protocol/kcpovertcp/internal/rawlink"
)

// ClientMux demultiplexes a single shared RawLink across multiple client Fake-TCP
// connections (supporting conn_num > 1 and ephemeral port rotation on reconnect
// without reopening libpcap/Npcap handles).
type ClientMux struct {
	link           rawlink.RawLink
	verifyChecksum bool

	mu       sync.RWMutex
	handlers map[uint16]func(*packet.ParsedFrame)
	closed   bool
	done     chan struct{}
}

func NewClientMux(link rawlink.RawLink, verifyChecksum bool) *ClientMux {
	m := &ClientMux{
		link:           link,
		verifyChecksum: verifyChecksum,
		handlers:       make(map[uint16]func(*packet.ParsedFrame)),
		done:           make(chan struct{}),
	}
	go m.readLoop()
	return m
}

func (m *ClientMux) readLoop() {
	defer close(m.done)
	var parsed packet.ParsedFrame
	for {
		raw, err := m.link.ZeroCopyReadPacketData()
		if err != nil {
			return
		}
		if err := packet.ParseFrame(raw, m.verifyChecksum, &parsed); err != nil {
			continue
		}
		m.mu.RLock()
		h := m.handlers[parsed.DstPort]
		m.mu.RUnlock()
		if h != nil {
			h(&parsed)
		}
	}
}

// ReservePort claims an unused ephemeral port without publishing a frame
// handler yet, so callers can finish initializing state before RegisterPort.
func (m *ClientMux) ReservePort() (uint16, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return 0, ErrConnClosed
	}
	for range 64 {
		p := randomEphemeralPort()
		if _, exists := m.handlers[p]; !exists {
			m.handlers[p] = nil
			return p, nil
		}
	}
	for p := uint16(32768); p <= 60999; p++ {
		if _, exists := m.handlers[p]; !exists {
			m.handlers[p] = nil
			return p, nil
		}
	}
	return 0, ErrHandshakeFail
}

// RegisterPort publishes handler for a previously reserved port.
func (m *ClientMux) RegisterPort(port uint16, handler func(*packet.ParsedFrame)) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		delete(m.handlers, port)
		return ErrConnClosed
	}
	m.handlers[port] = handler
	return nil
}

func (m *ClientMux) AllocatePort(handler func(*packet.ParsedFrame)) (uint16, error) {
	port, err := m.ReservePort()
	if err != nil {
		return 0, err
	}
	if err := m.RegisterPort(port, handler); err != nil {
		return 0, err
	}
	return port, nil
}

func (m *ClientMux) ReleasePort(port uint16) {
	m.mu.Lock()
	delete(m.handlers, port)
	m.mu.Unlock()
}

func (m *ClientMux) WritePacketData(data []byte) error {
	return m.link.WritePacketData(data)
}

func (m *ClientMux) Close() error {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return nil
	}
	m.closed = true
	m.mu.Unlock()
	err := m.link.Close()
	<-m.done
	return err
}
