//go:build linux && (with_kcp_over_tcp || with_udpx)

// Adapted from filefox/kcp-over-tcp v1.0.0 (AGPL-3.0), 2026-12-16. Local imports and build constraints.
package rawlink

import (
	"io"
	"slices"
	"sync"
)

// MockLink is an in-memory RawLink endpoint paired with another MockLink.
// It supports deterministic drop, reorder, and packet capture/injection for testing.
type MockLink struct {
	peer *MockLink
	rxCh chan []byte

	mu        sync.Mutex
	closed    bool
	closeCh   chan struct{}
	dropFn    func(raw []byte) bool
	onWriteFn func(raw []byte)
	reorderN  int
	reorderQ  [][]byte
}

func NewMockPair() (*MockLink, *MockLink) {
	a := &MockLink{
		rxCh:    make(chan []byte, 4096),
		closeCh: make(chan struct{}),
	}
	b := &MockLink{
		rxCh:    make(chan []byte, 4096),
		closeCh: make(chan struct{}),
	}
	a.peer = b
	b.peer = a
	return a, b
}

func (m *MockLink) SetDropFunc(fn func(raw []byte) bool) {
	m.mu.Lock()
	m.dropFn = fn
	m.mu.Unlock()
}

func (m *MockLink) SetOnWrite(fn func(raw []byte)) {
	m.mu.Lock()
	m.onWriteFn = fn
	m.mu.Unlock()
}

// SetReorder buffers up to n outbound packets and flushes them in reverse order.
func (m *MockLink) SetReorder(n int) {
	m.mu.Lock()
	m.reorderN = n
	m.mu.Unlock()
}

// Inject directly enqueues a raw Ethernet frame into this link's RX queue.
func (m *MockLink) Inject(raw []byte) {
	cp := append([]byte(nil), raw...)
	m.deliver(cp)
}

func (m *MockLink) deliver(pkt []byte) {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return
	}
	m.mu.Unlock()

	select {
	case m.rxCh <- pkt:
	default:
		// Drop on overflow just like a saturated NIC ring buffer.
	}
}

func (m *MockLink) WritePacketData(data []byte) error {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return ErrLinkClosed
	}
	cp := make([]byte, len(data))
	copy(cp, data)

	onWrite := m.onWriteFn
	dropFn := m.dropFn
	reorderN := m.reorderN
	m.mu.Unlock()

	if onWrite != nil {
		onWrite(cp)
	}
	if dropFn != nil && dropFn(cp) {
		return nil
	}

	if reorderN > 1 {
		m.mu.Lock()
		m.reorderQ = append(m.reorderQ, cp)
		var flush [][]byte
		if len(m.reorderQ) >= reorderN {
			flush = m.reorderQ
			m.reorderQ = nil
		}
		m.mu.Unlock()
		for _, v := range slices.Backward(flush) {
			m.peer.deliver(v)
		}
		return nil
	}

	m.peer.deliver(cp)
	return nil
}

func (m *MockLink) ZeroCopyReadPacketData() ([]byte, error) {
	select {
	case pkt := <-m.rxCh:
		return pkt, nil
	case <-m.closeCh:
		return nil, io.EOF
	}
}

func (m *MockLink) Close() error {
	m.mu.Lock()
	if !m.closed {
		m.closed = true
		close(m.closeCh)
	}
	m.mu.Unlock()
	return nil
}
