//go:build linux && with_kcp_over_tcp

// Adapted from filefox/kcp-over-tcp v1.0.0 (AGPL-3.0), 2026-12-16. Local imports and build constraints.
package tunnel

import (
	"context"
	"errors"
	"net"
	"sync"

	"github.com/sagernet/sing-box/protocol/kcpovertcp/internal/config"
	"github.com/sagernet/sing-box/protocol/kcpovertcp/internal/faketcp"

	kcp "github.com/xtaci/kcp-go/v5"
	"github.com/xtaci/smux"
)

type Server struct {
	conn     *faketcp.ServerConn
	cfg      *config.Config
	handler  func(stream net.Conn)
	listener *kcp.Listener

	sessMu   sync.Mutex
	sessions map[*streamSet]struct{}

	closeMu sync.Mutex
	closed  bool
}

func NewServer(conn *faketcp.ServerConn, cfg *config.Config, handler func(stream net.Conn)) (*Server, error) {
	if conn == nil || cfg == nil || handler == nil {
		return nil, errors.New("conn, cfg, and handler are required")
	}
	// Built-in kcp-go BlockCrypt is explicitly disabled (nil); AEAD runs inside faketcp.
	lis, err := kcp.ServeConn(nil, cfg.KCP.DataShards, cfg.KCP.ParityShards, conn)
	if err != nil {
		return nil, err
	}
	return &Server{
		conn:     conn,
		cfg:      cfg,
		handler:  handler,
		listener: lis,
		sessions: make(map[*streamSet]struct{}),
	}, nil
}

func (s *Server) Serve(ctx context.Context) error {
	go func() {
		<-ctx.Done()
		_ = s.Close()
	}()

	for {
		kcpSess, err := s.listener.AcceptKCP()
		if err != nil {
			s.closeMu.Lock()
			closed := s.closed
			s.closeMu.Unlock()
			if closed || ctx.Err() != nil {
				return nil
			}
			return err
		}
		ApplyKCPConfig(kcpSess, s.cfg.KCP)
		go s.serveSession(ctx, kcpSess)
	}
}

// maxStreamsPerSession bounds the descriptors and buffers one kcp session may
// hold. A misbehaving or compromised peer cannot exceed it.
const maxStreamsPerSession = 1024

// streamSet tracks the smux streams accepted on one session so they can all be
// torn down when the session ends, even if a handler is blocked on a stream.
type streamSet struct {
	mu      sync.Mutex
	streams map[*smux.Stream]struct{}
}

// add registers stream unless the session already holds maxStreamsPerSession
// concurrently open streams. The cap is on concurrency, not on the session's
// lifetime total, so a long-lived session is never starved.
func (ss *streamSet) add(stream *smux.Stream) bool {
	ss.mu.Lock()
	defer ss.mu.Unlock()
	if len(ss.streams) >= maxStreamsPerSession {
		return false
	}
	ss.streams[stream] = struct{}{}
	return true
}

func (ss *streamSet) remove(stream *smux.Stream) {
	ss.mu.Lock()
	delete(ss.streams, stream)
	ss.mu.Unlock()
}

func (ss *streamSet) len() int {
	ss.mu.Lock()
	defer ss.mu.Unlock()
	return len(ss.streams)
}

func (ss *streamSet) close() {
	ss.mu.Lock()
	streams := make([]*smux.Stream, 0, len(ss.streams))
	for stream := range ss.streams {
		streams = append(streams, stream)
	}
	ss.streams = make(map[*smux.Stream]struct{}, len(streams))
	ss.mu.Unlock()
	for _, stream := range streams {
		_ = stream.Close()
	}
}

// trackedStream releases its streamSet slot only when the stream is actually
// closed, so asynchronous routers cannot bypass maxStreamsPerSession by
// returning from the handler before the proxied connection finishes.
type trackedStream struct {
	*smux.Stream
	onClose func()
	once    sync.Once
}

func (ts *trackedStream) Close() error {
	err := ts.Stream.Close()
	ts.once.Do(ts.onClose)
	return err
}

func (s *Server) serveSession(ctx context.Context, kcpSess *kcp.UDPSession) {
	defer kcpSess.Close()
	smuxSess, err := smux.Server(kcpSess, NewSmuxConfig())
	if err != nil {
		return
	}
	defer smuxSess.Close()

	tracked := &streamSet{streams: make(map[*smux.Stream]struct{})}
	s.trackSession(tracked)
	// Close tracked streams before the smux session so a handler blocked in
	// Read is released by Close rather than waiting for session teardown.
	defer s.untrackSession(tracked)
	defer tracked.close()

	go func() {
		select {
		case <-ctx.Done():
			_ = smuxSess.Close()
		case <-smuxSess.CloseChan():
		}
	}()

	for {
		stream, err := smuxSess.AcceptStream()
		if err != nil {
			return
		}
		if !tracked.add(stream) {
			_ = stream.Close()
			continue
		}
		wrapped := &trackedStream{
			Stream:  stream,
			onClose: func() { tracked.remove(stream) },
		}
		go s.handler(wrapped)
	}
}

// ActiveStreams reports how many smux streams the server currently tracks
// across every live session.
func (s *Server) ActiveStreams() int {
	s.sessMu.Lock()
	sets := make([]*streamSet, 0, len(s.sessions))
	for set := range s.sessions {
		sets = append(sets, set)
	}
	s.sessMu.Unlock()
	total := 0
	for _, set := range sets {
		total += set.len()
	}
	return total
}

func (s *Server) trackSession(set *streamSet) {
	s.sessMu.Lock()
	s.sessions[set] = struct{}{}
	s.sessMu.Unlock()
}

func (s *Server) untrackSession(set *streamSet) {
	s.sessMu.Lock()
	delete(s.sessions, set)
	s.sessMu.Unlock()
}

func (s *Server) Close() error {
	s.closeMu.Lock()
	if s.closed {
		s.closeMu.Unlock()
		return nil
	}
	s.closed = true
	s.closeMu.Unlock()
	err1 := s.listener.Close()
	err2 := s.conn.Close()
	if err1 != nil {
		return err1
	}
	return err2
}
