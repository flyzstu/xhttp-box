package v2rayxhttp

import (
	"context"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/httpclient"
	"github.com/sagernet/sing-box/common/tls"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	aTLS "github.com/sagernet/sing/common/tls"
	sHTTP "github.com/sagernet/sing/protocol/http"
)

var _ adapter.V2RayServerTransport = (*Server)(nil)

type Server struct {
	ctx            context.Context
	logger         logger.ContextLogger
	tlsConfig      tls.ServerConfig
	handler        adapter.V2RayServerTransportHandler
	config         *config
	httpServer     *http.Server
	packetServerMu sync.Mutex
	packetServer   io.Closer
	sessions       sync.Map
	closed         atomic.Bool
	// sessionTimeout bounds an upload-only session that never receives its
	// paired download request. It is a field rather than a package constant so
	// lifecycle tests can exercise cleanup without waiting for the production
	// timeout.
	sessionTimeout time.Duration
}

func NewServer(ctx context.Context, logger logger.ContextLogger, options option.V2RayXHTTPOptions, tlsConfig tls.ServerConfig, handler adapter.V2RayServerTransportHandler) (*Server, error) {
	config, err := newConfig(options)
	if err != nil {
		return nil, err
	}
	if isHTTP3(tlsConfig) {
		if err = validateHTTP3(); err != nil {
			return nil, err
		}
	}
	server := &Server{ctx: ctx, logger: logger, tlsConfig: tlsConfig, handler: handler, config: config, sessionTimeout: 30 * time.Second}
	server.httpServer = &http.Server{
		Handler:           server,
		ReadHeaderTimeout: C.TCPTimeout,
		MaxHeaderBytes:    config.maxHeaderBytes,
		Protocols: func() *http.Protocols {
			protocols := new(http.Protocols)
			protocols.SetHTTP1(true)
			protocols.SetHTTP2(true)
			protocols.SetUnencryptedHTTP2(true)
			return protocols
		}(),
		HTTP2: config.buildHTTP2Config(&http.HTTP2Config{
			MaxReceiveBufferPerStream:     httpclient.DefaultHTTP2StreamReceiveWindow,
			MaxReceiveBufferPerConnection: httpclient.DefaultHTTP2ConnectionReceiveWindow,
		}),
		BaseContext: func(net.Listener) context.Context { return ctx },
		ConnContext: func(ctx context.Context, conn net.Conn) context.Context { return log.ContextWithNewID(ctx) },
	}
	return server, nil
}

func (s *Server) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	if s.config.host != "" && request.Host != s.config.host {
		s.invalid(writer, request, http.StatusNotFound, E.New("bad host"))
		return
	}
	if !strings.HasPrefix(request.URL.Path, s.config.path) {
		s.invalid(writer, request, http.StatusNotFound, E.New("bad path"))
		return
	}
	s.writeCORS(writer, request)
	s.config.applyResponsePadding(writer)
	// A real CORS preflight always carries Access-Control-Request-Method.
	// An OPTIONS request without it is an uplink request (uplink_http_method: "OPTIONS")
	// and must go through normal uplink handling below.
	if request.Method == http.MethodOptions && request.Header.Get("Access-Control-Request-Method") != "" {
		writer.WriteHeader(http.StatusOK)
		return
	}
	if !s.config.validPadding(request) {
		s.invalid(writer, request, http.StatusBadRequest, E.New("invalid xhttp padding"))
		return
	}
	sessionID, sequence := s.config.extractMetadata(request)
	if sessionID == "" && s.config.mode != "auto" && s.config.mode != "stream-one" {
		s.invalid(writer, request, http.StatusBadRequest, E.New("stream-one is not allowed"))
		return
	}

	if isUplink(request, sequence) && sessionID != "" {
		if sequence == "" {
			if s.config.mode != "auto" && s.config.mode != "stream-up" {
				s.invalid(writer, request, http.StatusBadRequest, E.New("stream-up is not allowed"))
				return
			}
			session := s.session(sessionID)
			if session == nil {
				writer.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			session.startStream(request.Body)
			_ = http.NewResponseController(writer).EnableFullDuplex()
			writer.Header()["X-Accel-Buffering"] = headerNo
			writer.Header()["Cache-Control"] = headerNoStore
			writer.WriteHeader(http.StatusOK)
			if flusher, ok := writer.(http.Flusher); ok {
				flusher.Flush()
			}
			if s.keepStreamUpResponseAlive(writer, request) {
				return
			}
			<-request.Context().Done()
			return
		}
		if s.config.mode != "auto" && s.config.mode != "packet-up" {
			s.invalid(writer, request, http.StatusBadRequest, E.New("packet-up is not allowed"))
			return
		}
		seq, err := strconv.ParseUint(sequence, 10, 64)
		if err != nil {
			s.invalid(writer, request, http.StatusBadRequest, E.New("invalid xhttp sequence"))
			return
		}
		session := s.session(sessionID)
		if session == nil {
			s.invalid(writer, request, http.StatusConflict, E.New("closed xhttp session"))
			return
		}
		switch session.receivePacket(request, s.config, seq) {
		case pushAccepted:
		case pushCanceled:
			return
		case pushBusy:
			// HTTP/1.x otherwise drains the unread body before replying and
			// can block indefinitely on an upload that never finishes.
			if request.ProtoMajor == 1 && request.ContentLength != 0 {
				writer.Header().Set("Connection", "close")
				_ = http.NewResponseController(writer).SetReadDeadline(time.Now())
			}
			s.invalid(writer, request, http.StatusTooManyRequests, E.New("too many concurrent xhttp uploads"))
			return
		case pushInvalid:
			s.invalid(writer, request, http.StatusBadRequest, E.New("invalid xhttp upload"))
			return
		default:
			s.closeSession(sessionID, session)
			s.invalid(writer, request, http.StatusConflict, E.New("closed xhttp session"))
			return
		}
		writer.Header()["Cache-Control"] = headerNoStore
		writer.WriteHeader(http.StatusOK)
		return
	}

	if request.Method != http.MethodGet && sessionID != "" {
		s.invalid(writer, request, http.StatusMethodNotAllowed, E.New("unsupported xhttp method"))
		return
	}
	reader := io.Reader(request.Body)
	var session *serverSession
	if sessionID != "" {
		session = s.session(sessionID)
		if session == nil {
			s.invalid(writer, request, http.StatusServiceUnavailable, E.New("xhttp server closed"))
			return
		}
		if !session.getBound.CompareAndSwap(false, true) {
			s.invalid(writer, request, http.StatusForbidden, E.New("duplicate GET request on xhttp session"))
			return
		}
		session.markConnected()
		reader = session.reader
	}
	// Go's HTTP/1.1 server otherwise drains a request body before flushing the
	// response. XHTTP stream-one deliberately needs both directions live.
	if request.Body != nil {
		_ = http.NewResponseController(writer).EnableFullDuplex()
	}
	writer.Header()["X-Accel-Buffering"] = headerNo
	writer.Header()["Cache-Control"] = headerNoStore
	if !s.config.noSSEHeader {
		writer.Header()["Content-Type"] = headerEventStream
	}
	writer.WriteHeader(http.StatusOK)
	if flusher, ok := writer.(http.Flusher); ok {
		flusher.Flush()
	}
	response := newResponseConn(reader, writer, request.Context().Done())
	defer response.Close()
	if session != nil {
		stop := context.AfterFunc(request.Context(), func() {
			s.closeSession(sessionID, session)
		})
		defer func() {
			stop()
			s.closeSession(sessionID, session)
		}()
	}
	done := make(chan struct{})
	var closeOnce sync.Once
	onClose := func(error) { closeOnce.Do(func() { close(done) }) }
	s.handler.NewConnectionEx(request.Context(), response, sHTTP.SourceAddress(request), M.Socksaddr{}, onClose)
	select {
	case <-done:
	case <-request.Context().Done():
	}
}

func (s *Server) keepStreamUpResponseAlive(writer http.ResponseWriter, request *http.Request) bool {
	if s.config.scStreamUp.to <= 0 || !(request.Header.Get("Referer") != "" || s.config.paddingObfs) {
		return false
	}
	rc := http.NewResponseController(writer)
	for {
		if s.closed.Load() {
			return true
		}
		_ = rc.SetWriteDeadline(time.Now().Add(C.TCPTimeout))
		if _, err := io.WriteString(writer, strings.Repeat("X", s.config.padding.random())); err != nil {
			return true
		}
		if flusher, ok := writer.(http.Flusher); ok {
			flusher.Flush()
		}
		_ = rc.SetWriteDeadline(time.Time{})
		timer := time.NewTimer(time.Duration(s.config.scStreamUp.random()) * time.Second)
		select {
		case <-request.Context().Done():
			timer.Stop()
			return true
		case <-timer.C:
		}
	}
}

func isUplink(request *http.Request, sequence string) bool {
	return request.Method != http.MethodGet || sequence != ""
}

func (s *Server) session(id string) *serverSession {
	if s.closed.Load() {
		return nil
	}
	if existing, loaded := s.sessions.Load(id); loaded {
		return existing.(*serverSession)
	}
	session := newServerSession(s.config.maxBufferedPosts)
	actual, loaded := s.sessions.LoadOrStore(id, session)
	if loaded {
		session.close()
		return actual.(*serverSession)
	}
	// Close may have finished its sweep while the new session was constructed.
	if s.closed.Load() {
		s.closeSession(id, session)
		return nil
	}
	// A download may already have paired with the published session.
	session.expiryMu.Lock()
	if !session.connected {
		session.expiry = time.AfterFunc(s.sessionTimeout, func() {
			if session.markConnected() {
				s.closeSession(id, session)
			}
		})
	}
	session.expiryMu.Unlock()
	return session
}

func (s *Server) closeSession(id string, session *serverSession) {
	session.close()
	s.sessions.CompareAndDelete(id, session)
}

func (s *Server) writeCORS(writer http.ResponseWriter, request *http.Request) {
	origin := request.Header.Get("Origin")
	if origin == "" {
		writer.Header()["Access-Control-Allow-Origin"] = headerWildcard
		return
	}
	writer.Header().Set("Access-Control-Allow-Origin", origin)
	if s.config.sessionPlacement == placementCookie || s.config.seqPlacement == placementCookie || s.config.dataPlacement == placementCookie || s.config.paddingPlacement == placementCookie {
		writer.Header()["Access-Control-Allow-Credentials"] = headerTrue
	}
}

func (s *Server) invalid(writer http.ResponseWriter, request *http.Request, status int, err error) {
	writer.WriteHeader(status)
	s.logger.DebugContext(request.Context(), E.Cause(err, "process xhttp request from ", request.RemoteAddr))
}

func (s *Server) Network() []string {
	if isHTTP3(s.tlsConfig) {
		return []string{N.NetworkUDP}
	}
	return []string{N.NetworkTCP}
}

func (s *Server) Serve(listener net.Listener) error {
	if isHTTP3(s.tlsConfig) {
		return os.ErrInvalid
	}
	if s.tlsConfig != nil {
		if len(s.tlsConfig.NextProtos()) == 0 {
			s.tlsConfig.SetNextProtos([]string{"h2", "http/1.1"})
		}
		listener = aTLS.NewListener(listener, s.tlsConfig)
	}
	return s.httpServer.Serve(listener)
}

func (s *Server) Close() error {
	s.packetServerMu.Lock()
	s.closed.Store(true)
	packetServer := s.packetServer
	s.packetServer = nil
	s.packetServerMu.Unlock()
	s.sessions.Range(func(key, value any) bool { s.closeSession(key.(string), value.(*serverSession)); return true })
	return common.Close(s.httpServer, packetServer)
}

type packet struct {
	sequence uint64
	payload  []byte
	backing  *packetBuffer
}

func (p *packet) release() {
	p.backing.release()
	p.backing = nil
	p.payload = nil
}

type pushResult uint8

const (
	pushAccepted pushResult = iota
	pushCanceled
	pushBusy
	pushInvalid
	pushClosed
)

type serverSession struct {
	reader     *io.PipeReader
	writer     *io.PipeWriter
	closed     chan struct{}
	maxPackets int
	expiryMu   sync.Mutex
	expiry     *time.Timer
	connected  bool
	getBound   atomic.Bool
	packetOnce sync.Once
	closeOnce  sync.Once

	packetMu   sync.Mutex
	packetCond *sync.Cond
	pending    map[uint64]packet
	ready      []packet
	next       uint64
	buffered   int
	admitted   int
}

func newServerSession(maxPackets int) *serverSession {
	reader, writer := io.Pipe()
	session := &serverSession{reader: reader, writer: writer, maxPackets: maxPackets, closed: make(chan struct{})}
	session.packetCond = sync.NewCond(&session.packetMu)
	return session
}

func (s *serverSession) copyPackets() {
	for {
		s.packetMu.Lock()
		for len(s.ready) == 0 {
			select {
			case <-s.closed:
				s.packetMu.Unlock()
				return
			default:
			}
			s.packetCond.Wait()
		}
		select {
		case <-s.closed:
			s.packetMu.Unlock()
			return
		default:
		}
		item := s.ready[0]
		s.ready[0] = packet{}
		s.ready = s.ready[1:]
		if len(s.ready) == 0 {
			s.ready = nil
		}
		s.packetMu.Unlock()
		if _, err := s.writer.Write(item.payload); err != nil {
			item.release()
			s.close()
			return
		}
		item.release()
		s.packetMu.Lock()
		if s.buffered > 0 {
			s.buffered--
		}
		s.packetCond.Broadcast()
		s.packetMu.Unlock()
	}
}

func (s *serverSession) duplicateLocked(sequence uint64) bool {
	_, pending := s.pending[sequence]
	return sequence < s.next || pending
}

func (s *serverSession) receivePacket(request *http.Request, config *config, sequence uint64) pushResult {
	s.packetMu.Lock()
	select {
	case <-s.closed:
		s.packetMu.Unlock()
		return pushClosed
	default:
	}
	if s.duplicateLocked(sequence) {
		s.packetMu.Unlock()
		return pushAccepted
	}
	// Count both body readers and callers waiting in push. Keep one extra
	// slot for the missing sequence even if all ordinary slots are blocked.
	if s.admitted >= s.maxPackets && (sequence != s.next || s.admitted > s.maxPackets) {
		s.packetMu.Unlock()
		return pushBusy
	}
	s.admitted++
	s.packetMu.Unlock()
	defer func() {
		s.packetMu.Lock()
		s.admitted--
		s.packetMu.Unlock()
	}()

	limit := config.scMaxPost.random()
	payload, backing, err := config.extractPacketPayloadBuffer(request, limit)
	if err != nil || len(payload) > limit {
		backing.release()
		return pushInvalid
	}
	result := s.push(request.Context(), packet{sequence: sequence, payload: payload, backing: backing})
	if result != pushAccepted {
		backing.release()
	}
	return result
}

func (s *serverSession) push(ctx context.Context, item packet) pushResult {
	// Stream uploads use the pipe directly and never need a packet queue.
	s.packetOnce.Do(func() { go s.copyPackets() })
	var stopCancel func() bool
	defer func() {
		if stopCancel != nil {
			stopCancel()
		}
	}()
	s.packetMu.Lock()
	defer s.packetMu.Unlock()
	for {
		select {
		case <-s.closed:
			return pushClosed
		default:
		}
		if ctx.Err() != nil {
			return pushCanceled
		}
		if s.duplicateLocked(item.sequence) {
			item.release()
			return pushAccepted
		}
		if s.buffered >= s.maxPackets {
			if item.sequence > s.next && len(s.pending) >= s.maxPackets {
				return pushClosed
			}
			if item.sequence != s.next || len(s.pending) < s.maxPackets || s.buffered > s.maxPackets {
				if stopCancel == nil {
					stopCancel = context.AfterFunc(ctx, func() {
						s.packetMu.Lock()
						s.packetCond.Broadcast()
						s.packetMu.Unlock()
					})
					if ctx.Err() != nil {
						return pushCanceled
					}
				}
				s.packetCond.Wait()
				continue
			}
		}
		if item.sequence > s.next {
			if s.pending == nil {
				s.pending = make(map[uint64]packet)
			}
			s.pending[item.sequence] = item
			s.buffered++
			return pushAccepted
		}
		s.ready = append(s.ready, item)
		s.buffered++
		s.next++
		for {
			queued, loaded := s.pending[s.next]
			if !loaded {
				break
			}
			delete(s.pending, s.next)
			s.ready = append(s.ready, queued)
			s.next++
		}
		s.packetCond.Broadcast()
		return pushAccepted
	}
}

func (s *serverSession) startStream(reader io.ReadCloser) {
	go func() { _, _ = io.Copy(s.writer, reader); _ = reader.Close() }()
}

// markConnected returns true only to the first caller, so a timer already
// firing cannot expire a session after its download has arrived.
func (s *serverSession) markConnected() bool {
	s.expiryMu.Lock()
	defer s.expiryMu.Unlock()
	if s.connected {
		return false
	}
	s.connected = true
	if s.expiry != nil {
		s.expiry.Stop()
		s.expiry = nil
	}
	return true
}

func (s *serverSession) close() {
	s.closeOnce.Do(func() {
		close(s.closed)
		_ = s.reader.Close()
		_ = s.writer.Close()
		s.markConnected()
		s.packetMu.Lock()
		for sequence, item := range s.pending {
			item.release()
			delete(s.pending, sequence)
		}
		for index := range s.ready {
			s.ready[index].release()
			s.ready[index] = packet{}
		}
		s.ready = nil
		s.buffered = 0
		s.packetCond.Broadcast()
		s.packetMu.Unlock()
	})
}
