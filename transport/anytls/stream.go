package anytls

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/pipe"
)

type stream struct {
	id          atomic.Uint32
	session     atomic.Pointer[session]
	reused      atomic.Bool
	destination M.Socksaddr

	readerAccess    sync.Mutex
	readAccess      sync.Mutex
	readQueue       [streamReadQueueSlots]*buf.Buffer
	readHead        int
	readTail        int
	readCount       int
	readQueuedBytes int
	readSpaceWait   bool
	readCache       *buf.Buffer
	readSignal      chan struct{}
	readSpace       chan struct{}
	readEnd         bool
	readErr         error
	readWaitOptions common.TypedValue[N.ReadWaitOptions]

	readDeadlineAccess sync.Mutex
	readDeadlineInit   bool
	readDeadlineSet    atomic.Bool
	readDeadline       pipe.Deadline
	writeDeadline      pipe.Deadline

	writeAccess     sync.Mutex
	handshakeAccess sync.Mutex
	handshakeDone   atomic.Bool
	openSentAt      atomic.Int64
	firstByteRecv   atomic.Bool
	retryDisarmed   atomic.Bool
	retryNeeded     atomic.Bool
	retryAccess     sync.Mutex
	retryPayload    []byte

	userClosed atomic.Bool
	reportOnce sync.Once
	closeOnce  sync.Once
	closeErr   error
	done       chan struct{}
}

func newStream(id uint32, parent *session, reused bool) *stream {
	created := &stream{
		readSignal:    make(chan struct{}, 1),
		readSpace:     make(chan struct{}, 1),
		writeDeadline: pipe.MakeDeadline(),
		done:          make(chan struct{}),
	}
	created.id.Store(id)
	created.session.Store(parent)
	if reused {
		created.reused.Store(true)
	}
	return created
}

func (s *stream) sess() *session {
	return s.session.Load()
}

func (s *stream) readDeadlineWait() chan struct{} {
	if !s.readDeadlineSet.Load() {
		return nil
	}
	s.readDeadlineAccess.Lock()
	defer s.readDeadlineAccess.Unlock()
	if !s.readDeadlineInit {
		return nil
	}
	return s.readDeadline.Wait()
}

func (s *stream) push(buffer *buf.Buffer) {
	bufLen := buffer.Len()
	for {
		s.readAccess.Lock()
		if s.readEnd {
			s.readAccess.Unlock()
			buffer.Release()
			return
		}
		if s.readCount < streamReadQueueSlots && (s.readCount == 0 || s.readQueuedBytes+bufLen <= streamReadQueueMaxBytes) {
			wasEmpty := s.readCount == 0
			s.readQueue[s.readTail] = buffer
			s.readTail = (s.readTail + 1) % streamReadQueueSlots
			s.readCount++
			s.readQueuedBytes += bufLen
			s.readAccess.Unlock()
			if wasEmpty {
				select {
				case s.readSignal <- struct{}{}:
				default:
				}
			}
			return
		}
		s.readSpaceWait = true
		s.readAccess.Unlock()
		select {
		case <-s.readSpace:
		case <-s.done:
			buffer.Release()
			return
		}
	}
}

func (s *stream) markFirstResponse() bool {
	if !s.firstByteRecv.CompareAndSwap(false, true) {
		return false
	}
	s.retryAccess.Lock()
	s.retryPayload = nil
	s.retryAccess.Unlock()
	return true
}

func (s *stream) disarmRetry() {
	if s.retryDisarmed.Swap(true) {
		return
	}
	s.retryAccess.Lock()
	s.retryPayload = nil
	s.retryAccess.Unlock()
}

func (s *stream) saveRetryPayload(payload []byte) {
	if !s.reused.Load() || len(payload) > maxRetryReplayBytes {
		s.disarmRetry()
		return
	}
	var cp []byte
	if len(payload) > 0 {
		cp = make([]byte, len(payload))
		copy(cp, payload)
	}
	s.retryAccess.Lock()
	if !s.firstByteRecv.Load() && !s.retryDisarmed.Load() {
		s.retryPayload = cp
	}
	s.retryAccess.Unlock()
}

func (s *stream) retryAfterWrite(limit *pipe.Deadline) error {
	s.handshakeAccess.Lock()
	defer s.handshakeAccess.Unlock()
	if s.userClosed.Load() {
		return net.ErrClosed
	}
	if s.firstByteRecv.Load() {
		return nil
	}
	if !s.reused.Load() || s.retryDisarmed.Load() {
		return net.ErrClosed
	}
	s.retryAccess.Lock()
	payload := s.retryPayload
	s.retryPayload = nil
	s.retryAccess.Unlock()
	s.retryDisarmed.Store(true)

	sess := s.sess()
	if sess == nil || sess.client == nil {
		return net.ErrClosed
	}
	keepOnce := sess.keepOnce.Load()
	sess.detachStream(s.id.Load())
	sess.Close()

	retryCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	fresh, dialErr := sess.client.createSession(retryCtx)
	cancel()
	if dialErr != nil {
		s.closeWithError(dialErr)
		return dialErr
	}
	if s.userClosed.Load() {
		fresh.Close()
		return net.ErrClosed
	}
	if keepOnce {
		fresh.keepOnce.Store(true)
	}
	if _, attachErr := fresh.attachStream(s); attachErr != nil {
		fresh.Close()
		s.closeWithError(attachErr)
		return attachErr
	}
	request, buildErr := s.buildRequestBuffer(fresh, payload)
	if buildErr != nil {
		fresh.Close()
		s.closeWithError(buildErr)
		return buildErr
	}
	if err := fresh.writeRequest(s, request, limit); err != nil {
		s.closeWithError(err)
		return err
	}
	return nil
}

func (s *stream) waitReadLocked() (*buf.Buffer, error) {
	for {
		if s.readCount > 0 {
			buffer := s.readQueue[s.readHead]
			s.readQueue[s.readHead] = nil
			s.readHead = (s.readHead + 1) % streamReadQueueSlots
			s.readCount--
			s.readQueuedBytes -= buffer.Len()
			notifySpace := s.readSpaceWait
			s.readSpaceWait = false
			if notifySpace {
				select {
				case s.readSpace <- struct{}{}:
				default:
				}
			}
			return buffer, nil
		}
		if s.retryNeeded.CompareAndSwap(true, false) {
			s.readAccess.Unlock()
			var limit *pipe.Deadline
			if s.readDeadlineSet.Load() {
				limit = s.ensureReadDeadline()
			} else {
				limit = &s.writeDeadline
			}
			err := s.retryAfterWrite(limit)
			s.readAccess.Lock()
			if err != nil {
				return nil, err
			}
			continue
		}
		if s.readEnd {
			return nil, s.readErr
		}
		deadlineCh := s.readDeadlineWait()
		s.readAccess.Unlock()
		if deadlineCh == nil {
			<-s.readSignal
			s.readAccess.Lock()
		} else {
			select {
			case <-s.readSignal:
				s.readAccess.Lock()
			case <-deadlineCh:
				s.readAccess.Lock()
				return nil, os.ErrDeadlineExceeded
			}
		}
	}
}

func (s *stream) endRead(err error) {
	s.readAccess.Lock()
	if !s.readEnd {
		s.readEnd = true
		s.readErr = err
	}
	s.readAccess.Unlock()
	select {
	case s.readSignal <- struct{}{}:
	default:
	}
}

func (s *stream) discardRead(err error) {
	s.readAccess.Lock()
	if !s.readEnd {
		s.readEnd = true
		s.readErr = err
	}
	var toRelease [streamReadQueueSlots]*buf.Buffer
	count := s.readCount
	for i := range count {
		idx := (s.readHead + i) % streamReadQueueSlots
		toRelease[i] = s.readQueue[idx]
		s.readQueue[idx] = nil
	}
	s.readHead = 0
	s.readTail = 0
	s.readCount = 0
	s.readQueuedBytes = 0
	s.readSpaceWait = false
	cache := s.readCache
	s.readCache = nil
	s.readAccess.Unlock()
	for i := range count {
		if toRelease[i] != nil {
			toRelease[i].Release()
		}
	}
	if cache != nil {
		cache.Release()
	}
	select {
	case s.readSignal <- struct{}{}:
	default:
	}
	select {
	case s.readSpace <- struct{}{}:
	default:
	}
}

func (s *stream) handshake(limit *pipe.Deadline) error {
	if s.handshakeDone.Load() {
		return nil
	}
	s.handshakeAccess.Lock()
	defer s.handshakeAccess.Unlock()
	return s.writeHandshakeLocked(nil, limit)
}

func (s *stream) buildRequestBuffer(sess *session, payload []byte) (*buf.Buffer, error) {
	addressLen := M.SocksaddrSerializer.AddrPortLen(s.destination)
	pshLen := addressLen + len(payload)
	request := buf.NewSize(sess.pendingLen + frameOverhead*2 + pshLen)
	request.Resize(sess.pendingLen, 0)
	sid := s.id.Load()
	putFrameHeader(request.Extend(frameOverhead), commandSYN, sid, 0)
	putFrameHeader(request.Extend(frameOverhead), commandPSH, sid, pshLen)
	err := M.SocksaddrSerializer.WriteAddrPort(request, s.destination)
	if err != nil {
		request.Release()
		return nil, err
	}
	if len(payload) > 0 {
		common.Must1(request.Write(payload))
	}
	return request, nil
}

func (s *stream) writeHandshakeLocked(payload []byte, limit *pipe.Deadline) error {
	if s.handshakeDone.Load() {
		return nil
	}
	select {
	case <-s.done:
		return s.closeErr
	default:
	}
	sess := s.sess()
	var err error
	if sess.IsClosed() {
		err = net.ErrClosed
	} else {
		var request *buf.Buffer
		request, err = s.buildRequestBuffer(sess, payload)
		if err != nil {
			return err
		}
		// Save replay payload before writeRequest so a concurrent peer RST
		// right after writeRequest sees the payload ready.
		s.saveRetryPayload(payload)
		err = sess.writeRequest(s, request, limit)
	}
	if err != nil && s.reused.Load() && sess.client != nil && !s.userClosed.Load() && !errors.Is(err, os.ErrDeadlineExceeded) {
		// Transparent one-time retry on a fresh session when a pooled idle TCP
		// connection died silently (server idle timeout or NAT teardown).
		keepOnce := sess.keepOnce.Load()
		sess.detachStream(s.id.Load())
		sess.Close()
		retryCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		fresh, dialErr := sess.client.createSession(retryCtx)
		cancel()
		if dialErr != nil {
			return dialErr
		}
		if s.userClosed.Load() {
			fresh.Close()
			return net.ErrClosed
		}
		if keepOnce {
			fresh.keepOnce.Store(true)
		}
		if _, attachErr := fresh.attachStream(s); attachErr != nil {
			fresh.Close()
			return attachErr
		}
		request, buildErr := s.buildRequestBuffer(fresh, payload)
		if buildErr != nil {
			fresh.Close()
			return buildErr
		}
		err = fresh.writeRequest(s, request, limit)
		if err != nil {
			return err
		}
	} else if err != nil {
		return err
	}
	s.handshakeDone.Store(true)
	if !s.reused.Load() {
		s.disarmRetry()
	} else if s.sess().IsClosed() && !s.firstByteRecv.Load() && !s.retryDisarmed.Load() && !s.userClosed.Load() {
		s.retryNeeded.Store(true)
		select {
		case s.readSignal <- struct{}{}:
		default:
		}
	}
	return nil
}

func (s *stream) checkWrite() error {
	select {
	case <-s.done:
		return s.closeErr
	case <-s.writeDeadline.Wait():
		return os.ErrDeadlineExceeded
	default:
		return nil
	}
}

func (s *stream) takeReadLocked() (*buf.Buffer, error) {
	for {
		buffer := s.readCache
		s.readCache = nil
		if buffer == nil {
			var err error
			buffer, err = s.waitReadLocked()
			if err != nil {
				return nil, err
			}
		}
		if !buffer.IsEmpty() {
			return buffer, nil
		}
		buffer.Release()
	}
}

func (s *stream) keepReadLocked(buffer *buf.Buffer) {
	if buffer.IsEmpty() {
		buffer.Release()
		return
	}
	s.readCache = buffer
}

func (s *stream) ensureReadDeadline() *pipe.Deadline {
	s.readDeadlineAccess.Lock()
	defer s.readDeadlineAccess.Unlock()
	if !s.readDeadlineInit {
		s.readDeadline = pipe.MakeDeadline()
		s.readDeadlineInit = true
	}
	return &s.readDeadline
}

func (s *stream) handshakeForRead() error {
	if s.handshakeDone.Load() {
		return nil
	}
	if s.readDeadlineSet.Load() {
		return s.handshake(s.ensureReadDeadline())
	}
	return s.handshake(&s.writeDeadline)
}

func (s *stream) Read(p []byte) (int, error) {
	err := s.handshakeForRead()
	if err != nil {
		return 0, err
	}
	s.readerAccess.Lock()
	defer s.readerAccess.Unlock()
	s.readAccess.Lock()
	defer s.readAccess.Unlock()
	buffer, err := s.takeReadLocked()
	if err != nil {
		return 0, err
	}
	n := copy(p, buffer.Bytes())
	buffer.Advance(n)
	s.keepReadLocked(buffer)
	return n, nil
}

func (s *stream) ReadBuffer(buffer *buf.Buffer) error {
	err := s.handshakeForRead()
	if err != nil {
		return err
	}
	s.readerAccess.Lock()
	defer s.readerAccess.Unlock()
	s.readAccess.Lock()
	defer s.readAccess.Unlock()
	cache, err := s.takeReadLocked()
	if err != nil {
		return err
	}
	n, err := buffer.Write(cache.Bytes())
	cache.Advance(n)
	s.keepReadLocked(cache)
	return err
}

func (s *stream) InitializeReadWaiter(options N.ReadWaitOptions) (needCopy bool) {
	s.readWaitOptions.Store(options)
	return false
}

func (s *stream) WaitReadBuffer() (*buf.Buffer, error) {
	err := s.handshakeForRead()
	if err != nil {
		return nil, err
	}
	s.readerAccess.Lock()
	defer s.readerAccess.Unlock()
	s.readAccess.Lock()
	defer s.readAccess.Unlock()
	buffer, err := s.takeReadLocked()
	if err != nil {
		return nil, err
	}
	return s.readWaitOptions.Load().Copy(buffer), nil
}

func (s *stream) Write(p []byte) (int, error) {
	err := s.checkWrite()
	if err != nil {
		return 0, err
	}
	if !s.handshakeDone.Load() {
		s.handshakeAccess.Lock()
		if !s.handshakeDone.Load() {
			addressLen := M.SocksaddrSerializer.AddrPortLen(s.destination)
			firstLen := min(len(p), alignedFramePayload-addressLen)
			err = s.writeHandshakeLocked(p[:firstLen], &s.writeDeadline)
			s.handshakeAccess.Unlock()
			if err != nil {
				return 0, err
			}
			if firstLen == len(p) {
				return firstLen, nil
			}
			s.disarmRetry()
			s.writeAccess.Lock()
			defer s.writeAccess.Unlock()
			n, werr := s.sess().writeData(s, p[firstLen:])
			return firstLen + n, werr
		}
		s.handshakeAccess.Unlock()
	}
	s.disarmRetry()
	s.writeAccess.Lock()
	defer s.writeAccess.Unlock()
	return s.sess().writeData(s, p)
}

func (s *stream) WriteBuffer(buffer *buf.Buffer) error {
	err := s.checkWrite()
	if err != nil {
		buffer.Release()
		return err
	}
	if !s.handshakeDone.Load() {
		s.handshakeAccess.Lock()
		if !s.handshakeDone.Load() {
			data := buffer.Bytes()
			addressLen := M.SocksaddrSerializer.AddrPortLen(s.destination)
			firstLen := min(len(data), alignedFramePayload-addressLen)
			err = s.writeHandshakeLocked(data[:firstLen], &s.writeDeadline)
			s.handshakeAccess.Unlock()
			if err != nil {
				buffer.Release()
				return err
			}
			if firstLen == len(data) {
				buffer.Release()
				return nil
			}
			s.disarmRetry()
			buffer.Advance(firstLen)
			s.writeAccess.Lock()
			defer s.writeAccess.Unlock()
			return s.writeBufferLocked(buffer)
		}
		s.handshakeAccess.Unlock()
	}
	s.disarmRetry()
	s.writeAccess.Lock()
	defer s.writeAccess.Unlock()
	return s.writeBufferLocked(buffer)
}

func (s *stream) writeBufferLocked(buffer *buf.Buffer) error {
	dataLen := buffer.Len()
	if dataLen == 0 {
		buffer.Release()
		return nil
	}
	sess := s.sess()
	if dataLen > maxFrameSize || buffer.Start() < frameOverhead {
		defer buffer.Release()
		return common.Error(sess.writeData(s, buffer.Bytes()))
	}
	putFrameHeader(buffer.ExtendHeader(frameOverhead), commandPSH, s.id.Load(), dataLen)
	return sess.write(s, buffer, &s.writeDeadline)
}

func (s *stream) Close() error {
	s.userClosed.Store(true)
	closing := s.closeLocally(net.ErrClosed)
	s.discardRead(net.ErrClosed)
	if !closing {
		return nil
	}
	if s.handshakeAccess.TryLock() {
		defer s.handshakeAccess.Unlock()
		return s.sess().finishStream(s.id.Load(), s.handshakeDone.Load())
	}
	go func() {
		s.handshakeAccess.Lock()
		defer s.handshakeAccess.Unlock()
		s.sess().finishStream(s.id.Load(), s.handshakeDone.Load())
	}()
	return nil
}

func (s *stream) closeByPeer() {
	if s.closeLocally(net.ErrClosed) {
		s.sess().finishStream(s.id.Load(), false)
	}
	s.endRead(io.EOF)
}

// closeBySession is invoked when the underlying session tears down. For a reused
// stream that has not yet completed its lazy handshake or has not yet received
// any response frame from the peer (with a replayable first payload), we keep
// stream.done open so Read/Write transparently retries once on a fresh session.
func (s *stream) closeBySession(owner *session) {
	if s.sess() != owner {
		return
	}
	if s.reused.Load() && !s.userClosed.Load() {
		if !s.handshakeDone.Load() {
			return
		}
		if !s.firstByteRecv.Load() && !s.retryDisarmed.Load() {
			s.retryNeeded.Store(true)
			select {
			case s.readSignal <- struct{}{}:
			default:
			}
			return
		}
	}
	s.closeWithError(net.ErrClosed)
}

// sing-anytls 0.0.13 Stream.closeWithError routes through Session.streamClosed, which
// writes cmdFIN; only a peer-sent FIN and a session teardown skip the notification.
func (s *stream) closeWithError(err error) {
	if s.closeLocally(err) {
		s.sess().finishStream(s.id.Load(), s.handshakeDone.Load())
	}
	s.endRead(err)
}

func (s *stream) closeLocally(err error) bool {
	var closing bool
	s.closeOnce.Do(func() {
		s.closeErr = err
		close(s.done)
		closing = true
	})
	return closing
}

// commandSYNACK travels from the server to the client only; the reference server closes
// a stream whose client sends one, naming the address carried in the frame.
func (s *stream) HandshakeSuccess() error {
	sess := s.sess()
	if sess.isClient {
		return nil
	}
	var reported bool
	s.reportOnce.Do(func() {
		reported = true
	})
	if !reported || sess.peerVersion.Load() < protocolVersion {
		return nil
	}
	return sess.writeFrame(commandSYNACK, s.id.Load(), nil)
}

func (s *stream) HandshakeFailure(err error) error {
	sess := s.sess()
	if sess.isClient {
		return nil
	}
	var reported bool
	s.reportOnce.Do(func() {
		reported = true
	})
	if !reported || err == nil || sess.peerVersion.Load() < protocolVersion {
		return nil
	}
	return sess.writeFrame(commandSYNACK, s.id.Load(), []byte(err.Error()))
}

func (s *stream) NeedHandshakeForRead() bool {
	return !s.handshakeDone.Load()
}

func (s *stream) NeedHandshakeForWrite() bool {
	return !s.handshakeDone.Load()
}

func (s *stream) FrontHeadroom() int {
	return frameOverhead
}

func (s *stream) WriterMTU() int {
	return alignedFramePayload
}

func (s *stream) LocalAddr() net.Addr {
	return s.sess().conn.LocalAddr()
}

func (s *stream) RemoteAddr() net.Addr {
	return s.sess().conn.RemoteAddr()
}

func (s *stream) SetReadDeadline(t time.Time) error {
	if t.IsZero() && !s.readDeadlineSet.Load() {
		return nil
	}
	s.readDeadlineAccess.Lock()
	if !s.readDeadlineInit {
		s.readDeadline = pipe.MakeDeadline()
		s.readDeadlineInit = true
	}
	s.readDeadline.Set(t)
	s.readDeadlineSet.Store(!t.IsZero())
	s.readDeadlineAccess.Unlock()
	// Wake a reader that may have entered waitReadLocked before a deadline existed.
	select {
	case s.readSignal <- struct{}{}:
	default:
	}
	return nil
}

func (s *stream) SetWriteDeadline(t time.Time) error {
	s.writeDeadline.Set(t)
	return nil
}

func (s *stream) SetDeadline(t time.Time) error {
	s.SetWriteDeadline(t)
	return s.SetReadDeadline(t)
}

var (
	_ N.ExtendedConn     = (*stream)(nil)
	_ N.ReadWaiter       = (*stream)(nil)
	_ N.EarlyReader      = (*stream)(nil)
	_ N.EarlyWriter      = (*stream)(nil)
	_ N.FrontHeadroom    = (*stream)(nil)
	_ N.WriterWithMTU    = (*stream)(nil)
	_ N.HandshakeSuccess = (*stream)(nil)
	_ N.HandshakeFailure = (*stream)(nil)
)
