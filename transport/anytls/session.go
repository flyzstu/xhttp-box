package anytls

import (
	std_bufio "bufio"
	"context"
	"encoding/binary"
	"io"
	"net"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/common/pipe"
)

var sessionReaderPool = sync.Pool{
	New: func() any {
		return std_bufio.NewReaderSize(nil, sessionReadBufferSize)
	},
}

type session struct {
	conn     net.Conn
	reader   *std_bufio.Reader
	isClient bool
	padding  *common.TypedValue[*paddingFactory]
	logger   logger.ContextLogger

	writeAccess chan struct{}
	pending     *buf.Buffer
	pendingLen  int
	sendPadding bool
	packetCount uint32

	streamAccess sync.RWMutex
	streams      map[uint32]*stream
	streamID     atomic.Uint32
	peerVersion  atomic.Uint32

	timeoutAccess    sync.Mutex
	openTimeout      *time.Timer
	openTimeoutArmed atomic.Bool

	closeOnce sync.Once
	closeErr  error
	done      chan struct{}

	client   *Client
	keepOnce atomic.Bool
	lastTTFB atomic.Int64 // nanoseconds of last stream open->first-frame latency
	degraded atomic.Bool

	service          *Service
	serviceContext   context.Context
	source           M.Socksaddr
	settingsReceived bool

	createdAt time.Time
	idleSince time.Time
	lastHeart time.Time
	idlePrev  *session
	idleNext  *session
	inIdle    bool
}

func acquireSessionReader(conn net.Conn) *std_bufio.Reader {
	reader := sessionReaderPool.Get().(*std_bufio.Reader)
	reader.Reset(conn)
	return reader
}

func newClientSession(client *Client, conn net.Conn, coalescePrologue bool) *session {
	factory := client.padding.Load()
	settingsData := settings{
		settingVersion:    strconv.Itoa(protocolVersion),
		settingClient:     client.clientMetadata,
		settingPaddingMD5: factory.md5Sum,
	}.Bytes()
	prologueLen := 0
	if coalescePrologue {
		prologueLen = passwordLen + 2
	}
	pending := buf.NewSize(prologueLen + frameOverhead + len(settingsData))
	if coalescePrologue {
		common.Must1(pending.Write(client.password[:]))
		binary.BigEndian.PutUint16(pending.Extend(2), 0)
	}
	putFrameHeader(pending.Extend(frameOverhead), commandSettings, 0, len(settingsData))
	common.Must1(pending.Write(settingsData))
	now := time.Now()
	return &session{
		conn:        conn,
		reader:      acquireSessionReader(conn),
		isClient:    true,
		padding:     &client.padding,
		logger:      client.logger,
		writeAccess: make(chan struct{}, 1),
		pending:     pending,
		pendingLen:  pending.Len(),
		sendPadding: factory.stop > 0,
		streams:     make(map[uint32]*stream),
		done:        make(chan struct{}),
		client:      client,
		createdAt:   now,
		lastHeart:   now,
	}
}

func newServerSession(ctx context.Context, service *Service, conn net.Conn, source M.Socksaddr) *session {
	return &session{
		conn:           conn,
		reader:         acquireSessionReader(conn),
		padding:        &service.padding,
		logger:         service.logger,
		writeAccess:    make(chan struct{}, 1),
		streams:        make(map[uint32]*stream),
		done:           make(chan struct{}),
		service:        service,
		serviceContext: ctx,
		source:         source,
		createdAt:      time.Now(),
	}
}

func putFrameHeader(header []byte, command byte, streamID uint32, length int) {
	header[0] = command
	binary.BigEndian.PutUint32(header[1:5], streamID)
	binary.BigEndian.PutUint16(header[5:7], uint16(length))
}

func (s *session) releaseReader() {
	if s.reader != nil {
		s.reader.Reset(nil)
		sessionReaderPool.Put(s.reader)
		s.reader = nil
	}
}

func (s *session) IsClosed() bool {
	select {
	case <-s.done:
		return true
	default:
		return false
	}
}

func (s *session) Close() error {
	s.closeOnce.Do(func() {
		close(s.done)
		s.conn.SetDeadline(time.Now())
		s.timeoutAccess.Lock()
		if s.openTimeout != nil {
			s.openTimeout.Stop()
		}
		s.timeoutAccess.Unlock()
		s.closeErr = s.conn.Close()
		s.streamAccess.Lock()
		streams := s.streams
		s.streams = make(map[uint32]*stream)
		s.streamAccess.Unlock()
		for _, closing := range streams {
			closing.closeBySession(s)
		}
		select {
		case s.writeAccess <- struct{}{}:
			if s.pending != nil {
				s.pending.Release()
				s.pending = nil
			}
			<-s.writeAccess
		default:
		}
		if s.client != nil {
			s.client.removeSession(s)
		}
	})
	return s.closeErr
}

func (s *session) openStream(destination M.Socksaddr, reused bool) (*stream, error) {
	streamID := s.streamID.Add(1)
	opened := newStream(streamID, s, reused)
	opened.destination = destination
	s.streamAccess.Lock()
	if s.IsClosed() {
		s.streamAccess.Unlock()
		return nil, net.ErrClosed
	}
	s.streams[streamID] = opened
	s.streamAccess.Unlock()
	return opened, nil
}

func (s *session) attachStream(existing *stream) (uint32, error) {
	streamID := s.streamID.Add(1)
	s.streamAccess.Lock()
	if s.IsClosed() {
		s.streamAccess.Unlock()
		return 0, net.ErrClosed
	}
	existing.id.Store(streamID)
	existing.session.Store(s)
	existing.reused.Store(false)
	s.streams[streamID] = existing
	s.streamAccess.Unlock()
	return streamID, nil
}

func (s *session) detachStream(streamID uint32) {
	s.streamAccess.Lock()
	delete(s.streams, streamID)
	s.streamAccess.Unlock()
}

func (s *session) finishStream(streamID uint32, notify bool) error {
	s.streamAccess.Lock()
	delete(s.streams, streamID)
	s.streamAccess.Unlock()
	var err error
	if notify && !s.IsClosed() {
		err = s.writeFrame(commandFIN, streamID, nil)
	}
	if s.client != nil && !s.IsClosed() {
		s.client.releaseSession(s)
	}
	return err
}

func (s *session) hasStreams() bool {
	s.streamAccess.RLock()
	defer s.streamAccess.RUnlock()
	return len(s.streams) > 0
}

func (s *session) armOpenTimeout(streamID uint32) {
	if !s.isClient || streamID < 2 || s.peerVersion.Load() < protocolVersion {
		return
	}
	s.armWatchdog()
}

func (s *session) armWatchdog() {
	s.timeoutAccess.Lock()
	if s.IsClosed() {
		s.timeoutAccess.Unlock()
		return
	}
	if s.openTimeout == nil {
		s.openTimeout = time.AfterFunc(streamOpenTimeout, func() {
			s.degraded.Store(true)
			s.Close()
		})
	} else {
		s.openTimeout.Reset(streamOpenTimeout)
	}
	s.openTimeoutArmed.Store(true)
	s.timeoutAccess.Unlock()
}

func (s *session) stopOpenTimeout() {
	s.timeoutAccess.Lock()
	if s.openTimeout != nil {
		s.openTimeout.Stop()
	}
	s.openTimeoutArmed.Store(false)
	s.timeoutAccess.Unlock()
}

func (s *session) sendHeartbeat() {
	if s.IsClosed() || s.hasStreams() {
		return
	}
	s.armWatchdog()
	if err := s.writeFrame(commandHeartRequest, 0, nil); err != nil {
		s.Close()
	}
}

func (s *session) discard(length int) error {
	if length == 0 {
		return nil
	}
	_, err := s.reader.Discard(length)
	return err
}

func (s *session) readFrame(length int) (*buf.Buffer, error) {
	buffer := buf.NewSize(length)
	_, err := buffer.ReadFullFrom(s.reader, length)
	if err != nil {
		buffer.Release()
		return nil, err
	}
	return buffer, nil
}

func (s *session) readLoop() error {
	defer s.releaseReader()
	var header [frameOverhead]byte
	for {
		_, err := io.ReadFull(s.reader, header[:])
		if err != nil {
			return err
		}
		// sing-box servers up to 1.14 never send cmdSYNACK for streams served by
		// hijack-dns, so any frame from the peer has to disarm the watchdog.
		if s.openTimeoutArmed.Load() {
			s.stopOpenTimeout()
		}
		streamID := binary.BigEndian.Uint32(header[1:5])
		length := int(binary.BigEndian.Uint16(header[5:7]))
		switch header[0] {
		case commandPSH:
			err = s.handlePush(streamID, length)
		case commandSYN:
			err = s.handleSYN(streamID, length)
		case commandSYNACK:
			err = s.handleSYNACK(streamID, length)
		case commandFIN:
			err = s.handleFIN(streamID, length)
		case commandSettings:
			err = s.handleSettings(length)
		case commandServerSettings:
			err = s.handleServerSettings(length)
		case commandUpdatePaddingScheme:
			err = s.handleUpdatePaddingScheme(length)
		case commandAlert:
			err = s.handleAlert(length)
		case commandHeartRequest:
			err = s.discard(length)
			if err == nil {
				err = s.writeFrame(commandHeartResponse, streamID, nil)
			}
		default:
			err = s.discard(length)
		}
		if err != nil {
			return err
		}
	}
}

func (s *session) recordStreamFirstResponse(target *stream) {
	if !target.markFirstResponse() {
		return
	}
	if !s.isClient || s.client == nil {
		return
	}
	sentNs := target.openSentAt.Load()
	if sentNs <= 0 {
		return
	}
	ttfb := time.Duration(time.Now().UnixNano() - sentNs)
	if ttfb > 0 {
		s.lastTTFB.Store(int64(ttfb))
		s.client.recordTTFB(ttfb)
	}
}

func (s *session) handlePush(streamID uint32, length int) error {
	if length == 0 {
		return nil
	}
	s.streamAccess.RLock()
	target := s.streams[streamID]
	s.streamAccess.RUnlock()
	if target == nil {
		return s.discard(length)
	}
	s.recordStreamFirstResponse(target)
	options := target.readWaitOptions.Load()
	buffer := options.NewBufferSize(length)
	_, err := buffer.ReadFullFrom(s.reader, length)
	if err != nil {
		buffer.Release()
		return err
	}
	options.PostReturn(buffer)
	target.push(buffer)
	return nil
}

func (s *session) handleSYN(streamID uint32, length int) error {
	if s.isClient {
		return s.discard(length)
	}
	if !s.settingsReceived {
		s.writeFrame(commandAlert, 0, []byte(ErrMissingSettings.Error()))
		return ErrMissingSettings
	}
	err := s.discard(length)
	if err != nil {
		return err
	}
	s.streamAccess.Lock()
	if s.IsClosed() {
		s.streamAccess.Unlock()
		return net.ErrClosed
	}
	_, loaded := s.streams[streamID]
	if loaded {
		s.streamAccess.Unlock()
		return nil
	}
	accepted := newStream(streamID, s, false)
	accepted.handshakeDone.Store(true)
	s.streams[streamID] = accepted
	s.streamAccess.Unlock()
	go s.service.acceptStream(s, accepted)
	return nil
}

func (s *session) handleSYNACK(streamID uint32, length int) error {
	if !s.isClient {
		return s.discard(length)
	}
	s.streamAccess.RLock()
	target := s.streams[streamID]
	s.streamAccess.RUnlock()
	if target != nil {
		s.recordStreamFirstResponse(target)
	}
	if length == 0 {
		return nil
	}
	buffer, err := s.readFrame(length)
	if err != nil {
		return err
	}
	message := string(buffer.Bytes())
	buffer.Release()
	if target != nil {
		target.closeWithError(E.New("anytls: remote: ", message))
	}
	return nil
}

func (s *session) handleFIN(streamID uint32, length int) error {
	err := s.discard(length)
	if err != nil {
		return err
	}
	s.streamAccess.Lock()
	target := s.streams[streamID]
	delete(s.streams, streamID)
	s.streamAccess.Unlock()
	if target != nil {
		s.recordStreamFirstResponse(target)
		target.closeByPeer()
	}
	return nil
}

func (s *session) handleSettings(length int) error {
	if s.isClient || length == 0 {
		return s.discard(length)
	}
	buffer, err := s.readFrame(length)
	if err != nil {
		return err
	}
	peerSettings := parseSettings(buffer.Bytes())
	buffer.Release()
	s.settingsReceived = true
	factory := s.padding.Load()
	if peerSettings[settingPaddingMD5] != factory.md5Sum && len(factory.rawScheme) <= maxFrameSize {
		err = s.writeFrame(commandUpdatePaddingScheme, 0, factory.rawScheme)
		if err != nil {
			return err
		}
	}
	version, err := strconv.Atoi(peerSettings[settingVersion])
	if err != nil || version < protocolVersion {
		return nil
	}
	s.peerVersion.Store(uint32(version))
	return s.writeFrame(commandServerSettings, 0, settings{settingVersion: strconv.Itoa(protocolVersion)}.Bytes())
}

func (s *session) handleServerSettings(length int) error {
	if !s.isClient || length == 0 {
		return s.discard(length)
	}
	buffer, err := s.readFrame(length)
	if err != nil {
		return err
	}
	version, err := strconv.Atoi(parseSettings(buffer.Bytes())[settingVersion])
	buffer.Release()
	if err == nil && version > 0 {
		s.peerVersion.Store(uint32(version))
	}
	return nil
}

func (s *session) handleUpdatePaddingScheme(length int) error {
	if !s.isClient || length == 0 {
		return s.discard(length)
	}
	rawScheme := make([]byte, length)
	_, err := io.ReadFull(s.reader, rawScheme)
	if err != nil {
		return err
	}
	factory, err := newPaddingFactory(rawScheme)
	if err != nil {
		s.logger.Warn(E.Cause(err, "anytls: update padding scheme"))
		return nil
	}
	s.padding.Store(factory)
	s.logger.Debug("anytls: padding scheme updated: ", factory.md5Sum)
	return nil
}

func (s *session) handleAlert(length int) error {
	if length == 0 {
		return nil
	}
	buffer, err := s.readFrame(length)
	if err != nil {
		return err
	}
	// sing-anytls 0.0.13 session.recvLoop surfaces the alert text on the client only,
	// and ends the session either way.
	if !s.isClient {
		buffer.Release()
		return net.ErrClosed
	}
	alert := E.New("anytls: alert from peer: ", string(buffer.Bytes()))
	buffer.Release()
	s.logger.Error(alert)
	return alert
}

func (s *session) lockWriteUntil(target *stream, limit *pipe.Deadline) error {
	select {
	case <-target.done:
		return target.closeErr
	case <-s.done:
		return net.ErrClosed
	case <-limit.Wait():
		return os.ErrDeadlineExceeded
	default:
	}
	select {
	case s.writeAccess <- struct{}{}:
		if s.IsClosed() {
			<-s.writeAccess
			return net.ErrClosed
		}
		return nil
	case <-limit.Wait():
		return os.ErrDeadlineExceeded
	case <-target.done:
		return target.closeErr
	case <-s.done:
		return net.ErrClosed
	}
}

func (s *session) lockWrite() error {
	select {
	case <-s.done:
		return net.ErrClosed
	default:
	}
	select {
	case s.writeAccess <- struct{}{}:
		if s.IsClosed() {
			<-s.writeAccess
			return net.ErrClosed
		}
		return nil
	case <-s.done:
		return net.ErrClosed
	}
}

func (s *session) unlockWrite() {
	<-s.writeAccess
}

func (s *session) write(target *stream, buffer *buf.Buffer, limit *pipe.Deadline) error {
	err := s.lockWriteUntil(target, limit)
	if err != nil {
		buffer.Release()
		return err
	}
	err = s.writeLocked(buffer)
	s.unlockWrite()
	if err != nil {
		s.Close()
	}
	return err
}

// writeRequest writes the stream SYN + destination (+ optional coalesced first payload)
// in a single write when not padding, avoiding 3 separate TLS records per stream open.
func (s *session) writeRequest(target *stream, request *buf.Buffer, limit *pipe.Deadline) error {
	err := s.lockWriteUntil(target, limit)
	if err != nil {
		request.Release()
		return err
	}
	target.openSentAt.Store(time.Now().UnixNano())
	s.armOpenTimeout(target.id.Load())
	err = s.writeLocked(request)
	s.unlockWrite()
	if err != nil {
		s.Close()
	}
	return err
}

// writeData chunks arbitrary writes into TLS-record-aligned pooled buffers
// (65529 + 7 = 65536 = 4x 16 KiB TLS 1.3 records) to avoid both >64 KiB heap
// allocations and trailing runt TLS records.
func (s *session) writeData(target *stream, data []byte) (int, error) {
	dataLen := len(data)
	if dataLen == 0 {
		return 0, nil
	}
	err := s.lockWriteUntil(target, &target.writeDeadline)
	if err != nil {
		return 0, err
	}
	streamID := target.id.Load()
	for len(data) > 0 {
		chunkLen := min(len(data), alignedFramePayload)
		frame := buf.NewSize(chunkLen + frameOverhead)
		putFrameHeader(frame.Extend(frameOverhead), commandPSH, streamID, chunkLen)
		common.Must1(frame.Write(data[:chunkLen]))
		err = s.writeLocked(frame)
		if err != nil {
			s.unlockWrite()
			s.Close()
			return 0, err
		}
		data = data[chunkLen:]
	}
	s.unlockWrite()
	return dataLen, nil
}

func (s *session) writeFrame(command byte, streamID uint32, data []byte) error {
	if len(data) > maxFrameSize {
		return E.New("anytls: control frame too large: ", len(data))
	}
	err := s.lockWrite()
	if err != nil {
		return err
	}
	s.conn.SetWriteDeadline(time.Now().Add(controlFrameWriteTimeout))
	if len(data) == 0 && s.pending == nil && !s.sendPadding {
		var hdr [frameOverhead]byte
		putFrameHeader(hdr[:], command, streamID, 0)
		_, err = s.conn.Write(hdr[:])
	} else {
		frame := buf.NewSize(frameOverhead + len(data))
		putFrameHeader(frame.Extend(frameOverhead), command, streamID, len(data))
		common.Must1(frame.Write(data))
		err = s.writeLocked(frame)
	}
	if err == nil {
		s.conn.SetWriteDeadline(time.Time{})
	}
	s.unlockWrite()
	if err != nil {
		s.Close()
	}
	return err
}

func (s *session) writeLocked(buffer *buf.Buffer) error {
	pending := s.pending
	if pending != nil {
		s.pending = nil
		defer pending.Release()
		if buffer.Start() >= pending.Len() {
			copy(buffer.ExtendHeader(pending.Len()), pending.Bytes())
		} else {
			combined := buf.NewSize(pending.Len() + buffer.Len())
			common.Must1(combined.Write(pending.Bytes()))
			common.Must1(combined.Write(buffer.Bytes()))
			buffer.Release()
			buffer = combined
		}
	}
	defer buffer.Release()
	return s.writePacketLocked(buffer.Bytes())
}

func (s *session) writePacketLocked(data []byte) error {
	if !s.sendPadding {
		return common.Error(s.conn.Write(data))
	}
	s.packetCount++
	factory := s.padding.Load()
	if s.packetCount >= factory.stop {
		s.sendPadding = false
		return common.Error(s.conn.Write(data))
	}
	for _, size := range factory.GenerateRecordPayloadSizes(s.packetCount) {
		if size == paddingCheckMark {
			if len(data) == 0 {
				return nil
			}
			continue
		}
		if len(data) > size {
			_, err := s.conn.Write(data[:size])
			if err != nil {
				return err
			}
			data = data[size:]
			continue
		}
		wasteCount := (size + maxFrameSize - 1) / maxFrameSize
		record := buf.NewSize(size + wasteCount*frameOverhead)
		if len(data) > 0 {
			common.Must1(record.Write(data))
			data = nil
			for remaining := size - record.Len(); remaining > frameOverhead; {
				wasteLen := min(remaining-frameOverhead, maxFrameSize)
				putFrameHeader(record.Extend(frameOverhead), commandWaste, 0, wasteLen)
				common.Must(record.WriteZeroN(wasteLen))
				remaining -= frameOverhead + wasteLen
			}
		} else {
			for remaining := size; remaining > 0; {
				wasteLen := min(remaining, maxFrameSize)
				putFrameHeader(record.Extend(frameOverhead), commandWaste, 0, wasteLen)
				common.Must(record.WriteZeroN(wasteLen))
				remaining -= wasteLen
			}
		}
		_, err := s.conn.Write(record.Bytes())
		record.Release()
		if err != nil {
			return err
		}
	}
	if len(data) == 0 {
		return nil
	}
	return common.Error(s.conn.Write(data))
}
