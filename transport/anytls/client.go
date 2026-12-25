package anytls

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
)

type keepSessionKey struct{}

func ContextWithKeepSession(ctx context.Context) context.Context {
	return context.WithValue(ctx, (*keepSessionKey)(nil), true)
}

func keepSessionFromContext(ctx context.Context) bool {
	keep, _ := ctx.Value((*keepSessionKey)(nil)).(bool)
	return keep
}

type ClientOptions struct {
	Password                 string
	ClientMetadata           string
	DialOut                  DialOutFunc
	IdleSessionCheckInterval time.Duration
	IdleSessionTimeout       time.Duration
	MinIdleSession           int
	DisableReuse             bool
	Logger                   logger.ContextLogger
}

type Client struct {
	password       [passwordLen]byte
	clientMetadata string
	dialOut        DialOutFunc
	logger         logger.ContextLogger
	padding        common.TypedValue[*paddingFactory]

	idleCheckInterval time.Duration
	idleTimeout       time.Duration
	minIdleSession    int
	disableReuse      bool
	closeIdle         atomic.Bool

	access    sync.Mutex
	closed    bool
	sessions  map[*session]struct{}
	idleHead  *session
	idleTail  *session
	idleCount int
	idleTimer *time.Timer
}

func NewClient(options ClientOptions) (*Client, error) {
	factory, err := newPaddingFactory(DefaultPaddingScheme)
	if err != nil {
		return nil, err
	}
	client := &Client{
		password:          sha256.Sum256([]byte(options.Password)),
		clientMetadata:    options.ClientMetadata,
		dialOut:           options.DialOut,
		logger:            options.Logger,
		idleCheckInterval: options.IdleSessionCheckInterval,
		idleTimeout:       options.IdleSessionTimeout,
		minIdleSession:    options.MinIdleSession,
		disableReuse:      options.DisableReuse,
		sessions:          make(map[*session]struct{}),
	}
	if client.logger == nil {
		client.logger = logger.NOP()
	}
	if client.idleCheckInterval <= minimumIdleSessionInterval {
		client.idleCheckInterval = defaultIdleSessionCheckInterval
	}
	if client.idleTimeout <= minimumIdleSessionInterval {
		client.idleTimeout = defaultIdleSessionTimeout
	}
	client.padding.Store(factory)
	return client, nil
}

func (c *Client) DialContext(ctx context.Context, destination M.Socksaddr) (net.Conn, error) {
	if !destination.IsValid() {
		return nil, E.New("anytls: invalid destination: ", destination)
	}
	if len(destination.Fqdn) > 255 {
		return nil, E.New("anytls: domain too long: ", destination.Fqdn)
	}
	keepSession := keepSessionFromContext(ctx)
	for {
		idle := c.takeIdleSession()
		if idle == nil {
			break
		}
		opened, err := idle.openStream(destination, true)
		if err == nil && !idle.IsClosed() {
			if keepSession {
				idle.keepOnce.Store(true)
			}
			return opened, nil
		}
		if opened != nil {
			opened.Close()
		}
		idle.Close()
	}
	created, err := c.createSession(ctx)
	if err != nil {
		return nil, err
	}
	opened, err := created.openStream(destination, false)
	if err != nil {
		created.Close()
		return nil, err
	}
	if keepSession {
		created.keepOnce.Store(true)
	}
	return opened, nil
}

func (c *Client) createSession(ctx context.Context) (*session, error) {
	c.access.Lock()
	closed := c.closed
	c.access.Unlock()
	if closed {
		return nil, net.ErrClosed
	}
	conn, err := c.dialOut(ctx)
	if err != nil {
		return nil, err
	}
	factory := c.padding.Load()
	paddingLen := factory.GenerateHandshakePaddingSize()
	coalescePrologue := factory.stop == 0 && paddingLen == 0
	if !coalescePrologue {
		request := buf.NewSize(passwordLen + 2 + paddingLen)
		common.Must1(request.Write(c.password[:]))
		binary.BigEndian.PutUint16(request.Extend(2), uint16(paddingLen))
		common.Must(request.WriteZeroN(paddingLen))
		deadline, hasDeadline := ctx.Deadline()
		if hasDeadline {
			conn.SetWriteDeadline(deadline)
		}
		_, err = conn.Write(request.Bytes())
		request.Release()
		if err != nil {
			conn.Close()
			return nil, E.Cause(err, "anytls: write request")
		}
		if hasDeadline {
			conn.SetWriteDeadline(time.Time{})
		}
	}
	created := newClientSession(c, conn, coalescePrologue)
	c.access.Lock()
	if c.closed {
		c.access.Unlock()
		created.Close()
		return nil, net.ErrClosed
	}
	c.sessions[created] = struct{}{}
	c.access.Unlock()
	go func() {
		loopErr := created.readLoop()
		created.Close()
		if !E.IsClosedOrCanceled(loopErr) {
			c.logger.Debug(E.Cause(loopErr, "anytls: session closed"))
		}
	}()
	return created, nil
}

// pushIdleFrontLocked inserts s at the front (most recently used) of the intrusive idle list.
func (c *Client) pushIdleFrontLocked(s *session) {
	if s.inIdle {
		return
	}
	s.inIdle = true
	s.idlePrev = nil
	s.idleNext = c.idleHead
	if c.idleHead != nil {
		c.idleHead.idlePrev = s
	} else {
		c.idleTail = s
	}
	c.idleHead = s
	c.idleCount++
}

// removeIdleLocked unlinks s from the intrusive idle list.
func (c *Client) removeIdleLocked(s *session) {
	if !s.inIdle {
		return
	}
	if s.idlePrev != nil {
		s.idlePrev.idleNext = s.idleNext
	} else {
		c.idleHead = s.idleNext
	}
	if s.idleNext != nil {
		s.idleNext.idlePrev = s.idlePrev
	} else {
		c.idleTail = s.idlePrev
	}
	s.idlePrev = nil
	s.idleNext = nil
	s.inIdle = false
	c.idleCount--
}

func (c *Client) takeIdleSession() *session {
	c.access.Lock()
	defer c.access.Unlock()
	if c.closed {
		return nil
	}
	for c.idleHead != nil {
		idle := c.idleHead
		c.removeIdleLocked(idle)
		if idle.IsClosed() {
			delete(c.sessions, idle)
			continue
		}
		return idle
	}
	return nil
}

func (c *Client) releaseSession(released *session) {
	if c.disableReuse {
		released.Close()
		return
	}
	c.access.Lock()
	if released.IsClosed() || c.closed {
		c.removeIdleLocked(released)
		delete(c.sessions, released)
		c.access.Unlock()
		return
	}
	keepOnce := released.keepOnce.Swap(false)
	if !released.hasStreams() && c.closeIdle.Load() && !keepOnce {
		c.removeIdleLocked(released)
		delete(c.sessions, released)
		c.access.Unlock()
		released.Close()
		return
	}
	if !released.inIdle {
		now := time.Now()
		released.idleSince = now
		released.lastHeart = now
		c.pushIdleFrontLocked(released)
		if c.idleTimer == nil {
			c.idleTimer = time.AfterFunc(c.idleCheckInterval, c.cleanupIdleSessions)
		}
	}
	c.access.Unlock()
}

func (c *Client) SetKeepIdleConnections(keep bool) {
	c.closeIdle.Store(!keep)
	if !keep {
		c.CloseIdleConnections()
	}
}

func (c *Client) CloseIdleConnections() {
	c.access.Lock()
	if c.closed {
		c.access.Unlock()
		return
	}
	var closing []*session
	for cur := c.idleHead; cur != nil; {
		next := cur.idleNext
		if cur.hasStreams() {
			cur = next
			continue
		}
		c.removeIdleLocked(cur)
		delete(c.sessions, cur)
		closing = append(closing, cur)
		cur = next
	}
	c.access.Unlock()
	for _, idle := range closing {
		idle.Close()
	}
}

func (c *Client) Reset() {
	c.access.Lock()
	if c.closed {
		c.access.Unlock()
		return
	}
	sessions := make([]*session, 0, len(c.sessions))
	for closing := range c.sessions {
		closing.idlePrev = nil
		closing.idleNext = nil
		closing.inIdle = false
		sessions = append(sessions, closing)
	}
	clear(c.sessions)
	c.idleHead = nil
	c.idleTail = nil
	c.idleCount = 0
	c.access.Unlock()
	for _, closing := range sessions {
		closing.Close()
	}
}

func (c *Client) removeSession(removed *session) {
	c.access.Lock()
	defer c.access.Unlock()
	c.removeIdleLocked(removed)
	delete(c.sessions, removed)
}

func (c *Client) cleanupIdleSessions() {
	var expired []*session
	var heartbeat []*session
	now := time.Now()
	deadline := now.Add(-c.idleTimeout)
	maxAgeDeadline := now.Add(-maxIdleSessionAge)

	c.access.Lock()
	if c.closed {
		c.idleTimer = nil
		c.access.Unlock()
		return
	}
	for cur := c.idleTail; cur != nil; {
		prev := cur.idlePrev
		if cur.IsClosed() {
			c.removeIdleLocked(cur)
			delete(c.sessions, cur)
			cur = prev
			continue
		}
		if cur.hasStreams() {
			cur = prev
			continue
		}
		if cur.createdAt.Before(maxAgeDeadline) || (c.idleCount > c.minIdleSession && cur.idleSince.Before(deadline)) {
			c.removeIdleLocked(cur)
			delete(c.sessions, cur)
			expired = append(expired, cur)
			cur = prev
			continue
		}
		if cur.idleSince.Before(deadline) && now.Sub(cur.lastHeart) >= idleHeartbeatInterval && cur.peerVersion.Load() >= protocolVersion {
			cur.lastHeart = now
			heartbeat = append(heartbeat, cur)
		}
		cur = prev
	}
	if c.idleCount > 0 {
		c.idleTimer.Reset(c.idleCheckInterval)
	} else {
		c.idleTimer = nil
	}
	c.access.Unlock()

	for _, idle := range expired {
		idle.Close()
	}
	for _, idle := range heartbeat {
		go idle.sendHeartbeat()
	}
}

func (c *Client) Close() error {
	c.access.Lock()
	if c.closed {
		c.access.Unlock()
		return nil
	}
	c.closed = true
	if c.idleTimer != nil {
		c.idleTimer.Stop()
		c.idleTimer = nil
	}
	sessions := make([]*session, 0, len(c.sessions))
	for closing := range c.sessions {
		closing.idlePrev = nil
		closing.idleNext = nil
		closing.inIdle = false
		sessions = append(sessions, closing)
	}
	clear(c.sessions)
	c.idleHead = nil
	c.idleTail = nil
	c.idleCount = 0
	c.access.Unlock()
	var err error
	for _, closing := range sessions {
		err = E.Errors(err, closing.Close())
	}
	return err
}
