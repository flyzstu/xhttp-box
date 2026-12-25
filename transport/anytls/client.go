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
	// HedgedDialDelay starts a second concurrent dial when the first dial
	// does not complete within this duration (or immediately if the first
	// dial fails fast with a transport error). Zero uses defaultHedgedDialDelay
	// (400ms); negative disables hedged dialing.
	HedgedDialDelay time.Duration
	Logger          logger.ContextLogger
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
	hedgedDialDelay   time.Duration
	closeIdle         atomic.Bool
	ewmaTTFB          atomic.Int64 // nanoseconds; 0 until first sample

	access          sync.Mutex
	closed          bool
	closeCtx        context.Context
	closeCancel     context.CancelFunc
	sessions        map[*session]struct{}
	idleHead        *session
	idleTail        *session
	idleCount       int
	warming         int
	lastPrewarmFail time.Time
	idleTimer       *time.Timer
}

func NewClient(options ClientOptions) (*Client, error) {
	factory, err := newPaddingFactory(DefaultPaddingScheme)
	if err != nil {
		return nil, err
	}
	hedgedDelay := options.HedgedDialDelay
	if hedgedDelay == 0 {
		hedgedDelay = defaultHedgedDialDelay
	}
	closeCtx, closeCancel := context.WithCancel(context.Background())
	client := &Client{
		password:          sha256.Sum256([]byte(options.Password)),
		clientMetadata:    options.ClientMetadata,
		dialOut:           options.DialOut,
		logger:            options.Logger,
		idleCheckInterval: options.IdleSessionCheckInterval,
		idleTimeout:       options.IdleSessionTimeout,
		minIdleSession:    options.MinIdleSession,
		disableReuse:      options.DisableReuse,
		hedgedDialDelay:   hedgedDelay,
		closeCtx:          closeCtx,
		closeCancel:       closeCancel,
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
	conn, err := c.dialOutHedged(ctx)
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

// dialOutHedged races a second outbound dial when the first attempt stalls
// past hedgedDialDelay (e.g. lost TCP SYN) or fails fast (e.g. middlebox RST),
// cancelling and closing the slower attempt so connections never leak.
func (c *Client) dialOutHedged(ctx context.Context) (net.Conn, error) {
	if c.hedgedDialDelay < 0 {
		return c.dialOut(ctx)
	}
	type dialOutcome struct {
		conn net.Conn
		err  error
	}
	dialCtx, cancel := context.WithCancel(ctx)
	results := make(chan dialOutcome, 2)
	startAttempt := func() {
		go func() {
			conn, err := c.dialOut(dialCtx)
			if err == nil && dialCtx.Err() != nil {
				_ = conn.Close()
				err = dialCtx.Err()
				conn = nil
			}
			results <- dialOutcome{conn: conn, err: err}
		}()
	}

	startAttempt()
	timer := time.NewTimer(c.hedgedDialDelay)
	defer timer.Stop()

	secondStarted := false
	var firstErr error
	pending := 1
	for pending > 0 {
		var timerCh <-chan time.Time
		if !secondStarted {
			timerCh = timer.C
		}
		select {
		case res := <-results:
			pending--
			if res.err == nil {
				cancel()
				if pending > 0 {
					go func() {
						late := <-results
						if late.conn != nil {
							_ = late.conn.Close()
						}
					}()
				}
				return res.conn, nil
			}
			if firstErr == nil {
				firstErr = res.err
			}
			if !secondStarted && ctx.Err() == nil {
				// First dial failed fast (e.g. RST); immediately retry once.
				secondStarted = true
				timer.Stop()
				pending++
				startAttempt()
			}
		case <-timerCh:
			secondStarted = true
			if ctx.Err() == nil {
				pending++
				startAttempt()
			}
		case <-ctx.Done():
			cancel()
			go func(rem int) {
				for range rem {
					late := <-results
					if late.conn != nil {
						_ = late.conn.Close()
					}
				}
			}(pending)
			return nil, ctx.Err()
		}
	}
	cancel()
	return nil, firstErr
}

func (c *Client) recordTTFB(sample time.Duration) {
	if sample <= 0 {
		return
	}
	ns := sample.Nanoseconds()
	for {
		cur := c.ewmaTTFB.Load()
		var next int64
		if cur == 0 {
			next = ns
		} else {
			next = (cur*7 + ns) / 8
		}
		if c.ewmaTTFB.CompareAndSwap(cur, next) {
			return
		}
	}
}

func (c *Client) isSlowSession(s *session) bool {
	if s.degraded.Load() {
		return true
	}
	last := time.Duration(s.lastTTFB.Load())
	if last < slowSessionMinThreshold {
		return false
	}
	ewma := time.Duration(c.ewmaTTFB.Load())
	if ewma <= 0 {
		return false
	}
	return last > ewma*slowSessionEWMAMultipler
}

// maybePrewarmLocked starts bounded background session prewarming when
// MinIdleSession is configured and the idle pool dips below target.
func (c *Client) maybePrewarmLocked() {
	if c.closed || c.disableReuse || c.minIdleSession <= 0 || c.closeIdle.Load() {
		return
	}
	if !c.lastPrewarmFail.IsZero() && time.Since(c.lastPrewarmFail) < prewarmFailureCooldown {
		return
	}
	needed := c.minIdleSession - (c.idleCount + c.warming)
	if needed <= 0 {
		return
	}
	budget := maxConcurrentPrewarms - c.warming
	if budget <= 0 {
		return
	}
	toStart := min(needed, budget)
	c.warming += toStart
	for range toStart {
		go c.prewarmOne()
	}
}

func (c *Client) prewarmOne() {
	ctx, cancel := context.WithTimeout(c.closeCtx, 10*time.Second)
	created, err := c.createSession(ctx)
	cancel()
	c.access.Lock()
	c.warming--
	if err != nil {
		c.lastPrewarmFail = time.Now()
		c.access.Unlock()
		return
	}
	if c.closed || c.disableReuse || c.closeIdle.Load() || created.IsClosed() {
		delete(c.sessions, created)
		c.access.Unlock()
		created.Close()
		return
	}
	now := time.Now()
	created.idleSince = now
	created.lastHeart = now
	c.pushIdleFrontLocked(created)
	if c.idleTimer == nil {
		c.idleTimer = time.AfterFunc(c.idleCheckInterval, c.cleanupIdleSessions)
	}
	c.access.Unlock()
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
		c.maybePrewarmLocked()
		return idle
	}
	return nil
}

func (c *Client) releaseSession(released *session) {
	if c.disableReuse {
		released.Close()
		return
	}
	if c.isSlowSession(released) {
		released.Close()
		c.access.Lock()
		c.maybePrewarmLocked()
		c.access.Unlock()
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
	c.maybePrewarmLocked()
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
	c.closeCancel()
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
