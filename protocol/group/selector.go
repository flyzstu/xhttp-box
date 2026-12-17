package group

import (
	"context"
	"io"
	"math"
	"net"
	"net/url"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/interrupt"
	"github.com/sagernet/sing-box/common/urltest"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/batch"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
	"github.com/sagernet/sing/service/pause"
)

func RegisterSelector(registry *outbound.Registry) {
	outbound.Register[option.SelectorOutboundOptions](registry, C.TypeSelector, NewSelector)
}

var (
	_ adapter.Lifecycle               = (*Selector)(nil)
	_ adapter.OutboundGroup           = (*Selector)(nil)
	_ adapter.InterfaceUpdateListener = (*Selector)(nil)
	_ adapter.Referrer                = (*Selector)(nil)
)

type Selector struct {
	outbound.Adapter
	ctx                          context.Context
	outbound                     adapter.OutboundManager
	logger                       logger.ContextLogger
	tags                         []string
	defaultTag                   string
	outbounds                    map[string]adapter.Outbound
	selected                     common.TypedValue[adapter.Outbound]
	history                      *urltest.HistoryStorage
	interruptGroup               *interrupt.Group
	interruptExternalConnections bool

	pause          pause.Manager
	bound          bool
	healthEnabled  bool
	healthURL      string
	healthInterval time.Duration
	healthTimeout  time.Duration
	healthStarted  atomic.Bool
	checkMu        sync.Mutex
	checking       bool
	pendingForce   bool
	checkCancel    context.CancelFunc
	healthAccess   sync.Mutex
	healthCtx      context.Context
	healthCancel   context.CancelFunc
	closed         bool
}

func NewSelector(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options option.SelectorOutboundOptions) (adapter.Outbound, error) {
	outbound := &Selector{
		Adapter:                      outbound.NewAdapter(C.TypeSelector, tag, nil, options.Outbounds),
		ctx:                          ctx,
		outbound:                     service.FromContext[adapter.OutboundManager](ctx),
		logger:                       logger,
		tags:                         options.Outbounds,
		defaultTag:                   options.Default,
		outbounds:                    make(map[string]adapter.Outbound),
		history:                      service.PtrFromContext[urltest.HistoryStorage](ctx),
		interruptGroup:               interrupt.NewGroup(),
		interruptExternalConnections: options.InterruptExistConnections,
		pause:                        service.FromContext[pause.Manager](ctx),
	}
	if options.HealthCheck != nil && options.HealthCheck.Enabled {
		outbound.healthEnabled = true
		outbound.healthURL = options.HealthCheck.URL
		if outbound.healthURL != "" {
			parsedURL, err := url.Parse(outbound.healthURL)
			if err != nil || (parsedURL.Scheme != "http" && parsedURL.Scheme != "https") || parsedURL.Hostname() == "" {
				return nil, E.New("invalid selector health check url: ", outbound.healthURL)
			}
			if portStr := parsedURL.Port(); portStr != "" {
				port, portErr := strconv.Atoi(portStr)
				if portErr != nil || port < 1 || port > 65535 {
					return nil, E.New("invalid selector health check url port: ", outbound.healthURL)
				}
			}
		}
		outbound.healthInterval = time.Duration(options.HealthCheck.Interval)
		outbound.healthTimeout = time.Duration(options.HealthCheck.Timeout)
		if outbound.healthInterval == 0 {
			outbound.healthInterval = C.DefaultURLTestInterval
		}
		if outbound.healthTimeout == 0 {
			outbound.healthTimeout = C.TCPTimeout
		}
		if outbound.healthInterval < 0 || outbound.healthTimeout < 0 {
			return nil, E.New("selector health durations must be positive")
		}
		if outbound.healthTimeout > time.Duration(math.MaxUint16)*time.Millisecond {
			return nil, E.New("selector health timeout must not exceed ", time.Duration(math.MaxUint16)*time.Millisecond)
		}
		if outbound.history == nil {
			return nil, E.New("missing URL test history storage")
		}
	}
	if len(outbound.tags) == 0 {
		return nil, E.New("missing tags")
	}
	for i, tag := range outbound.tags {
		if slices.Contains(outbound.tags[:i], tag) {
			return nil, E.New("duplicate tag: ", tag)
		}
	}
	return outbound, nil
}

func (s *Selector) Network() []string {
	selected := s.selected.Load()
	if selected == nil {
		return []string{N.NetworkTCP, N.NetworkUDP}
	}
	return selected.Network()
}

func (s *Selector) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	switch stage {
	case adapter.StartStateStart:
		for i, tag := range s.tags {
			detour, loaded := s.outbound.Outbound(tag)
			if !loaded {
				return E.New("outbound ", i, " not found: ", tag)
			}
			s.outbounds[tag] = detour
		}
		s.bound = true
		if err := s.restoreSelected(); err != nil {
			return err
		}
	case adapter.StartStateStarted:
		s.startHealthCheck(scope)
	}
	return nil
}

func (s *Selector) startHealthCheck(scope *adapter.Scope) {
	if !s.healthEnabled || !s.bound {
		return
	}
	s.healthAccess.Lock()
	if s.closed || s.healthStarted.Load() {
		s.healthAccess.Unlock()
		return
	}
	healthCtx, healthCancel := context.WithCancel(scope.Context())
	s.healthCtx = healthCtx
	s.healthCancel = healthCancel
	s.healthStarted.Store(true)
	s.healthAccess.Unlock()
	scope.Add(s.Close)
	go s.healthLoop(healthCtx)
}

func (s *Selector) restoreSelected() error {
	if s.Tag() != "" {
		cacheFile := service.FromContext[adapter.CacheFile](s.ctx)
		if cacheFile != nil {
			selected := cacheFile.LoadSelected(s.Tag())
			if selected != "" {
				detour, loaded := s.outbounds[selected]
				if loaded {
					s.selected.Store(detour)
					return nil
				}
			}
		}
	}

	if s.defaultTag != "" {
		detour, loaded := s.outbounds[s.defaultTag]
		if !loaded {
			return E.New("default outbound not found: ", s.defaultTag)
		}
		s.selected.Store(detour)
		return nil
	}

	s.selected.Store(s.outbounds[s.tags[0]])
	return nil
}

func (s *Selector) Close() error {
	s.healthAccess.Lock()
	s.closed = true
	s.healthStarted.Store(false)
	cancel := s.healthCancel
	s.healthCancel = nil
	s.healthAccess.Unlock()
	if cancel != nil {
		cancel()
	}
	return nil
}

func (s *Selector) InterfaceUpdated(ctx context.Context) {
	if !s.healthStarted.Load() {
		return
	}
	if s.pause != nil && (s.pause.IsDevicePaused() || s.pause.IsNetworkPaused()) {
		return
	}
	s.healthAccess.Lock()
	healthCtx, closed := s.healthCtx, s.closed
	s.healthAccess.Unlock()
	if closed || healthCtx == nil {
		return
	}
	go func() {
		if ctx != nil && ctx.Err() != nil {
			return
		}
		s.checkOutbounds(healthCtx, true)
	}()
}

func (s *Selector) healthLoop(ctx context.Context) {
	if s.pause == nil || (!s.pause.IsDevicePaused() && !s.pause.IsNetworkPaused()) {
		s.checkOutbounds(ctx, false)
	}
	ticker := time.NewTicker(s.healthInterval)
	defer ticker.Stop()
	if s.pause != nil {
		pauseCallback := pause.RegisterTicker(s.pause, ticker, s.healthInterval, nil)
		defer s.pause.UnregisterCallback(pauseCallback)
	}
	for {
		select {
		case <-ticker.C:
			s.checkOutbounds(ctx, false)
		case <-ctx.Done():
			return
		}
	}
}

func (s *Selector) collectHealthTargets() []adapter.Outbound {
	var targets []adapter.Outbound
	visited := make(map[string]bool)
	var collect func(tags []string)
	collect = func(tags []string) {
		for _, tag := range tags {
			if visited[tag] {
				continue
			}
			visited[tag] = true
			detour, loaded := s.outbounds[tag]
			if !loaded && s.outbound != nil {
				detour, loaded = s.outbound.Outbound(tag)
			}
			if !loaded || detour == nil {
				continue
			}
			if _, isURLTest := detour.(*URLTest); isURLTest {
				// URLTest groups manage their own health checks and auto-selection.
				continue
			}
			if nestedGroup, isGroup := detour.(adapter.OutboundGroup); isGroup {
				collect(nestedGroup.All())
				continue
			}
			if detour.Type() == C.TypeBlock || detour.Type() == C.TypeDNS {
				continue
			}
			if !slices.Contains(detour.Network(), N.NetworkTCP) {
				continue
			}
			targets = append(targets, detour)
		}
	}
	collect(s.tags)
	return targets
}

func (s *Selector) commitHealthResult(roundCtx context.Context, tag string, delay uint16, testErr error) {
	s.healthAccess.Lock()
	defer s.healthAccess.Unlock()
	if s.closed || roundCtx.Err() != nil {
		return
	}
	if testErr != nil {
		s.logger.Debug("outbound ", tag, " unavailable: ", testErr)
		s.history.DeleteURLTestHistoryForURL(tag, s.healthURL, true)
		return
	}
	s.logger.Debug("outbound ", tag, " available: ", delay, "ms")
	s.history.StoreURLTestHistoryForURL(tag, s.healthURL, &adapter.URLTestHistory{
		Time:  time.Now(),
		Delay: delay,
	}, true)
}

func (s *Selector) checkOutbounds(ctx context.Context, force bool) {
	if ctx.Err() != nil {
		return
	}
	s.checkMu.Lock()
	if s.checking {
		if force {
			s.pendingForce = true
			if s.checkCancel != nil {
				s.checkCancel()
			}
		}
		s.checkMu.Unlock()
		return
	}
	s.checking = true
	s.checkMu.Unlock()

	for {
		roundCtx, roundCancel := context.WithCancel(ctx)
		s.checkMu.Lock()
		s.checkCancel = roundCancel
		s.checkMu.Unlock()

		s.runHealthRound(roundCtx, force)
		roundCancel()

		s.checkMu.Lock()
		s.checkCancel = nil
		if s.pendingForce && ctx.Err() == nil {
			s.pendingForce = false
			force = true
			s.checkMu.Unlock()
			continue
		}
		s.checking = false
		s.checkMu.Unlock()
		return
	}
}

func (s *Selector) runHealthRound(roundCtx context.Context, force bool) {
	if roundCtx.Err() != nil {
		return
	}
	targets := s.collectHealthTargets()
	if len(targets) == 0 {
		return
	}
	b, _ := batch.New(roundCtx, batch.WithConcurrencyNum[any](10))
	freshWindow := s.healthInterval / 2
	for _, detour := range targets {
		tag := detour.Tag()
		if !force {
			if history := s.history.LoadURLTestHistoryForURL(tag, s.healthURL); history != nil && time.Since(history.Time) < freshWindow {
				continue
			}
		}
		b.Go(tag, func() (any, error) {
			checkCtx, cancel := context.WithTimeout(roundCtx, s.healthTimeout)
			defer cancel()
			delay, testErr := urltest.URLTest(checkCtx, s.healthURL, detour)
			s.commitHealthResult(roundCtx, tag, delay, testErr)
			return nil, nil
		})
	}
	b.Wait()
}

func (s *Selector) All() []string {
	return s.tags
}

func (s *Selector) Selected(network string) adapter.Outbound {
	return s.selected.Load()
}

func (s *Selector) AttachConnection(closer io.Closer) func() {
	return s.interruptGroup.Add(closer, true)
}

func (s *Selector) References() []string {
	selected := s.selected.Load()
	if selected == nil {
		return s.tags[:1]
	}
	return []string{selected.Tag()}
}

func (s *Selector) SelectOutbound(tag string) bool {
	detour, loaded := s.outbounds[tag]
	if !loaded {
		return false
	}
	if s.selected.Swap(detour) == detour {
		return true
	}
	if s.Tag() != "" {
		cacheFile := service.FromContext[adapter.CacheFile](s.ctx)
		if cacheFile != nil {
			err := cacheFile.StoreSelected(s.Tag(), tag)
			if err != nil {
				s.logger.Error("store selected: ", err)
			}
		}
	}
	s.interruptGroup.Interrupt(s.interruptExternalConnections)
	if s.history != nil {
		s.history.NotifyUpdated()
	}
	return true
}

func (s *Selector) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	conn, err := s.selected.Load().DialContext(ctx, network, destination)
	if err != nil {
		return nil, err
	}
	return s.interruptGroup.NewConn(conn, interrupt.IsExternalConnectionFromContext(ctx)), nil
}

func (s *Selector) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	conn, err := s.selected.Load().ListenPacket(ctx, destination)
	if err != nil {
		return nil, err
	}
	return s.interruptGroup.NewPacketConn(conn, interrupt.IsExternalConnectionFromContext(ctx)), nil
}

func RealTag(detour adapter.Outbound, network string) string {
	for {
		group, isGroup := detour.(adapter.OutboundGroup)
		if !isGroup {
			return detour.Tag()
		}
		detour = group.Selected(network)
		if detour == nil {
			return ""
		}
	}
}
