package urltest

import (
	"context"
	"crypto/tls"
	"math"
	"net"
	"net/http"
	"net/url"
	"sync"
	"time"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-mux"
	"github.com/sagernet/sing-snell"
	"github.com/sagernet/sing/common"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/ntp"
	"github.com/sagernet/sing/common/observable"
)

const DefaultURLTestLink = "https://www.gstatic.com/generate_204"

// NormalizeLink returns the canonical URL used as the history scope key.
func NormalizeLink(link string) string {
	if link == "" {
		return DefaultURLTestLink
	}
	return link
}

type historyKey struct {
	tag  string
	link string
}

type HistoryStorage struct {
	access        sync.RWMutex
	delayHistory  map[string]*adapter.URLTestHistory
	delaySource   map[string]string
	scopedHistory map[historyKey]*adapter.URLTestHistory
	updateHooks   []*observable.Subscriber[struct{}]
}

func NewHistoryStorage() *HistoryStorage {
	return &HistoryStorage{
		delayHistory:  make(map[string]*adapter.URLTestHistory),
		delaySource:   make(map[string]string),
		scopedHistory: make(map[historyKey]*adapter.URLTestHistory),
	}
}

func (s *HistoryStorage) AddUpdateHook(hook *observable.Subscriber[struct{}]) {
	s.access.Lock()
	defer s.access.Unlock()
	s.updateHooks = append(s.updateHooks, hook)
}

func (s *HistoryStorage) NotifyUpdated() {
	s.access.RLock()
	defer s.access.RUnlock()
	s.notifyUpdated()
}

func (s *HistoryStorage) LoadURLTestHistory(tag string) *adapter.URLTestHistory {
	if s == nil {
		return nil
	}
	s.access.RLock()
	defer s.access.RUnlock()
	return s.delayHistory[tag]
}

func (s *HistoryStorage) DeleteURLTestHistory(tag string) {
	s.access.Lock()
	delete(s.delayHistory, tag)
	delete(s.delaySource, tag)
	s.notifyUpdated()
	s.access.Unlock()
}

func (s *HistoryStorage) StoreURLTestHistory(tag string, history *adapter.URLTestHistory) {
	s.access.Lock()
	s.delayHistory[tag] = history
	s.delaySource[tag] = ""
	s.notifyUpdated()
	s.access.Unlock()
}

// LoadURLTestHistoryForURL returns the history recorded for (tag, link),
// falling back to an unscoped global entry written directly via StoreURLTestHistory.
func (s *HistoryStorage) LoadURLTestHistoryForURL(tag, link string) *adapter.URLTestHistory {
	if s == nil {
		return nil
	}
	norm := NormalizeLink(link)
	s.access.RLock()
	defer s.access.RUnlock()
	if h := s.scopedHistory[historyKey{tag: tag, link: norm}]; h != nil {
		return h
	}
	if src := s.delaySource[tag]; src == "" || src == norm {
		return s.delayHistory[tag]
	}
	return nil
}

// StoreURLTestHistoryForURL records history under (tag, link). When updateGlobal
// is true, it also updates the global tag entry used by Clash API unless another
// URL already owns that entry and this probe is non-default.
func (s *HistoryStorage) StoreURLTestHistoryForURL(tag, link string, history *adapter.URLTestHistory, updateGlobal bool) {
	norm := NormalizeLink(link)
	s.access.Lock()
	if s.scopedHistory == nil {
		s.scopedHistory = make(map[historyKey]*adapter.URLTestHistory)
	}
	if s.delaySource == nil {
		s.delaySource = make(map[string]string)
	}
	s.scopedHistory[historyKey{tag: tag, link: norm}] = history
	if updateGlobal {
		existing := s.delayHistory[tag]
		src := s.delaySource[tag]
		if existing == nil || src == "" || src == norm || norm == DefaultURLTestLink {
			s.delayHistory[tag] = history
			s.delaySource[tag] = norm
			s.notifyUpdated()
		}
	}
	s.access.Unlock()
}

// DeleteURLTestHistoryForURL removes the scoped history for (tag, link), and
// only clears the global tag entry if it was written by the same link (or unscoped).
func (s *HistoryStorage) DeleteURLTestHistoryForURL(tag, link string, updateGlobal bool) {
	norm := NormalizeLink(link)
	s.access.Lock()
	delete(s.scopedHistory, historyKey{tag: tag, link: norm})
	if updateGlobal {
		if src := s.delaySource[tag]; src == "" || src == norm {
			delete(s.delayHistory, tag)
			delete(s.delaySource, tag)
			s.notifyUpdated()
		}
	}
	s.access.Unlock()
}

func (s *HistoryStorage) notifyUpdated() {
	for _, updateHook := range s.updateHooks {
		updateHook.Emit(struct{}{})
	}
}

func (s *HistoryStorage) Close() error {
	s.access.Lock()
	defer s.access.Unlock()
	s.updateHooks = nil
	return nil
}

func URLTest(ctx context.Context, link string, detour N.Dialer) (uint16, error) {
	multiplexOutbound, isMultiplexOutbound := common.Cast[adapter.OutboundWithMultiplex](detour)
	if isMultiplexOutbound && multiplexOutbound.MultiplexEnabled() {
		warmContext := adapter.ContextWithKeepSession(ctx)
		warmContext = mux.ContextWithKeepSession(warmContext)
		warmContext = contextWithQUICKeepSession(warmContext)
		warmContext = snell.ContextWithKeepSession(warmContext)
		_, err := urlTest(warmContext, link, detour)
		if err != nil {
			return 0, err
		}
	}
	return urlTest(ctx, link, detour)
}

func urlTest(ctx context.Context, link string, detour N.Dialer) (t uint16, err error) {
	if link == "" {
		link = "https://www.gstatic.com/generate_204"
	}
	linkURL, err := url.Parse(link)
	if err != nil {
		return
	}
	hostname := linkURL.Hostname()
	port := linkURL.Port()
	if port == "" {
		switch linkURL.Scheme {
		case "http":
			port = "80"
		case "https":
			port = "443"
		}
	}

	start := time.Now()
	instance, err := detour.DialContext(ctx, "tcp", M.ParseSocksaddrHostPortStr(hostname, port))
	if err != nil {
		return
	}
	defer instance.Close()
	if N.NeedHandshakeForWrite(instance) {
		start = time.Now()
	}
	req, err := http.NewRequest(http.MethodHead, link, nil)
	if err != nil {
		return
	}
	var clientTimeout time.Duration
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		clientTimeout = C.TCPTimeout
	}
	client := http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				return instance, nil
			},
			TLSClientConfig: &tls.Config{
				Time:    ntp.TimeFuncFromContext(ctx),
				RootCAs: adapter.RootPoolFromContext(ctx),
			},
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
		Timeout: clientTimeout,
	}
	defer client.CloseIdleConnections()
	resp, err := client.Do(req.WithContext(ctx))
	if err != nil {
		return
	}
	resp.Body.Close()
	elapsed := time.Since(start) / time.Millisecond
	if elapsed > math.MaxUint16 {
		return 0, context.DeadlineExceeded
	}
	t = uint16(elapsed)
	return
}
