//go:build linux && (with_kcp_over_tcp || with_udpx)

// Adapted from filefox/kcp-over-tcp v1.0.0 (AGPL-3.0), 2026-12-16. Local imports and build constraints.
package faketcp

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/protocol/internal/crypto"
	"github.com/sagernet/sing-box/protocol/internal/packet"
	"github.com/sagernet/sing-box/protocol/internal/rawlink"
	"github.com/sagernet/sing-box/protocol/internal/socks5"
)

type ServerConfig struct {
	Env            rawlink.NetEnv
	ListenPort     uint16
	DualStack      bool
	PSK            []byte
	Cipher         string
	TLS            crypto.TLSOptions
	VerifyChecksum bool
	PendingLimit   int
	PendingTimeout time.Duration
	SessionTimeout time.Duration
	Hooks          Hooks
	// Optional deterministic ISN for testing 32-bit sequence wrap-around.
	InitialSeq *uint32
}

const (
	maxPendingTLSClientHello = 4096
	maxPendingTLSOOO         = 4
)

type pendingEntry struct {
	mu            sync.Mutex
	srcMAC        [6]byte
	tpl           packet.HeaderTemplate
	peerOffer     packet.TCPOffer
	isnC          uint32
	isnS          uint32
	createdAt     time.Time
	chStarted     bool
	chExpectedLen int
	chRcvNxt      uint32
	chBuf         []byte
	chOOO         map[uint32][]byte
	// rstSent guards the one-shot RST emitted when data arrives for a peer the
	// server no longer has an active session for. Guarded by ServerConn.mu.
	rstSent bool
}

type activePeer struct {
	mu               sync.Mutex
	key              PeerKey
	addr             net.Addr // pre-boxed net.Addr to avoid RX heap allocs
	srcMAC           [6]byte
	tpl              packet.HeaderTemplate
	cipher           *crypto.SessionCipher
	isnC             uint32
	sndNxt           uint32
	rcvNxt           uint32
	authSeq          uint32
	cachedServerAuth []byte
	lastSeen         atomic.Int64
	ipID             atomic.Uint32
	winTrack         tcpWindowTracker
}

type ServerConn struct {
	cfg       ServerConfig
	link      rawlink.RawLink
	localAddr *PeerAddr
	pool      *packet.FramePool

	mu      sync.RWMutex
	pending map[PeerKey]*pendingEntry
	active  map[PeerKey]*activePeer

	rxCh       chan rxItem
	readDL     *deadlineSignal
	waiters    readerPledges
	nextPledge atomic.Uint64
	closeMu    sync.Mutex
	closed     bool
	doneCh     chan struct{}
}

func ListenServer(link rawlink.RawLink, cfg ServerConfig) (*ServerConn, error) {
	if cfg.Env.LocalIP.IsValid() {
		cfg.Env.LocalIP = cfg.Env.LocalIP.Unmap()
	}
	if cfg.Cipher == "" {
		cfg.Cipher = "aes-256-gcm"
	}
	if cfg.PendingLimit <= 0 {
		cfg.PendingLimit = 4096
	}
	if cfg.PendingTimeout <= 0 {
		cfg.PendingTimeout = 5 * time.Second
	}
	if cfg.SessionTimeout <= 0 {
		cfg.SessionTimeout = 90 * time.Second
	}
	if cfg.TLS.Enabled && cfg.TLS.Flights == nil {
		cfg.TLS.Flights = crypto.NewTLSFlightStore()
	}

	s := &ServerConn{
		cfg:       cfg,
		link:      link,
		localAddr: NewPeerAddr(cfg.Env.LocalIP, cfg.ListenPort),
		pool:      packet.NewFramePool(),
		pending:   make(map[PeerKey]*pendingEntry),
		active:    make(map[PeerKey]*activePeer),
		rxCh:      make(chan rxItem, 4096),
		readDL:    newDeadlineSignal(),
		doneCh:    make(chan struct{}),
	}
	go s.readLoop()
	go s.gcLoop()
	return s, nil
}

func (s *ServerConn) PendingCount() int {
	s.mu.RLock()
	n := len(s.pending)
	s.mu.RUnlock()
	return n
}

func (s *ServerConn) ActiveCount() int {
	s.mu.RLock()
	n := len(s.active)
	s.mu.RUnlock()
	return n
}

// SetTLSFlights atomically updates the sampled real-site TLS 1.3 ServerHello flight
// shapes used when answering authenticated TLS-camouflaged clients.
func (s *ServerConn) SetTLSFlights(profiles []crypto.TLSFlightProfile) {
	if s.cfg.TLS.Flights != nil {
		s.cfg.TLS.Flights.Set(profiles)
	}
}

// TLSFlightCount returns the number of active sampled ServerHello flight profiles.
func (s *ServerConn) TLSFlightCount() int {
	if s.cfg.TLS.Flights == nil {
		return 0
	}
	return s.cfg.TLS.Flights.Count()
}

func (s *ServerConn) PeerMAC(key PeerKey) ([6]byte, bool) {
	s.mu.RLock()
	p, ok := s.active[key]
	s.mu.RUnlock()
	if !ok {
		return [6]byte{}, false
	}
	return p.srcMAC, true
}

func (s *ServerConn) readLoop() {
	var parsed packet.ParsedFrame
	for {
		raw, err := s.link.ZeroCopyReadPacketData()
		if err != nil {
			_ = s.Close()
			return
		}
		if err := packet.ParseFrame(raw, s.cfg.VerifyChecksum, &parsed); err != nil {
			continue
		}
		if parsed.DstPort != s.cfg.ListenPort {
			continue
		}
		if !s.cfg.DualStack && s.cfg.Env.LocalIP.IsValid() && !s.cfg.Env.LocalIP.IsUnspecified() && parsed.DstIP != s.cfg.Env.LocalIP {
			continue
		}
		s.handleFrame(&parsed)
	}
}

func (s *ServerConn) handleFrame(pkt *packet.ParsedFrame) {
	key := PeerKey{IP: pkt.SrcIP, Port: pkt.SrcPort}
	now := time.Now()

	// 1. SYN (without ACK): register in bounded Pending Table and reply SYN-ACK.
	if (pkt.Flags&packet.FlagSYN) != 0 && (pkt.Flags&packet.FlagACK) == 0 {
		s.handleSYN(key, pkt, now)
		return
	}

	// Ignore RST/FIN on server without emitting anything.
	if (pkt.Flags & packet.FlagRST) != 0 {
		return
	}

	if len(pkt.Payload) == 0 {
		// Pure ACK carries no authenticated payload; do not refresh lastSeen.
		return
	}

	if s.cfg.TLS.Enabled {
		s.mu.RLock()
		ap := s.active[key]
		pe := s.pending[key]
		s.mu.RUnlock()

		if ap != nil {
			if pkt.Payload[0] == crypto.TLSRecordHandshake {
				s.handleClientAuth(key, pkt, now)
				return
			}
			// Ignore late retransmitted ClientHello continuation segments after promotion.
			ap.mu.Lock()
			hasCached := len(ap.cachedServerAuth) > 0
			rcvNxt := ap.rcvNxt
			ap.mu.Unlock()
			if hasCached && !SeqAfter(pkt.Seq+uint32(len(pkt.Payload)), rcvNxt) {
				return
			}
			switch pkt.Payload[0] {
			case crypto.TLSRecordAppData:
				s.handleData(key, pkt, now)
			case crypto.TLSRecordChangeCipherSpec:
				// Unauthenticated TLS camouflage record; do not refresh lastSeen.
			default:
				if s.cfg.Hooks.OnAuthDrop != nil {
					s.cfg.Hooks.OnAuthDrop()
				}
			}
			return
		}

		if pe != nil && pe.acceptsClientHelloSegment(pkt.Seq, pkt.Payload) {
			s.handleClientAuth(key, pkt, now)
			return
		}
		switch pkt.Payload[0] {
		case crypto.TLSRecordHandshake:
			s.handleClientAuth(key, pkt, now)
		case crypto.TLSRecordAppData:
			s.handleData(key, pkt, now)
		case crypto.TLSRecordChangeCipherSpec:
			// Unauthenticated TLS camouflage record; do not refresh lastSeen.
		default:
			if s.cfg.Hooks.OnAuthDrop != nil {
				s.cfg.Hooks.OnAuthDrop()
			}
		}
		return
	}

	switch pkt.Payload[0] {
	case crypto.FrameClientAuth:
		s.handleClientAuth(key, pkt, now)
	case crypto.FrameData:
		s.handleData(key, pkt, now)
	default:
		if s.cfg.Hooks.OnAuthDrop != nil {
			s.cfg.Hooks.OnAuthDrop()
		}
	}
}

func (s *ServerConn) handleSYN(key PeerKey, pkt *packet.ParsedFrame, now time.Time) {
	s.mu.Lock()
	if ap := s.active[key]; ap != nil && ap.isnC == pkt.Seq {
		// Late duplicate SYN for an already-promoted flow on high-RTT paths:
		// ignore instead of recreating a stale pending entry with a new ISN.
		s.mu.Unlock()
		return
	}
	pe, exists := s.pending[key]
	if !exists {
		if len(s.pending) >= s.cfg.PendingLimit {
			// Evict expired pending entries first.
			for k, v := range s.pending {
				if now.Sub(v.createdAt) >= s.cfg.PendingTimeout {
					delete(s.pending, k)
				}
			}
			if len(s.pending) >= s.cfg.PendingLimit {
				s.mu.Unlock()
				if s.cfg.Hooks.OnAuthDrop != nil {
					s.cfg.Hooks.OnAuthDrop()
				}
				return
			}
		}
		isnS := cryptoRandUint32()
		if s.cfg.InitialSeq != nil {
			isnS = *s.cfg.InitialSeq
		}
		dstIP := pkt.DstIP
		if !s.cfg.DualStack && s.cfg.Env.LocalIP.IsValid() && !s.cfg.Env.LocalIP.IsUnspecified() {
			dstIP = s.cfg.Env.LocalIP
		}
		pe = &pendingEntry{
			srcMAC: pkt.SrcMAC,
			tpl: packet.NewHeaderTemplate(
				net.HardwareAddr(s.cfg.Env.LocalMAC[:]),
				net.HardwareAddr(pkt.SrcMAC[:]),
				dstIP,
				pkt.SrcIP,
				s.cfg.ListenPort,
				pkt.SrcPort,
			),
			peerOffer: packet.ParseTCPOptions(pkt.Options),
			isnC:      pkt.Seq,
			isnS:      isnS,
			createdAt: now,
		}
		pe.tpl.SetTTL(serverProfileLinux.ttl)
		s.pending[key] = pe
	} else {
		pe.isnC = pkt.Seq
		pe.srcMAC = pkt.SrcMAC
		pe.peerOffer = packet.ParseTCPOptions(pkt.Options)
		pe.createdAt = now
	}
	tpl := pe.tpl
	peerOffer := pe.peerOffer
	isnS := pe.isnS
	ackNum := pe.isnC + 1
	s.mu.Unlock()

	buf := s.pool.Get()
	var optBuf [12]byte
	synOpts := buildServerSYNACKOptions(optBuf[:], peerOffer, tpl.IsIPv6())
	synWin := serverProfileLinux.synWindow(tpl.IsIPv6())
	// Authentic Linux server SYN-ACKs emit IPv4 Identification = 0 (DF=1).
	n := tpl.BuildSYNACKWithOpts(buf[:], isnS, ackNum, synWin, synOpts, 0)
	_ = s.link.WritePacketData(buf[:n])
	s.pool.Put(buf)
}

func (s *ServerConn) handleClientAuth(key PeerKey, pkt *packet.ParsedFrame, now time.Time) {
	// Idempotent re-reply if client already promoted but missed ServerAuth.
	s.mu.RLock()
	ap := s.active[key]
	s.mu.RUnlock()
	if ap != nil {
		ap.mu.Lock()
		cached := ap.cachedServerAuth
		authSeq := ap.authSeq
		rcvNxt := ap.rcvNxt
		ap.mu.Unlock()
		if len(cached) > 0 {
			ap.lastSeen.Store(now.UnixNano())
			s.sendAuthFlight(ap, cached, authSeq, rcvNxt)
		} else if s.cfg.Hooks.OnAuthDrop != nil {
			s.cfg.Hooks.OnAuthDrop()
		}
		return
	}

	s.mu.RLock()
	pe := s.pending[key]
	s.mu.RUnlock()
	if pe == nil || now.Sub(pe.createdAt) >= s.cfg.PendingTimeout {
		if s.cfg.Hooks.OnAuthDrop != nil {
			s.cfg.Hooks.OnAuthDrop()
		}
		return
	}

	var serverAuth []byte
	var sessCipher *crypto.SessionCipher
	var err error
	authPayload := pkt.Payload
	authStartSeq := pkt.Seq
	if s.cfg.TLS.Enabled {
		// Reassemble multi-segment / out-of-order TLS ClientHello (e.g. Chrome 155 ~1955B).
		var needMore bool
		var ackNum uint32
		authPayload, authStartSeq, needMore, ackNum = pe.ingestTLSClientHello(pkt.Seq, pkt.Payload)
		if needMore {
			// Immediately ACK contiguous received bytes like real Linux TCP.
			buf := s.pool.Get()
			win := serverProfileLinux.initWindow(pe.tpl.IsIPv6()) >> serverProfileLinux.wscale
			n := pe.tpl.BuildACKWithWindow(buf[:], pe.isnS+1, ackNum, uint16(win), uint16(cryptoRandUint32()&0xFFFF))
			_ = s.link.WritePacketData(buf[:n])
			s.pool.Put(buf)
			return
		}
		serverAuth, sessCipher, err = crypto.ServerHandleTLSClientHello(s.cfg.PSK, pe.isnC, pe.isnS, authPayload, s.cfg.Cipher, s.cfg.TLS)
	} else {
		serverAuth, sessCipher, err = crypto.ServerHandleClientAuth(s.cfg.PSK, pe.isnC, pe.isnS, pkt.Payload, s.cfg.Cipher)
	}
	if err != nil {
		if s.cfg.Hooks.OnAuthDrop != nil {
			s.cfg.Hooks.OnAuthDrop()
		}
		return
	}

	rcvNxt := pe.isnC + 1
	endSeq := authStartSeq + uint32(len(authPayload))
	if SeqAfter(endSeq, rcvNxt) {
		rcvNxt = endSeq
	}
	authSeq := pe.isnS + 1
	peer := &activePeer{
		key:              key,
		addr:             NewPeerAddr(pkt.SrcIP, pkt.SrcPort),
		srcMAC:           pe.srcMAC,
		tpl:              pe.tpl,
		cipher:           sessCipher,
		isnC:             pe.isnC,
		sndNxt:           authSeq + uint32(len(serverAuth)),
		rcvNxt:           rcvNxt,
		authSeq:          authSeq,
		cachedServerAuth: serverAuth,
	}
	peer.lastSeen.Store(now.UnixNano())
	peer.winTrack.init(serverProfileLinux.initWindow(pe.tpl.IsIPv6()), serverProfileLinux.maxWin, serverProfileLinux.wscale)
	peer.winTrack.setNegotiatedScale(serverProfileLinux.wscale, pe.peerOffer.Scale)
	peer.winTrack.onRecv(uint32(len(authPayload)))

	s.mu.Lock()
	delete(s.pending, key)
	s.active[key] = peer
	s.mu.Unlock()

	s.sendAuthFlight(peer, serverAuth, authSeq, rcvNxt)
}

func isTLSClientHelloStart(payload []byte) (int, bool) {
	if len(payload) < 5 || payload[0] != crypto.TLSRecordHandshake {
		return 0, false
	}
	ver := binary.BigEndian.Uint16(payload[1:3])
	if ver != crypto.TLSVersion10 && ver != crypto.TLSVersion12 {
		return 0, false
	}
	recLen := int(binary.BigEndian.Uint16(payload[3:5]))
	total := 5 + recLen
	if recLen < 4 || total > maxPendingTLSClientHello {
		return 0, false
	}
	return total, true
}

func (pe *pendingEntry) acceptsClientHelloSegment(seq uint32, payload []byte) bool {
	pe.mu.Lock()
	defer pe.mu.Unlock()
	if pe.chStarted {
		return true
	}
	isnStart := pe.isnC + 1
	if seq == isnStart && len(payload) > 0 && payload[0] == crypto.TLSRecordHandshake {
		return true
	}
	// Out-of-order continuation segment arriving before segment 1 of ClientHello.
	if SeqAfter(seq, isnStart) {
		rel := uint32(seq - isnStart)
		if int(rel)+len(payload) <= maxPendingTLSClientHello {
			return true
		}
	}
	return false
}

// ingestTLSClientHello reassembles multi-segment and out-of-order TLS ClientHello
// records (such as Chrome 155 ~1955B with X25519MLKEM768) while keeping single-segment
// handshakes on a zero-allocation fast path.
func (pe *pendingEntry) ingestTLSClientHello(seq uint32, payload []byte) (out []byte, startSeq uint32, needMore bool, ackNum uint32) {
	pe.mu.Lock()
	defer pe.mu.Unlock()

	isnStart := pe.isnC + 1
	if !pe.chStarted {
		if seq == isnStart {
			total, ok := isTLSClientHelloStart(payload)
			if !ok {
				pe.chOOO = nil
				return payload, seq, false, 0
			}
			if len(payload) >= total {
				return payload, seq, false, 0
			}
			pe.chStarted = true
			pe.chExpectedLen = total
			pe.chRcvNxt = isnStart
			pe.chBuf = make([]byte, 0, total)
		} else if len(payload) > 0 && SeqAfter(seq, isnStart) {
			rel := uint32(seq - isnStart)
			if int(rel)+len(payload) <= maxPendingTLSClientHello && len(pe.chOOO) < maxPendingTLSOOO {
				if pe.chOOO == nil {
					pe.chOOO = make(map[uint32][]byte, 2)
				}
				if prev, exists := pe.chOOO[seq]; !exists || len(payload) > len(prev) {
					pe.chOOO[seq] = append([]byte(nil), payload...)
				}
				return nil, isnStart, true, isnStart
			}
			return payload, seq, false, 0
		} else {
			return payload, seq, false, 0
		}
	}

	if len(payload) > 0 {
		endSeq := seq + uint32(len(payload))
		if !SeqAfter(seq, pe.chRcvNxt) {
			if SeqAfter(endSeq, pe.chRcvNxt) {
				skip := int(pe.chRcvNxt - seq)
				need := pe.chExpectedLen - len(pe.chBuf)
				chunk := payload[skip:]
				if len(chunk) > need {
					chunk = chunk[:need]
				}
				pe.chBuf = append(pe.chBuf, chunk...)
				pe.chRcvNxt += uint32(len(chunk))
			}
		} else if len(pe.chOOO) < maxPendingTLSOOO {
			rel := uint32(seq - isnStart)
			if int(rel)+len(payload) <= maxPendingTLSClientHello {
				if pe.chOOO == nil {
					pe.chOOO = make(map[uint32][]byte, 2)
				}
				if prev, exists := pe.chOOO[seq]; !exists || len(payload) > len(prev) {
					pe.chOOO[seq] = append([]byte(nil), payload...)
				}
			}
		}
	}

	for len(pe.chOOO) > 0 && len(pe.chBuf) < pe.chExpectedLen {
		progressed := false
		for oSeq, oData := range pe.chOOO {
			oEnd := oSeq + uint32(len(oData))
			if !SeqAfter(oSeq, pe.chRcvNxt) {
				delete(pe.chOOO, oSeq)
				if SeqAfter(oEnd, pe.chRcvNxt) {
					skip := int(pe.chRcvNxt - oSeq)
					need := pe.chExpectedLen - len(pe.chBuf)
					chunk := oData[skip:]
					if len(chunk) > need {
						chunk = chunk[:need]
					}
					pe.chBuf = append(pe.chBuf, chunk...)
					pe.chRcvNxt += uint32(len(chunk))
					progressed = true
				}
			}
		}
		if !progressed {
			break
		}
	}

	if len(pe.chBuf) >= pe.chExpectedLen {
		full := pe.chBuf[:pe.chExpectedLen]
		pe.chBuf = nil
		pe.chOOO = nil
		pe.chStarted = false
		return full, isnStart, false, 0
	}
	return nil, isnStart, true, pe.chRcvNxt
}

// sendRST emits a bare RST|ACK for peer using its current sequence state so
// middleboxes and the remote stack tear the flow down instead of leaving it
// half-open. It is safe to call with a peer no longer in the active table.
func (s *ServerConn) sendRST(peer *activePeer) {
	if peer == nil {
		return
	}
	peer.mu.Lock()
	seq := peer.sndNxt
	ack := peer.rcvNxt
	peer.mu.Unlock()

	buf := s.pool.Get()
	n := peer.tpl.BuildRST(buf[:], seq, ack, uint16(peer.ipID.Add(1)))
	_ = s.link.WritePacketData(buf[:n])
	s.pool.Put(buf)
}

func (s *ServerConn) sendAuthFlight(peer *activePeer, payload []byte, seq, ack uint32) {
	segs := crypto.SplitTLSRecordsForTCP(payload, 1360)
	curSeq := seq
	hdrLen := peer.tpl.HeaderLen()
	for i, seg := range segs {
		buf := s.pool.Get()
		copy(buf[hdrLen:], seg)
		flags := packet.FlagACK
		if i == len(segs)-1 {
			flags = packet.FlagPSH | packet.FlagACK
		}
		win := peer.winTrack.advertise(len(s.rxCh), cap(s.rxCh), curSeq)
		n, err := peer.tpl.BuildDataFrameWithOpts(buf[:], len(seg), curSeq, ack, flags, win, uint16(peer.ipID.Add(1)))
		if err == nil {
			_ = s.link.WritePacketData(buf[:n])
		}
		s.pool.Put(buf)
		curSeq += uint32(len(seg))
	}
}

func (s *ServerConn) handleData(key PeerKey, pkt *packet.ParsedFrame, now time.Time) {
	s.mu.Lock()
	peer := s.active[key]
	// A peer left in pending while data arrives means the session was evicted or
	// never promoted; emit a single RST so the client re-handshakes instead of
	// being treated as an injection on a half-open flow.
	var rstPeer *activePeer
	if peer == nil {
		if pe, ok := s.pending[key]; ok && !pe.rstSent {
			pe.rstSent = true
			rstPeer = &activePeer{tpl: pe.tpl, sndNxt: pe.isnS + 1, rcvNxt: pe.isnC + 1}
		}
	}
	s.mu.Unlock()
	if peer == nil {
		if rstPeer != nil {
			s.sendRST(rstPeer)
		}
		if s.cfg.Hooks.OnAuthDrop != nil {
			s.cfg.Hooks.OnAuthDrop()
		}
		return
	}

	plainBuf := s.pool.Get()
	plain, err := peer.cipher.OpenInto(plainBuf[:], pkt.Payload)
	if err != nil {
		s.pool.Put(plainBuf)
		if s.cfg.Hooks.OnAuthDrop != nil {
			s.cfg.Hooks.OnAuthDrop()
		}
		return
	}

	endSeq := pkt.Seq + uint32(len(pkt.Payload))
	peer.mu.Lock()
	if SeqAfter(endSeq, peer.rcvNxt) {
		peer.rcvNxt = endSeq
	}
	// Once encrypted data arrives, client clearly received ServerAuth; drop cached copy.
	if peer.cachedServerAuth != nil {
		peer.cachedServerAuth = nil
	}
	peer.mu.Unlock()
	peer.winTrack.onRecv(uint32(len(pkt.Payload)))
	peer.lastSeen.Store(now.UnixNano())

	if s.cfg.Hooks.OnRx != nil {
		s.cfg.Hooks.OnRx(len(plain))
	}
	if s.cfg.Hooks.OnWireRx != nil {
		s.cfg.Hooks.OnWireRx(peer.tpl.HeaderLen() + len(pkt.Payload))
	}

	select {
	case s.rxCh <- rxItem{buf: plainBuf, n: len(plain), addr: peer.addr}:
		// Pledge first, then drain, so a reader that armed itself while the
		// frame sat queued is still woken for it.
		s.waiters.drain()
	default:
		s.pool.Put(plainBuf)
	}
}

func (s *ServerConn) gcLoop() {
	interval := max(s.cfg.PendingTimeout/2, 20*time.Millisecond)
	interval = min(interval, time.Second)
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-s.doneCh:
			return
		case now := <-ticker.C:
			s.mu.Lock()
			for k, pe := range s.pending {
				if now.Sub(pe.createdAt) >= s.cfg.PendingTimeout {
					delete(s.pending, k)
				}
			}
			var expired []*activePeer
			for k, ap := range s.active {
				last := time.Unix(0, ap.lastSeen.Load())
				if now.Sub(last) >= s.cfg.SessionTimeout {
					delete(s.active, k)
					expired = append(expired, ap)
				}
			}
			s.mu.Unlock()
			for _, ap := range expired {
				s.sendRST(ap)
			}
		}
	}
}

func (s *ServerConn) ReadFrom(p []byte) (int, net.Addr, error) {
	if s.readDL.IsExpired() {
		return 0, nil, ErrDeadlineExceed
	}
	select {
	case item := <-s.rxCh:
		n := copy(p, item.buf[:item.n])
		s.pool.Put(item.buf)
		return n, item.addr, nil
	default:
	}
	select {
	case item := <-s.rxCh:
		n := copy(p, item.buf[:item.n])
		s.pool.Put(item.buf)
		return n, item.addr, nil
	case <-s.readDL.Chan():
		return 0, nil, ErrDeadlineExceed
	case <-s.doneCh:
		return 0, nil, ErrConnClosed
	}
}

// ReadUDPFrameNonBlocking hands over one queued tunnel frame without
// touching the deadline machinery: a queued frame is already complete.
func (s *ServerConn) ReadUDPFrameNonBlocking(buf []byte) (socks5.UDPFrame, error) {
	select {
	case item := <-s.rxCh:
		n := copy(buf, item.buf[:item.n])
		s.pool.Put(item.buf)
		if n < item.n {
			return socks5.UDPFrame{}, fmt.Errorf("%w: need %d, have %d", socks5.ErrBufferTooSmall, item.n, len(buf))
		}
		return socks5.UDPFrame{Target: item.addr.String(), Payload: buf[:n]}, nil
	default:
		return socks5.UDPFrame{}, socks5.ErrNoData
	}
}

// NextReadSignal pledges this reader the next queued frame: the tunnel queue
// has no waiter, so the signal fires on delivery, on close, or after
// rxWakeInterval. The frame stays queued for ReadUDPFrameNonBlocking.
func (s *ServerConn) NextReadSignal() <-chan struct{} {
	sig := make(chan struct{}, 1)
	id := s.nextPledge.Add(1)
	s.waiters.Append(id, func() { sig <- struct{}{} })
	select {
	case <-s.doneCh:
		if s.waiters.Remove(id) {
			sig <- struct{}{}
		}
		return sig
	case item := <-s.rxCh:
		s.rxCh <- item
		if s.waiters.Remove(id) {
			sig <- struct{}{}
		}
	default:
		time.AfterFunc(rxWakeInterval, func() {
			if s.waiters.Remove(id) {
				sig <- struct{}{}
			}
		})
	}
	return sig
}

func (s *ServerConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	select {
	case <-s.doneCh:
		return 0, ErrConnClosed
	default:
	}
	pa, ok := addr.(*PeerAddr)
	if !ok {
		return 0, ErrUnknownPeer
	}

	s.mu.RLock()
	peer := s.active[pa.Key()]
	s.mu.RUnlock()
	if peer == nil {
		return 0, ErrUnknownPeer
	}
	if len(p) > maxPlaintextForTemplate(peer.cipher, &peer.tpl) {
		return 0, packet.ErrPayloadTooLarge
	}

	frame := s.pool.Get()
	hdrLen := peer.tpl.HeaderLen()
	sealedLen, err := peer.cipher.SealInto(frame[hdrLen:], p)
	if err != nil {
		s.pool.Put(frame)
		if errors.Is(err, crypto.ErrCounterExhausted) {
			s.mu.Lock()
			delete(s.active, pa.Key())
			s.mu.Unlock()
			s.sendRST(peer)
		}
		return 0, err
	}

	peer.mu.Lock()
	seq := peer.sndNxt
	peer.sndNxt += uint32(sealedLen)
	ack := peer.rcvNxt
	peer.mu.Unlock()

	win := peer.winTrack.advertise(len(s.rxCh), cap(s.rxCh), seq)
	frameLen, err := peer.tpl.BuildDataFrameWithOpts(frame[:], sealedLen, seq, ack, packet.FlagPSH|packet.FlagACK, win, uint16(peer.ipID.Add(1)))
	if err != nil {
		s.pool.Put(frame)
		return 0, err
	}
	err = s.link.WritePacketData(frame[:frameLen])
	s.pool.Put(frame)
	if err != nil {
		return 0, err
	}
	if s.cfg.Hooks.OnTx != nil {
		s.cfg.Hooks.OnTx(len(p))
	}
	if s.cfg.Hooks.OnWireTx != nil {
		s.cfg.Hooks.OnWireTx(frameLen)
	}
	if s.cfg.Hooks.OnFrame != nil {
		s.cfg.Hooks.OnFrame(frameLen, len(p))
	}
	return len(p), nil
}

func (s *ServerConn) Close() error {
	s.closeMu.Lock()
	first := !s.closed
	if first {
		s.closed = true
		close(s.doneCh)
	}
	s.closeMu.Unlock()
	if first {
		s.mu.Lock()
		peers := make([]*activePeer, 0, len(s.active))
		for k, ap := range s.active {
			peers = append(peers, ap)
			delete(s.active, k)
		}
		s.mu.Unlock()
		for _, ap := range peers {
			s.sendRST(ap)
		}
	}
	for {
		select {
		case item := <-s.rxCh:
			s.pool.Put(item.buf)
		default:
			return nil
		}
	}
}

func (s *ServerConn) LocalAddr() net.Addr { return s.localAddr }

func (s *ServerConn) SetDeadline(t time.Time) error {
	s.readDL.Set(t)
	return nil
}

func (s *ServerConn) SetReadDeadline(t time.Time) error {
	s.readDL.Set(t)
	return nil
}

func (s *ServerConn) SetWriteDeadline(t time.Time) error {
	return nil
}
