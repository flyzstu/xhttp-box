//go:build linux && (with_kcp_over_tcp || with_udpx)

// Adapted from filefox/kcp-over-tcp v1.0.0 (AGPL-3.0), 2026-12-16. Local imports and build constraints.
package faketcp

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/protocol/internal/crypto"
	"github.com/sagernet/sing-box/protocol/internal/packet"
	"github.com/sagernet/sing-box/protocol/internal/rawlink"
	"github.com/sagernet/sing-box/protocol/internal/socks5"
)

type ClientConfig struct {
	Env               rawlink.NetEnv
	ServerIP          netip.Addr
	ServerPort        uint16
	PSK               []byte
	Cipher            string
	TLS               crypto.TLSOptions
	VerifyChecksum    bool
	KeepaliveInterval time.Duration
	HandshakeTimeout  time.Duration
	Hooks             Hooks
	// Optional deterministic ISN for testing 32-bit sequence wrap-around.
	InitialSeq *uint32
}

type ClientConn struct {
	cfg        ClientConfig
	writer     func([]byte) error
	ownsLink   bool
	link       rawlink.RawLink
	mux        *ClientMux
	localPort  uint16
	localAddr  *PeerAddr
	remoteAddr *PeerAddr
	pool       *packet.FramePool
	tpl        packet.HeaderTemplate

	stateMu        sync.Mutex
	phase          uint8 // 0=synSent, 1=authSent, 2=established
	isnC           uint32
	isnS           uint32
	sndNxt         uint32
	rcvNxt         uint32
	authPayloadLen uint32
	handshake      *crypto.ClientHandshake
	tlsHandshake   *crypto.TLSClientHandshake
	cipher         *crypto.SessionCipher

	synAckCh     chan uint32
	authDoneCh   chan struct{}
	authDoneOnce sync.Once

	ipID         atomic.Uint32
	lastTxNano   atomic.Int64
	lastRxNano   atomic.Int64
	stackProfile tcpStackProfile
	winTrack     tcpWindowTracker

	rxCh       chan rxItem
	readDL     *deadlineSignal
	waiters    readerPledges
	nextPledge atomic.Uint64
	closeMu    sync.Mutex
	closed     bool
	closeErr   error
	doneCh     chan struct{}
}

const (
	clientPhaseSynSent     = 0
	clientPhaseAuthSent    = 1
	clientPhaseEstablished = 2
)

// DialClient establishes a stateful Fake-TCP + 1-RTT X25519/PSK authenticated PacketConn
// over an exclusive RawLink.
func DialClient(ctx context.Context, link rawlink.RawLink, cfg ClientConfig) (*ClientConn, error) {
	return dialClientInternal(ctx, link, nil, cfg)
}

// DialClientOnMux establishes a stateful Fake-TCP PacketConn sharing a ClientMux.
func DialClientOnMux(ctx context.Context, mux *ClientMux, cfg ClientConfig) (*ClientConn, error) {
	return dialClientInternal(ctx, nil, mux, cfg)
}

func dialClientInternal(ctx context.Context, link rawlink.RawLink, mux *ClientMux, cfg ClientConfig) (*ClientConn, error) {
	cfg.ServerIP = cfg.ServerIP.Unmap()
	cfg.Env.LocalIP = cfg.Env.LocalIP.Unmap()
	if cfg.Cipher == "" {
		cfg.Cipher = "aes-256-gcm"
	}
	if cfg.KeepaliveInterval <= 0 {
		cfg.KeepaliveInterval = 20 * time.Second
	}
	if cfg.HandshakeTimeout <= 0 {
		cfg.HandshakeTimeout = 5 * time.Second
	}

	isnC := cryptoRandUint32()
	if cfg.InitialSeq != nil {
		isnC = *cfg.InitialSeq
	}

	c := &ClientConn{
		cfg:        cfg,
		link:       link,
		mux:        mux,
		remoteAddr: NewPeerAddr(cfg.ServerIP, cfg.ServerPort),
		pool:       packet.NewFramePool(),
		isnC:       isnC,
		synAckCh:   make(chan uint32, 1),
		authDoneCh: make(chan struct{}),
		rxCh:       make(chan rxItem, 1024),
		readDL:     newDeadlineSignal(),
		doneCh:     make(chan struct{}),
	}

	if mux != nil {
		port, err := mux.ReservePort()
		if err != nil {
			return nil, err
		}
		c.localPort = port
		c.writer = mux.WritePacketData
	} else {
		c.localPort = randomEphemeralPort()
		c.ownsLink = false
		c.writer = link.WritePacketData
	}

	c.localAddr = NewPeerAddr(cfg.Env.LocalIP, c.localPort)
	c.stackProfile = clientStackProfile(cfg.TLS.Fingerprint)
	c.tpl = packet.NewHeaderTemplate(
		net.HardwareAddr(cfg.Env.LocalMAC[:]),
		net.HardwareAddr(cfg.Env.GatewayMAC[:]),
		cfg.Env.LocalIP,
		cfg.ServerIP,
		c.localPort,
		cfg.ServerPort,
	)
	c.tpl.SetTTL(c.stackProfile.ttl)
	c.winTrack.init(c.stackProfile.initWindow(c.tpl.IsIPv6()), c.stackProfile.maxWin, c.stackProfile.wscale)

	if mux != nil {
		if err := mux.RegisterPort(c.localPort, c.handleFrame); err != nil {
			return nil, err
		}
	} else {
		go c.directReadLoop()
	}

	hsCtx, cancel := context.WithTimeout(ctx, cfg.HandshakeTimeout)
	defer cancel()

	if err := c.performHandshake(hsCtx); err != nil {
		_ = c.Close()
		return nil, err
	}

	now := time.Now().UnixNano()
	c.lastTxNano.Store(now)
	c.lastRxNano.Store(now)
	go c.keepaliveLoop()
	return c, nil
}

func (c *ClientConn) directReadLoop() {
	var parsed packet.ParsedFrame
	for {
		raw, err := c.link.ZeroCopyReadPacketData()
		if err != nil {
			c.fail(err)
			return
		}
		if err := packet.ParseFrame(raw, c.cfg.VerifyChecksum, &parsed); err != nil {
			continue
		}
		c.handleFrame(&parsed)
	}
}

func (c *ClientConn) performHandshake(ctx context.Context) error {
	// Phase 1: TCP 3-way handshake (SYN -> SYN-ACK -> ACK)
	backoff := 400 * time.Millisecond
	var isnS uint32
	for {
		if err := c.sendSYN(); err != nil {
			return fmt.Errorf("%w: send SYN: %v", ErrHandshakeFail, err)
		}
		timer := time.NewTimer(backoff)
		select {
		case isnS = <-c.synAckCh:
			timer.Stop()
			goto synDone
		case <-c.doneCh:
			timer.Stop()
			return ErrConnClosed
		case <-ctx.Done():
			timer.Stop()
			return fmt.Errorf("%w: SYN-ACK timeout: %v", ErrHandshakeFail, ctx.Err())
		case <-timer.C:
			if backoff < 1600*time.Millisecond {
				backoff *= 2
			}
		}
	}

synDone:
	var ch *crypto.ClientHandshake
	var tlsCH *crypto.TLSClientHandshake
	var clientAuth []byte
	var err error
	if c.cfg.TLS.Enabled {
		tlsCH, clientAuth, err = crypto.NewTLSClientHandshake(c.cfg.PSK, c.isnC, isnS, c.cfg.TLS)
	} else {
		ch, clientAuth, err = crypto.NewClientHandshake(c.cfg.PSK, c.isnC, isnS)
	}
	if err != nil {
		return fmt.Errorf("%w: %v", ErrHandshakeFail, err)
	}

	c.stateMu.Lock()
	c.isnS = isnS
	c.sndNxt = c.isnC + 1
	c.rcvNxt = isnS + 1
	c.authPayloadLen = uint32(len(clientAuth))
	c.handshake = ch
	c.tlsHandshake = tlsCH
	c.phase = clientPhaseAuthSent
	authSeq := c.sndNxt
	ackNum := c.rcvNxt
	c.stateMu.Unlock()

	// Complete TCP 3WHS with ACK
	if err := c.sendACK(authSeq, ackNum); err != nil {
		return fmt.Errorf("%w: send ACK: %v", ErrHandshakeFail, err)
	}

	// Phase 2: Immediately send 1-RTT ClientAuth with fixed authSeq on retry.
	backoff = 400 * time.Millisecond
	for {
		if err := c.sendRawPayload(clientAuth, authSeq, ackNum); err != nil {
			return fmt.Errorf("%w: send ClientAuth: %v", ErrHandshakeFail, err)
		}
		timer := time.NewTimer(backoff)
		select {
		case <-c.authDoneCh:
			timer.Stop()
			// ACK ServerAuth to keep middleboxes in sync.
			c.stateMu.Lock()
			s, a := c.sndNxt, c.rcvNxt
			c.stateMu.Unlock()
			_ = c.sendACK(s, a)
			return nil
		case <-c.doneCh:
			timer.Stop()
			return ErrConnClosed
		case <-ctx.Done():
			timer.Stop()
			return fmt.Errorf("%w: ServerAuth timeout: %v", ErrHandshakeFail, ctx.Err())
		case <-timer.C:
			if backoff < 1600*time.Millisecond {
				backoff *= 2
			}
		}
	}
}

func (c *ClientConn) nextIPID() uint16 {
	return uint16(c.ipID.Add(1))
}

func (c *ClientConn) sendSYN() error {
	buf := c.pool.Get()
	opts := buildClientSYNOptions(c.stackProfile, c.tpl.IsIPv6())
	n := c.tpl.BuildSYNWithOpts(buf[:], c.isnC, c.stackProfile.synWindow(c.tpl.IsIPv6()), opts[:], c.nextIPID())
	err := c.writer(buf[:n])
	c.pool.Put(buf)
	if err == nil {
		c.lastTxNano.Store(time.Now().UnixNano())
	}
	return err
}

func (c *ClientConn) sendACK(seq, ack uint32) error {
	buf := c.pool.Get()
	win := c.winTrack.advertise(len(c.rxCh), cap(c.rxCh), seq)
	n := c.tpl.BuildACKWithWindow(buf[:], seq, ack, win, c.nextIPID())
	err := c.writer(buf[:n])
	c.pool.Put(buf)
	if err == nil {
		c.lastTxNano.Store(time.Now().UnixNano())
	}
	return err
}

func (c *ClientConn) sendRawPayload(payload []byte, seq, ack uint32) error {
	const maxSeg = 1360
	hdrLen := c.tpl.HeaderLen()
	for off := 0; off < len(payload) || (len(payload) == 0 && off == 0); {
		end := min(off+maxSeg, len(payload))
		seg := payload[off:end]
		flags := packet.FlagACK
		if end == len(payload) {
			flags = packet.FlagPSH | packet.FlagACK
		}
		buf := c.pool.Get()
		copy(buf[hdrLen:], seg)
		win := c.winTrack.advertise(len(c.rxCh), cap(c.rxCh), seq+uint32(off))
		n, err := c.tpl.BuildDataFrameWithOpts(buf[:], len(seg), seq+uint32(off), ack, flags, win, c.nextIPID())
		if err != nil {
			c.pool.Put(buf)
			return err
		}
		err = c.writer(buf[:n])
		c.pool.Put(buf)
		if err != nil {
			return err
		}
		c.lastTxNano.Store(time.Now().UnixNano())
		if len(payload) == 0 {
			break
		}
		off = end
	}
	return nil
}

func (c *ClientConn) handleFrame(pkt *packet.ParsedFrame) {
	if pkt.SrcIP != c.cfg.ServerIP || pkt.SrcPort != c.cfg.ServerPort || pkt.DstPort != c.localPort {
		return
	}

	c.stateMu.Lock()
	phase := c.phase
	rcvNxt := c.rcvNxt
	cipher := c.cipher
	hs := c.handshake
	tlsHS := c.tlsHandshake
	c.stateMu.Unlock()

	if phase == clientPhaseSynSent {
		if (pkt.Flags&(packet.FlagSYN|packet.FlagACK)) == (packet.FlagSYN|packet.FlagACK) && pkt.Ack == c.isnC+1 {
			offer := packet.ParseTCPOptions(pkt.Options)
			c.winTrack.setNegotiatedScale(c.stackProfile.wscale, offer.Scale)
			select {
			case c.synAckCh <- pkt.Seq:
			default:
			}
		}
		return
	}

	// Validate RST against current receive window (RFC 5961 / stateful middlebox).
	if (pkt.Flags & packet.FlagRST) != 0 {
		if SeqInWindow(pkt.Seq, rcvNxt, packet.DefaultWindowSize) {
			c.fail(ErrPeerReset)
		}
		return
	}

	if phase == clientPhaseAuthSent {
		var sessCipher *crypto.SessionCipher
		var err error
		matched := false
		if c.cfg.TLS.Enabled {
			if len(pkt.Payload) > 5 && pkt.Payload[0] == crypto.TLSRecordHandshake && tlsHS != nil {
				matched = true
				sessCipher, err = tlsHS.Complete(pkt.Payload, c.cfg.Cipher)
			}
		} else {
			if len(pkt.Payload) == crypto.AuthFrameLen && pkt.Payload[0] == crypto.FrameServerAuth && hs != nil {
				matched = true
				sessCipher, err = hs.Complete(pkt.Payload, c.cfg.Cipher)
			}
		}
		if matched {
			if err != nil {
				if c.cfg.Hooks.OnAuthDrop != nil {
					c.cfg.Hooks.OnAuthDrop()
				}
				return
			}
			c.stateMu.Lock()
			if c.phase == clientPhaseAuthSent {
				c.cipher = sessCipher
				c.handshake = nil
				c.tlsHandshake = nil
				c.sndNxt = c.isnC + 1 + c.authPayloadLen
				endSeq := pkt.Seq + uint32(len(pkt.Payload))
				if SeqAfter(endSeq, c.rcvNxt) {
					c.rcvNxt = endSeq
				}
				c.phase = clientPhaseEstablished
			}
			c.stateMu.Unlock()
			c.authDoneOnce.Do(func() { close(c.authDoneCh) })
		}
		return
	}

	// Established data phase
	if len(pkt.Payload) == 0 {
		return
	}
	if c.cfg.TLS.Enabled {
		if pkt.Payload[0] == crypto.TLSRecordChangeCipherSpec {
			c.winTrack.onRecv(uint32(len(pkt.Payload)))
			return
		}
		if pkt.Payload[0] != crypto.TLSRecordAppData || cipher == nil {
			if c.cfg.Hooks.OnAuthDrop != nil {
				c.cfg.Hooks.OnAuthDrop()
			}
			return
		}
	} else if pkt.Payload[0] != crypto.FrameData || cipher == nil {
		if c.cfg.Hooks.OnAuthDrop != nil {
			c.cfg.Hooks.OnAuthDrop()
		}
		return
	}

	plainBuf := c.pool.Get()
	plain, err := cipher.OpenInto(plainBuf[:], pkt.Payload)
	if err != nil {
		c.pool.Put(plainBuf)
		if c.cfg.Hooks.OnAuthDrop != nil {
			c.cfg.Hooks.OnAuthDrop()
		}
		return
	}
	c.winTrack.onRecv(uint32(len(pkt.Payload)))

	endSeq := pkt.Seq + uint32(len(pkt.Payload))
	c.stateMu.Lock()
	if SeqAfter(endSeq, c.rcvNxt) {
		c.rcvNxt = endSeq
	}
	c.stateMu.Unlock()
	c.lastRxNano.Store(time.Now().UnixNano())
	if c.cfg.Hooks.OnRx != nil {
		c.cfg.Hooks.OnRx(len(plain))
	}
	if c.cfg.Hooks.OnWireRx != nil {
		c.cfg.Hooks.OnWireRx(c.tpl.HeaderLen() + len(pkt.Payload))
	}

	select {
	case c.rxCh <- rxItem{buf: plainBuf, n: len(plain), addr: c.remoteAddr}:
		// Pledge first, then drain, so a reader that armed itself while the
		// frame sat queued is still woken for it.
		c.waiters.drain()
	default:
		c.pool.Put(plainBuf)
	}
}

func (c *ClientConn) keepaliveLoop() {
	ticker := time.NewTicker(c.cfg.KeepaliveInterval)
	defer ticker.Stop()
	staleAfter := 3 * c.cfg.KeepaliveInterval
	for {
		select {
		case <-c.doneCh:
			return
		case <-ticker.C:
			lastTx := time.Unix(0, c.lastTxNano.Load())
			if time.Since(lastTx) >= c.cfg.KeepaliveInterval {
				c.stateMu.Lock()
				s, a := c.sndNxt, c.rcvNxt
				c.stateMu.Unlock()
				_ = c.sendACK(s, a)
			}
			// A server that vanishes without a RST leaves the flow half-open:
			// nothing fails locally until smux hits KeepAliveTimeout. Silence
			// across three keepalive intervals means the peer is gone, so fail
			// here and let the tunnel pool redial promptly.
			if time.Since(time.Unix(0, c.lastRxNano.Load())) > staleAfter {
				c.fail(ErrConnClosed)
				return
			}
		}
	}
}

func (c *ClientConn) fail(err error) {
	c.closeMu.Lock()
	first := !c.closed
	if first {
		c.closed = true
		c.closeErr = err
		close(c.doneCh)
		if c.mux != nil {
			c.mux.ReleasePort(c.localPort)
		}
	}
	c.closeMu.Unlock()
	if first && c.cfg.Hooks.OnClose != nil {
		c.cfg.Hooks.OnClose(err)
	}
}

// Done returns a channel closed when the Fake-TCP connection is closed or reset.
func (c *ClientConn) Done() <-chan struct{} {
	return c.doneCh
}

func (c *ClientConn) ReadFrom(p []byte) (int, net.Addr, error) {
	if c.readDL.IsExpired() {
		return 0, nil, ErrDeadlineExceed
	}
	select {
	case item := <-c.rxCh:
		n := copy(p, item.buf[:item.n])
		c.pool.Put(item.buf)
		return n, item.addr, nil
	default:
	}
	select {
	case item := <-c.rxCh:
		n := copy(p, item.buf[:item.n])
		c.pool.Put(item.buf)
		return n, item.addr, nil
	case <-c.readDL.Chan():
		return 0, nil, ErrDeadlineExceed
	case <-c.doneCh:
		c.closeMu.Lock()
		err := c.closeErr
		c.closeMu.Unlock()
		if err == nil {
			err = ErrConnClosed
		}
		return 0, nil, err
	}
}

// ReadUDPFrameNonBlocking hands over one queued tunnel frame without
// touching the deadline machinery: a queued frame is already complete.
func (c *ClientConn) ReadUDPFrameNonBlocking(buf []byte) (socks5.UDPFrame, error) {
	select {
	case item := <-c.rxCh:
		n := copy(buf, item.buf[:item.n])
		c.pool.Put(item.buf)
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
func (c *ClientConn) NextReadSignal() <-chan struct{} {
	sig := make(chan struct{}, 1)
	id := c.nextPledge.Add(1)
	c.waiters.Append(id, func() { sig <- struct{}{} })
	select {
	case <-c.doneCh:
		if c.waiters.Remove(id) {
			sig <- struct{}{}
		}
		return sig
	case item := <-c.rxCh:
		c.rxCh <- item
		if c.waiters.Remove(id) {
			sig <- struct{}{}
		}
	default:
		time.AfterFunc(rxWakeInterval, func() {
			if c.waiters.Remove(id) {
				sig <- struct{}{}
			}
		})
	}
	return sig
}

func (c *ClientConn) WriteTo(p []byte, _ net.Addr) (int, error) {
	select {
	case <-c.doneCh:
		c.closeMu.Lock()
		err := c.closeErr
		c.closeMu.Unlock()
		if err == nil {
			err = ErrConnClosed
		}
		return 0, err
	default:
	}

	c.stateMu.Lock()
	cipher := c.cipher
	c.stateMu.Unlock()
	if cipher == nil {
		return 0, ErrConnClosed
	}
	if len(p) > maxPlaintextForTemplate(cipher, &c.tpl) {
		return 0, packet.ErrPayloadTooLarge
	}

	frame := c.pool.Get()
	hdrLen := c.tpl.HeaderLen()
	sealedLen, err := cipher.SealInto(frame[hdrLen:], p)
	if err != nil {
		c.pool.Put(frame)
		if errors.Is(err, crypto.ErrCounterExhausted) {
			c.fail(err)
		}
		return 0, err
	}

	c.stateMu.Lock()
	seq := c.sndNxt
	c.sndNxt += uint32(sealedLen)
	ack := c.rcvNxt
	c.stateMu.Unlock()

	win := c.winTrack.advertise(len(c.rxCh), cap(c.rxCh), seq)
	frameLen, err := c.tpl.BuildDataFrameWithOpts(frame[:], sealedLen, seq, ack, packet.FlagPSH|packet.FlagACK, win, c.nextIPID())
	if err != nil {
		c.pool.Put(frame)
		return 0, err
	}
	err = c.writer(frame[:frameLen])
	c.pool.Put(frame)
	if err != nil {
		return 0, err
	}
	c.lastTxNano.Store(time.Now().UnixNano())
	if c.cfg.Hooks.OnTx != nil {
		c.cfg.Hooks.OnTx(len(p))
	}
	if c.cfg.Hooks.OnWireTx != nil {
		c.cfg.Hooks.OnWireTx(frameLen)
	}
	if c.cfg.Hooks.OnFrame != nil {
		c.cfg.Hooks.OnFrame(frameLen, len(p))
	}
	return len(p), nil
}

func (c *ClientConn) Close() error {
	c.fail(ErrConnClosed)
	// Drain any pooled buffers waiting in rxCh.
	for {
		select {
		case item := <-c.rxCh:
			c.pool.Put(item.buf)
		default:
			return nil
		}
	}
}

func (c *ClientConn) LocalAddr() net.Addr  { return c.localAddr }
func (c *ClientConn) RemoteAddr() net.Addr { return c.remoteAddr }

func (c *ClientConn) SetDeadline(t time.Time) error {
	c.readDL.Set(t)
	return nil
}

func (c *ClientConn) SetReadDeadline(t time.Time) error {
	c.readDL.Set(t)
	return nil
}

func (c *ClientConn) SetWriteDeadline(t time.Time) error {
	return nil
}
