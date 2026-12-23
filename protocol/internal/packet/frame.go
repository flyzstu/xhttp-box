//go:build linux && (with_kcp_over_tcp || with_udpx)

// Adapted from filefox/kcp-over-tcp v1.0.0 (AGPL-3.0), 2026-12-16. Local imports and build constraints.
package packet

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
)

const (
	EthHeaderLen       = 14
	VLANHeaderLen      = 4
	IPv4HeaderLen      = 20
	IPv6HeaderLen      = 40
	TCPHeaderLen       = 20
	FixedHeaderLen     = EthHeaderLen + IPv4HeaderLen + TCPHeaderLen // 54 (IPv4)
	FixedHeaderLenV4   = FixedHeaderLen                              // 54
	FixedHeaderLenV6   = EthHeaderLen + IPv6HeaderLen + TCPHeaderLen // 74 (IPv6)
	SYNOptionsLen      = 12
	SYNFrameLen        = FixedHeaderLen + SYNOptionsLen   // 66 (IPv4)
	SYNFrameLenV6      = FixedHeaderLenV6 + SYNOptionsLen // 86 (IPv6)
	MaxFrameSize       = 1600
	MaxEthernetFrame   = 1514
	MaxTCPPayload      = 1460 // 1500 - IPv4(20) - TCP(20)
	MaxTCPPayloadV6    = 1440 // 1500 - IPv6(40) - TCP(20)
	AEADHeaderLen      = 9
	AEADTagLen         = 16
	MaxPlaintextLen    = MaxTCPPayload - AEADHeaderLen - AEADTagLen    // 1435
	MaxPlaintextLenV6  = MaxTCPPayloadV6 - AEADHeaderLen - AEADTagLen  // 1415
	TLSRecordHeaderLen = 5
	TLSDataHeaderLen   = TLSRecordHeaderLen + 8                          // 13 (5B TLS hdr + 8B masked counter)
	MaxTLSPlaintextLen = MaxTCPPayload - TLSDataHeaderLen - AEADTagLen   // 1431
	MaxTLSPlaintextV6  = MaxTCPPayloadV6 - TLSDataHeaderLen - AEADTagLen // 1411

	EtherTypeIPv4 uint16 = 0x0800
	EtherTypeVLAN uint16 = 0x8100
	EtherTypeIPv6 uint16 = 0x86DD
	ProtoTCP      uint8  = 6

	ipv6NextHopByHop = 0
	ipv6NextRouting  = 43
	ipv6NextFragment = 44
	ipv6NextDestOpts = 60

	FlagFIN uint8 = 0x01
	FlagSYN uint8 = 0x02
	FlagRST uint8 = 0x04
	FlagPSH uint8 = 0x08
	FlagACK uint8 = 0x10

	DefaultWindow      uint16 = 65535
	DefaultWindowScale uint8  = 7
	DefaultWindowSize  uint32 = uint32(DefaultWindow) << DefaultWindowScale
	LinuxSYNWindowV4   uint16 = 64240 // 44 * 1460B (Linux/Windows default SYN window without TCP timestamps)
	LinuxSYNWindowV6   uint16 = 64800 // 45 * 1440B (IPv6 MSS=1440 aligned SYN window)
)

// Standard 12-byte 4-byte-aligned TCP SYN options:
// MSS=1460 (4B) + NOP (1B) + WScale=7 (3B) + NOP (1B) + NOP (1B) + SACKPerm (2B) = 12B.
var synTCPOptionsV4 = [SYNOptionsLen]byte{
	0x02, 0x04, 0x05, 0xB4, // MSS = 1460
	0x01,             // NOP
	0x03, 0x03, 0x07, // Window Scale = 7
	0x01, 0x01, // NOP, NOP
	0x04, 0x02, // SACK Permitted
}

// IPv6 TCP SYN options with MSS=1440 (1500 - 40B IPv6 - 20B TCP).
var synTCPOptionsV6 = [SYNOptionsLen]byte{
	0x02, 0x04, 0x05, 0xA0, // MSS = 1440
	0x01,             // NOP
	0x03, 0x03, 0x07, // Window Scale = 7
	0x01, 0x01, // NOP, NOP
	0x04, 0x02, // SACK Permitted
}

var (
	ErrPayloadTooLarge = errors.New("payload exceeds max TCP payload")
	ErrBufferTooSmall  = errors.New("frame buffer too small")
	ErrFrameTruncated  = errors.New("frame truncated")
	ErrNotIPv4         = errors.New("non-IP ethertype")
	ErrNotIP           = ErrNotIPv4
	ErrNotTCP          = errors.New("non-TCP IP protocol")
	ErrBadIPv4Header   = errors.New("invalid IPv4 header")
	ErrBadIPv6Header   = errors.New("invalid IPv6 header")
	ErrBadTCPHeader    = errors.New("invalid TCP header")
	ErrBadIPv4Checksum = errors.New("invalid IPv4 header checksum")
	ErrBadTCPChecksum  = errors.New("invalid TCP checksum")
)

type FramePool struct {
	pool sync.Pool
}

func NewFramePool() *FramePool {
	return &FramePool{
		pool: sync.Pool{
			New: func() any {
				return new([MaxFrameSize]byte)
			},
		},
	}
}

func (p *FramePool) Get() *[MaxFrameSize]byte {
	return p.pool.Get().(*[MaxFrameSize]byte)
}

func (p *FramePool) Put(b *[MaxFrameSize]byte) {
	if b != nil {
		p.pool.Put(b)
	}
}

type HeaderTemplate struct {
	hdr       [FixedHeaderLenV6]byte
	hdrLen    int
	isV6      bool
	pseudoSum uint32
}

// HeaderLen returns the Ethernet+IP+TCP fixed header size in bytes (54 for IPv4, 74 for IPv6).
func (t *HeaderTemplate) HeaderLen() int {
	if t.hdrLen == 0 {
		return FixedHeaderLenV4
	}
	return t.hdrLen
}

// IsIPv6 reports whether this template builds IPv6 frames.
func (t *HeaderTemplate) IsIPv6() bool {
	return t.isV6
}

// MaxTCPPayload returns the maximum single-segment TCP payload size (1460 for IPv4, 1440 for IPv6).
func (t *HeaderTemplate) MaxTCPPayload() int {
	if t.isV6 {
		return MaxTCPPayloadV6
	}
	return MaxTCPPayload
}

// NewHeaderTemplate builds an Ethernet + IPv4/IPv6 + TCP header template for the given endpoints.
func NewHeaderTemplate(srcMAC, dstMAC net.HardwareAddr, srcIP, dstIP netip.Addr, srcPort, dstPort uint16) HeaderTemplate {
	srcIP = srcIP.Unmap()
	dstIP = dstIP.Unmap()
	if srcIP.Is6() || dstIP.Is6() {
		return newHeaderTemplateV6(srcMAC, dstMAC, srcIP.As16(), dstIP.As16(), srcPort, dstPort)
	}
	return newHeaderTemplateV4(srcMAC, dstMAC, srcIP.As4(), dstIP.As4(), srcPort, dstPort)
}

func newHeaderTemplateV4(srcMAC, dstMAC net.HardwareAddr, srcIP, dstIP [4]byte, srcPort, dstPort uint16) HeaderTemplate {
	var t HeaderTemplate
	t.hdrLen = FixedHeaderLenV4
	t.isV6 = false

	// Ethernet header [0:14]
	copy(t.hdr[0:6], dstMAC)
	copy(t.hdr[6:12], srcMAC)
	binary.BigEndian.PutUint16(t.hdr[12:14], EtherTypeIPv4)

	// IPv4 header [14:34]
	t.hdr[14] = 0x45                                 // Version=4, IHL=5 (20B)
	t.hdr[15] = 0x00                                 // DSCP/ECN
	binary.BigEndian.PutUint16(t.hdr[16:18], 40)     // TotalLength (patched per packet)
	binary.BigEndian.PutUint16(t.hdr[18:20], 0)      // ID (patched per packet)
	binary.BigEndian.PutUint16(t.hdr[20:22], 0x4000) // Don't Fragment
	t.hdr[22] = 64                                   // TTL
	t.hdr[23] = ProtoTCP                             // Protocol=TCP
	binary.BigEndian.PutUint16(t.hdr[24:26], 0)      // Header Checksum
	copy(t.hdr[26:30], srcIP[:])
	copy(t.hdr[30:34], dstIP[:])

	// TCP header [34:54]
	binary.BigEndian.PutUint16(t.hdr[34:36], srcPort)
	binary.BigEndian.PutUint16(t.hdr[36:38], dstPort)
	t.hdr[46] = 0x50 // DataOffset=5 (20B)
	t.hdr[47] = 0    // Flags (patched per packet)
	binary.BigEndian.PutUint16(t.hdr[48:50], DefaultWindow)
	binary.BigEndian.PutUint16(t.hdr[50:52], 0) // Checksum
	binary.BigEndian.PutUint16(t.hdr[52:54], 0) // Urgent

	t.pseudoSum = PseudoHeaderSum(srcIP, dstIP, ProtoTCP)
	return t
}

func newHeaderTemplateV6(srcMAC, dstMAC net.HardwareAddr, srcIP, dstIP [16]byte, srcPort, dstPort uint16) HeaderTemplate {
	var t HeaderTemplate
	t.hdrLen = FixedHeaderLenV6
	t.isV6 = true

	// Ethernet header [0:14]
	copy(t.hdr[0:6], dstMAC)
	copy(t.hdr[6:12], srcMAC)
	binary.BigEndian.PutUint16(t.hdr[12:14], EtherTypeIPv6)

	// IPv6 header [14:54] (40 bytes)
	// Version=6 (4b), TrafficClass=0 (8b), stable per-flow 20-bit FlowLabel.
	flowLabel := ((uint32(srcPort) << 4) ^ uint32(dstPort) ^ uint32(srcIP[15]) ^ (uint32(dstIP[15]) << 8)) & 0x000FFFFF
	if flowLabel == 0 {
		flowLabel = 1
	}
	binary.BigEndian.PutUint32(t.hdr[14:18], (6<<28)|flowLabel)
	binary.BigEndian.PutUint16(t.hdr[18:20], TCPHeaderLen) // PayloadLength (patched per packet)
	t.hdr[20] = ProtoTCP                                   // NextHeader = TCP
	t.hdr[21] = 64                                         // HopLimit
	copy(t.hdr[22:38], srcIP[:])
	copy(t.hdr[38:54], dstIP[:])

	// TCP header [54:74]
	binary.BigEndian.PutUint16(t.hdr[54:56], srcPort)
	binary.BigEndian.PutUint16(t.hdr[56:58], dstPort)
	t.hdr[66] = 0x50 // DataOffset=5 (20B)
	t.hdr[67] = 0    // Flags (patched per packet)
	binary.BigEndian.PutUint16(t.hdr[68:70], DefaultWindow)
	binary.BigEndian.PutUint16(t.hdr[70:72], 0) // Checksum
	binary.BigEndian.PutUint16(t.hdr[72:74], 0) // Urgent

	t.pseudoSum = PseudoHeaderSumV6(srcIP, dstIP, ProtoTCP)
	return t
}

// SetTTL overrides the IPv4 TTL or IPv6 HopLimit in the header template.
func (t *HeaderTemplate) SetTTL(ttl uint8) {
	if ttl == 0 {
		return
	}
	if t.isV6 {
		t.hdr[21] = ttl
		return
	}
	t.hdr[22] = ttl
}

// TTL returns the IPv4 TTL or IPv6 HopLimit configured on the header template.
func (t *HeaderTemplate) TTL() uint8 {
	if t.isV6 {
		return t.hdr[21]
	}
	return t.hdr[22]
}

func (t *HeaderTemplate) finishHeader(buf []byte, tcpLen int, dataOffsetWords uint8, seq, ack uint32, flags uint8, window uint16, ipID uint16) int {
	if t.isV6 {
		tcpOff := EthHeaderLen + IPv6HeaderLen // 54
		frameLen := tcpOff + tcpLen
		// IPv6 Payload Length = TCP segment length
		binary.BigEndian.PutUint16(buf[18:20], uint16(tcpLen))

		// TCP dynamic fields at offset 54
		binary.BigEndian.PutUint32(buf[tcpOff+4:tcpOff+8], seq)
		binary.BigEndian.PutUint32(buf[tcpOff+8:tcpOff+12], ack)
		buf[tcpOff+12] = dataOffsetWords << 4
		buf[tcpOff+13] = flags
		binary.BigEndian.PutUint16(buf[tcpOff+14:tcpOff+16], window)
		buf[tcpOff+16] = 0
		buf[tcpOff+17] = 0
		binary.BigEndian.PutUint16(buf[tcpOff+16:tcpOff+18], TCPChecksum(t.pseudoSum, buf[tcpOff:frameLen]))
		return frameLen
	}

	ipTotalLen := IPv4HeaderLen + tcpLen
	frameLen := EthHeaderLen + ipTotalLen
	// IPv4 dynamic fields
	binary.BigEndian.PutUint16(buf[16:18], uint16(ipTotalLen))
	binary.BigEndian.PutUint16(buf[18:20], ipID)
	buf[24] = 0
	buf[25] = 0
	binary.BigEndian.PutUint16(buf[24:26], IPv4Checksum(buf[14:34]))

	// TCP dynamic fields at offset 34
	binary.BigEndian.PutUint32(buf[38:42], seq)
	binary.BigEndian.PutUint32(buf[42:46], ack)
	buf[46] = dataOffsetWords << 4
	buf[47] = flags
	binary.BigEndian.PutUint16(buf[48:50], window)
	buf[50] = 0
	buf[51] = 0
	binary.BigEndian.PutUint16(buf[50:52], TCPChecksum(t.pseudoSum, buf[34:frameLen]))
	return frameLen
}

func (t *HeaderTemplate) synOptions() *[SYNOptionsLen]byte {
	if t.isV6 {
		return &synTCPOptionsV6
	}
	return &synTCPOptionsV4
}

// BuildSYN writes an Ethernet+IP+TCP SYN frame with 12B options into buf (66B IPv4, 86B IPv6).
func (t *HeaderTemplate) BuildSYN(buf []byte, seq uint32, ipID uint16) int {
	return t.BuildSYNWithOpts(buf, seq, DefaultWindow, t.synOptions()[:], ipID)
}

// BuildSYNWithOpts writes an Ethernet+IP+TCP SYN frame with explicit window and 4-byte-aligned TCP options.
func (t *HeaderTemplate) BuildSYNWithOpts(buf []byte, seq uint32, window uint16, opts []byte, ipID uint16) int {
	h := t.HeaderLen()
	copy(buf[:h], t.hdr[:h])
	optLen := len(opts)
	if optLen > 40 {
		optLen = 40
	}
	optLen &^= 3 // TCP data offset is in 32-bit words
	if optLen > 0 {
		copy(buf[h:h+optLen], opts[:optLen])
	}
	return t.finishHeader(buf, TCPHeaderLen+optLen, 5+uint8(optLen/4), seq, 0, FlagSYN, window, ipID)
}

// BuildSYNACK writes an Ethernet+IP+TCP SYN-ACK frame with 12B options into buf (66B IPv4, 86B IPv6).
func (t *HeaderTemplate) BuildSYNACK(buf []byte, seq, ack uint32, ipID uint16) int {
	return t.BuildSYNACKWithOpts(buf, seq, ack, DefaultWindow, t.synOptions()[:], ipID)
}

// BuildSYNACKWithOpts writes an Ethernet+IP+TCP SYN-ACK frame with explicit window and 4-byte-aligned TCP options.
func (t *HeaderTemplate) BuildSYNACKWithOpts(buf []byte, seq, ack uint32, window uint16, opts []byte, ipID uint16) int {
	h := t.HeaderLen()
	copy(buf[:h], t.hdr[:h])
	optLen := len(opts)
	if optLen > 40 {
		optLen = 40
	}
	optLen &^= 3
	if optLen > 0 {
		copy(buf[h:h+optLen], opts[:optLen])
	}
	return t.finishHeader(buf, TCPHeaderLen+optLen, 5+uint8(optLen/4), seq, ack, FlagSYN|FlagACK, window, ipID)
}

// BuildACK writes a pure ACK frame into buf (54B IPv4, 74B IPv6).
func (t *HeaderTemplate) BuildACK(buf []byte, seq, ack uint32, ipID uint16) int {
	return t.BuildACKWithWindow(buf, seq, ack, DefaultWindow, ipID)
}

// BuildACKWithWindow writes a pure ACK frame with a custom TCP window into buf.
func (t *HeaderTemplate) BuildACKWithWindow(buf []byte, seq, ack uint32, window uint16, ipID uint16) int {
	h := t.HeaderLen()
	copy(buf[:h], t.hdr[:h])
	return t.finishHeader(buf, TCPHeaderLen, 5, seq, ack, FlagACK, window, ipID)
}

// BuildFINACK writes a FIN|ACK frame for graceful TCP connection teardown.
func (t *HeaderTemplate) BuildFINACK(buf []byte, seq, ack uint32, ipID uint16) int {
	h := t.HeaderLen()
	copy(buf[:h], t.hdr[:h])
	return t.finishHeader(buf, TCPHeaderLen, 5, seq, ack, FlagFIN|FlagACK, DefaultWindow, ipID)
}

// BuildRST writes a RST|ACK frame into buf.
func (t *HeaderTemplate) BuildRST(buf []byte, seq, ack uint32, ipID uint16) int {
	h := t.HeaderLen()
	copy(buf[:h], t.hdr[:h])
	return t.finishHeader(buf, TCPHeaderLen, 5, seq, ack, FlagRST|FlagACK, DefaultWindow, ipID)
}

// BuildDataFrame patches the L2/L3/L4 header in-place assuming TCP payload
// of length payloadLen has already been written at buf[t.HeaderLen() : t.HeaderLen()+payloadLen].
func (t *HeaderTemplate) BuildDataFrame(buf []byte, payloadLen int, seq, ack uint32, ipID uint16) (int, error) {
	return t.BuildDataFrameWithOpts(buf, payloadLen, seq, ack, FlagPSH|FlagACK, DefaultWindow, ipID)
}

// BuildDataFrameWithOpts patches the L2/L3/L4 header with explicit TCP flags and window.
func (t *HeaderTemplate) BuildDataFrameWithOpts(buf []byte, payloadLen int, seq, ack uint32, flags uint8, window uint16, ipID uint16) (int, error) {
	maxPay := t.MaxTCPPayload()
	if payloadLen < 0 || payloadLen > maxPay {
		return 0, fmt.Errorf("%w: got %d (max %d)", ErrPayloadTooLarge, payloadLen, maxPay)
	}
	h := t.HeaderLen()
	if len(buf) < h+payloadLen {
		return 0, ErrBufferTooSmall
	}
	copy(buf[:h], t.hdr[:h])
	return t.finishHeader(buf, TCPHeaderLen+payloadLen, 5, seq, ack, flags, window, ipID), nil
}

// TCPOffer holds parsed TCP SYN/SYN-ACK options offered by a peer.
type TCPOffer struct {
	MSS   uint16
	Scale int8 // window scale shift [0..14], or -1 if not offered
	SACK  bool
	TS    bool
}

// ParseTCPOptions decodes standard TCP header options (MSS, WScale, SACKPerm, Timestamps).
func ParseTCPOptions(opts []byte) TCPOffer {
	o := TCPOffer{Scale: -1}
	for i := 0; i < len(opts); {
		kind := opts[i]
		if kind == 0 { // EOL
			break
		}
		if kind == 1 { // NOP
			i++
			continue
		}
		if i+1 >= len(opts) {
			break
		}
		n := int(opts[i+1])
		if n < 2 || i+n > len(opts) {
			break
		}
		switch {
		case kind == 2 && n == 4:
			o.MSS = binary.BigEndian.Uint16(opts[i+2 : i+4])
		case kind == 3 && n == 3:
			sc := opts[i+2]
			if sc > 14 {
				sc = 14
			}
			o.Scale = int8(sc)
		case kind == 4 && n == 2:
			o.SACK = true
		case kind == 8 && n == 10:
			o.TS = true
		}
		i += n
	}
	return o
}

type ParsedFrame struct {
	SrcMAC  [6]byte
	DstMAC  [6]byte
	SrcIP   netip.Addr
	DstIP   netip.Addr
	SrcPort uint16
	DstPort uint16
	Seq     uint32
	Ack     uint32
	Flags   uint8
	Window  uint16
	Options []byte // zero-copy subslice of TCP options (nil when dataOffset == 20)
	Payload []byte // zero-copy subslice of raw input
}

// ParseFrame parses an Ethernet (with optional 802.1Q VLAN tag) + IPv4/IPv6 + TCP frame in-place.
func ParseFrame(raw []byte, verifyChecksum bool, out *ParsedFrame) error {
	return parseFrameInternal(raw, verifyChecksum, verifyChecksum, out)
}

// ParseFrameDataFast parses an Ethernet + IPv4/IPv6 + TCP frame in-place like ParseFrame,
// verifying the IPv4 header checksum (when IPv4) on every packet and the TCP checksum on
// control frames (SYN, RST, empty ACKs), while skipping the redundant software TCP
// payload checksum on data-carrying packets immediately verified by 128-bit AEAD.
func ParseFrameDataFast(raw []byte, verifyChecksum bool, out *ParsedFrame) error {
	return parseFrameInternal(raw, verifyChecksum, false, out)
}

func parseFrameInternal(raw []byte, verifyChecksums bool, forceTCPChecksum bool, out *ParsedFrame) error {
	if len(raw) < EthHeaderLen {
		return ErrFrameTruncated
	}
	copy(out.DstMAC[:], raw[0:6])
	copy(out.SrcMAC[:], raw[6:12])
	etherType := binary.BigEndian.Uint16(raw[12:14])
	l3Off := EthHeaderLen
	if etherType == EtherTypeVLAN {
		if len(raw) < EthHeaderLen+VLANHeaderLen {
			return ErrFrameTruncated
		}
		etherType = binary.BigEndian.Uint16(raw[16:18])
		l3Off += VLANHeaderLen
	}

	var tcpSeg []byte
	var totalIPLen int
	var pseudoSum uint32

	switch etherType {
	case EtherTypeIPv4:
		if len(raw) < l3Off+IPv4HeaderLen {
			return ErrFrameTruncated
		}
		ipHdr := raw[l3Off:]
		version := ipHdr[0] >> 4
		ihl := int(ipHdr[0]&0x0F) * 4
		if version != 4 || ihl < IPv4HeaderLen {
			return ErrBadIPv4Header
		}
		totalIPLen = int(binary.BigEndian.Uint16(ipHdr[2:4]))
		if totalIPLen < ihl+TCPHeaderLen || l3Off+totalIPLen > len(raw) {
			return ErrBadIPv4Header
		}
		if ipHdr[9] != ProtoTCP {
			return ErrNotTCP
		}
		if verifyChecksums && IPv4Checksum(ipHdr[:ihl]) != 0 {
			return ErrBadIPv4Checksum
		}
		var src4, dst4 [4]byte
		copy(src4[:], ipHdr[12:16])
		copy(dst4[:], ipHdr[16:20])
		out.SrcIP = netip.AddrFrom4(src4)
		out.DstIP = netip.AddrFrom4(dst4)
		tcpSeg = ipHdr[ihl:totalIPLen]
		pseudoSum = PseudoHeaderSum(src4, dst4, ProtoTCP)

	case EtherTypeIPv6:
		if len(raw) < l3Off+IPv6HeaderLen {
			return ErrFrameTruncated
		}
		ipHdr := raw[l3Off:]
		if (ipHdr[0] >> 4) != 6 {
			return ErrBadIPv6Header
		}
		payloadLen := int(binary.BigEndian.Uint16(ipHdr[4:6]))
		totalIPLen = IPv6HeaderLen + payloadLen
		if payloadLen < TCPHeaderLen || l3Off+totalIPLen > len(raw) {
			return ErrBadIPv6Header
		}
		nextHdr := ipHdr[6]
		off := IPv6HeaderLen
		for hops := 0; nextHdr != ProtoTCP && hops < 4; hops++ {
			switch nextHdr {
			case ipv6NextHopByHop, ipv6NextRouting, ipv6NextDestOpts:
				if off+2 > totalIPLen {
					return ErrBadIPv6Header
				}
				extLen := (int(ipHdr[off+1]) + 1) * 8
				if off+extLen > totalIPLen {
					return ErrBadIPv6Header
				}
				nextHdr = ipHdr[off]
				off += extLen
			case ipv6NextFragment:
				return ErrBadIPv6Header
			default:
				return ErrNotTCP
			}
		}
		if nextHdr != ProtoTCP {
			return ErrNotTCP
		}
		var src16, dst16 [16]byte
		copy(src16[:], ipHdr[8:24])
		copy(dst16[:], ipHdr[24:40])
		out.SrcIP = netip.AddrFrom16(src16)
		out.DstIP = netip.AddrFrom16(dst16)
		tcpSeg = ipHdr[off:totalIPLen]
		pseudoSum = PseudoHeaderSumV6(src16, dst16, ProtoTCP)

	default:
		return ErrNotIPv4
	}

	if len(tcpSeg) < TCPHeaderLen {
		return ErrBadTCPHeader
	}
	dataOffset := int(tcpSeg[12]>>4) * 4
	if dataOffset < TCPHeaderLen || dataOffset > len(tcpSeg) {
		return ErrBadTCPHeader
	}

	out.SrcPort = binary.BigEndian.Uint16(tcpSeg[0:2])
	out.DstPort = binary.BigEndian.Uint16(tcpSeg[2:4])
	out.Seq = binary.BigEndian.Uint32(tcpSeg[4:8])
	out.Ack = binary.BigEndian.Uint32(tcpSeg[8:12])
	out.Flags = tcpSeg[13]
	out.Window = binary.BigEndian.Uint16(tcpSeg[14:16])
	if dataOffset > TCPHeaderLen {
		out.Options = tcpSeg[TCPHeaderLen:dataOffset]
	} else {
		out.Options = nil
	}
	out.Payload = tcpSeg[dataOffset:]

	// On Linux NICs with GRO enabled, multi-segment TCP frames (>1500B IP total length,
	// e.g. post-quantum TLS ClientHello) are coalesced by the kernel after validating
	// per-segment checksums and carry a partial pseudo-header checksum (CHECKSUM_PARTIAL).
	needTCPChecksum := forceTCPChecksum || (verifyChecksums && (len(out.Payload) == 0 || (out.Flags&(FlagSYN|FlagRST)) != 0))
	if needTCPChecksum && totalIPLen <= 1500 {
		if TCPChecksum(pseudoSum, tcpSeg) != 0 {
			return ErrBadTCPChecksum
		}
	}
	return nil
}
