//go:build with_udpx

// Package wire implements the UDPX v0.2 M1 datagram codec
// (docs/protocol/udpx-prototype.zh.md §1).
//
// One PacketIO datagram carries exactly one frame, at most MaxDatagramSize
// bytes: a 14-byte fixed header (version:u8=2, type:u8, path:u16, pn:u64,
// len:u16, all unsigned big-endian) followed by len bytes of body. len must
// equal the remaining byte count exactly.
//
// Ownership: Decode borrows the input datagram; StreamBody.Data and
// DatagramBody.Data alias it and stay valid only until the caller reuses the
// buffer. Encode copies body data into dst and never retains it.
//
// Malformed input (unknown version, unknown type, oversize, truncation,
// trailing bytes, length mismatch, reserved bits, invalid field values) is
// rejected with an error; the session layer drops such datagrams silently
// without acknowledging them.
package wire

import (
	"encoding/binary"
	"math"

	E "github.com/sagernet/sing/common/exceptions"
)

const (
	// Version is the only accepted header version (M1).
	Version = 2
	// MaxDatagramSize is the full internal packet budget, header included.
	MaxDatagramSize = 1200
	// HeaderSize is the fixed header length in bytes.
	HeaderSize = 14
	// MaxBodySize is the largest body that fits one datagram.
	MaxBodySize = MaxDatagramSize - HeaderSize
	// MaxStreamData is the largest STREAM payload (1200 - 14 - 13).
	MaxStreamData = 1173
	// MaxDatagramData is the largest DATAGRAM payload (1200 - 14 - 4).
	MaxDatagramData = 1182
	// MaxACKRanges is the largest ACK range count.
	MaxACKRanges = 32

	// StreamFlagFIN is STREAM flags bit0; all other bits are reserved zero.
	StreamFlagFIN = 0x01
)

// Type identifies the frame body layout.
type Type uint8

const (
	TypePing     Type = 0x01
	TypeACK      Type = 0x02
	TypeStream   Type = 0x03
	TypeOpen     Type = 0x04
	TypeMaxData  Type = 0x05
	TypeReset    Type = 0x06
	TypeDatagram Type = 0x07
	TypeClose    Type = 0x08
)

// RESET codes.
const (
	ResetCancel         uint16 = 1
	ResetRetryExhausted uint16 = 2
	ResetRefused        uint16 = 3
	ResetProtocolError  uint16 = 4
)

// CLOSE codes.
const (
	CloseNormal            uint16 = 0
	CloseTimeout           uint16 = 1
	CloseProtocolError     uint16 = 2
	CloseResourceExhausted uint16 = 3
)

// Rejection reasons. Decode and Encode return these sentinels (matchable with
// errors.Is); every one of them means the datagram must be dropped unacked.
var (
	ErrTruncated      = E.New("udpx wire: truncated datagram")
	ErrVersion        = E.New("udpx wire: unsupported version")
	ErrLength         = E.New("udpx wire: length mismatch")
	ErrUnknownType    = E.New("udpx wire: unknown frame type")
	ErrMalformed      = E.New("udpx wire: malformed frame body")
	ErrReservedBits   = E.New("udpx wire: reserved bits set")
	ErrTooLarge       = E.New("udpx wire: frame exceeds datagram budget")
	ErrBufferTooSmall = E.New("udpx wire: destination buffer too small")
)

// Frame is one decoded datagram. PN is the connection-level per-direction
// packet number used for transport accounting only.
type Frame struct {
	Type Type
	Path uint16
	PN   uint64
	Body Body
}

// Body is a frame payload. Implementations are sealed to this package; the
// concrete type always matches Frame.Type.
type Body interface {
	frameType() Type
	// encode writes the validated body into a buffer of exactly bodySize bytes.
	encode(dst []byte)
}

// PingBody triggers an ACK and is never retransmitted.
type PingBody struct{}

// Range is an inclusive acknowledged PN interval, Lo >= 1.
type Range struct {
	Lo uint64
	Hi uint64
}

// ACKBody acknowledges received PNs on Path. Ranges are ordered descending,
// non-overlapping and non-adjacent, 1..MaxACKRanges entries. ACK never
// triggers an ACK.
type ACKBody struct {
	Path   uint16
	Ranges []Range
}

// StreamBody carries ordered stream bytes. Empty Data is only valid with FIN.
// Data aliases the decoded datagram (see package ownership note).
type StreamBody struct {
	ID     uint32
	Offset uint64
	FIN    bool
	Data   []byte
}

// OpenBody establishes a bidirectional byte stream.
type OpenBody struct {
	ID uint32
}

// MaxDataBody advertises the exclusive send end Limit the peer may use on
// stream ID in this direction.
type MaxDataBody struct {
	ID    uint32
	Limit uint64
}

// ResetBody terminates a stream in both directions; Code is one of the Reset*
// constants.
type ResetBody struct {
	ID   uint32
	Code uint16
}

// DatagramBody carries an unreliable, unordered payload. Association is a
// caller-agreed non-zero number; empty Data is allowed. Data aliases the
// decoded datagram (see package ownership note).
type DatagramBody struct {
	Association uint32
	Data        []byte
}

// CloseBody closes the connection best-effort once; Code is one of the Close*
// constants. CLOSE is neither acknowledged nor retransmitted.
type CloseBody struct {
	Code uint16
}

func (PingBody) frameType() Type      { return TypePing }
func (*ACKBody) frameType() Type      { return TypeACK }
func (*StreamBody) frameType() Type   { return TypeStream }
func (*OpenBody) frameType() Type     { return TypeOpen }
func (*MaxDataBody) frameType() Type  { return TypeMaxData }
func (*ResetBody) frameType() Type    { return TypeReset }
func (*DatagramBody) frameType() Type { return TypeDatagram }
func (*CloseBody) frameType() Type    { return TypeClose }

// EncodedSize returns the exact datagram size Encode produces for body, or 0
// if body is nil or invalid.
func EncodedSize(body Body) int {
	size, err := bodySize(body)
	if err != nil {
		return 0
	}
	return size
}

// Encode writes one frame into dst, which must hold at least EncodedSize(body)
// bytes (MaxDatagramSize always suffices). It returns the number of bytes
// written. pn must be non-zero; connection-level PNs start at 1.
func Encode(dst []byte, path uint16, pn uint64, body Body) (int, error) {
	return EncodeVersion(Version, dst, path, pn, body)
}

func EncodeVersion(version byte, dst []byte, path uint16, pn uint64, body Body) (int, error) {
	if version != Version && version != VersionM2 {
		return 0, ErrVersion
	}

	if pn == 0 {
		return 0, ErrMalformed
	}
	size, err := bodySize(body)
	if err != nil {
		return 0, err
	}
	if len(dst) < size {
		return 0, ErrBufferTooSmall
	}
	if version == Version && body.frameType() >= TypeData {
		return 0, ErrUnknownType
	}
	dst[0] = version
	dst[1] = byte(body.frameType())
	binary.BigEndian.PutUint16(dst[2:4], path)
	binary.BigEndian.PutUint64(dst[4:12], pn)
	binary.BigEndian.PutUint16(dst[12:14], uint16(size-HeaderSize))
	body.encode(dst[HeaderSize:size])
	return size, nil
}

// Decode parses one datagram. On success Frame.Body borrows datagram memory
// for STREAM/DATAGRAM payloads. On error the datagram must be dropped without
// acknowledging; nothing is allocated based on declared lengths alone.
func Decode(datagram []byte) (Frame, error) { return DecodeVersion(Version, datagram) }

func DecodeVersion(version byte, datagram []byte) (Frame, error) {
	if version != Version && version != VersionM2 {
		return Frame{}, ErrVersion
	}

	if len(datagram) > MaxDatagramSize {
		return Frame{}, ErrTooLarge
	}
	if len(datagram) < HeaderSize {
		return Frame{}, ErrTruncated
	}
	if datagram[0] != version {
		return Frame{}, ErrVersion
	}
	if binary.BigEndian.Uint64(datagram[4:12]) == 0 {
		// Connection-level PNs start at 1; PN 0 is unacknowledgeable.
		return Frame{}, ErrMalformed
	}
	length := int(binary.BigEndian.Uint16(datagram[12:14]))
	if length != len(datagram)-HeaderSize {
		return Frame{}, ErrLength
	}
	typ := Type(datagram[1])
	body := datagram[HeaderSize:]
	var parsed Body
	var err error
	switch typ {
	case TypeData, TypeParity, TypeAbandon:
		if version != VersionM2 {
			return Frame{}, ErrUnknownType
		}
		parsed, err = decodeExtension(typ, body)
	case TypePing:
		parsed, err = decodePing(body)
	case TypeACK:
		parsed, err = decodeACK(body)
	case TypeStream:
		parsed, err = decodeStream(body)
	case TypeOpen:
		parsed, err = decodeOpen(body)
	case TypeMaxData:
		parsed, err = decodeMaxData(body)
	case TypeReset:
		parsed, err = decodeReset(body)
	case TypeDatagram:
		parsed, err = decodeDatagram(body)
	case TypeClose:
		parsed, err = decodeClose(body)
	default:
		return Frame{}, ErrUnknownType
	}
	if err != nil {
		return Frame{}, err
	}
	return Frame{
		Type: typ,
		Path: binary.BigEndian.Uint16(datagram[2:4]),
		PN:   binary.BigEndian.Uint64(datagram[4:12]),
		Body: parsed,
	}, nil
}

func decodePing(body []byte) (Body, error) {
	if len(body) != 0 {
		return nil, ErrMalformed
	}
	return PingBody{}, nil
}

func decodeACK(body []byte) (Body, error) {
	if len(body) < 3 {
		return nil, ErrTruncated
	}
	count := int(body[2])
	if count < 1 || count > MaxACKRanges {
		return nil, ErrMalformed
	}
	if len(body) != 3+count*16 {
		return nil, ErrMalformed
	}
	ack := &ACKBody{
		Path:   binary.BigEndian.Uint16(body[0:2]),
		Ranges: make([]Range, count),
	}
	for i := range ack.Ranges {
		off := 3 + i*16
		ack.Ranges[i] = Range{
			Lo: binary.BigEndian.Uint64(body[off : off+8]),
			Hi: binary.BigEndian.Uint64(body[off+8 : off+16]),
		}
	}
	if err := validateACKRanges(ack.Ranges); err != nil {
		return nil, err
	}
	return ack, nil
}

func decodeStream(body []byte) (Body, error) {
	if len(body) < 13 {
		return nil, ErrTruncated
	}
	flags := body[12]
	if flags&^StreamFlagFIN != 0 {
		return nil, ErrReservedBits
	}
	stream := &StreamBody{
		ID:     binary.BigEndian.Uint32(body[0:4]),
		Offset: binary.BigEndian.Uint64(body[4:12]),
		FIN:    flags&StreamFlagFIN != 0,
		Data:   body[13:],
	}
	if len(stream.Data) == 0 {
		stream.Data = nil
	}
	if err := validateStream(stream.Offset, stream.FIN, len(stream.Data)); err != nil {
		return nil, err
	}
	return stream, nil
}

func decodeOpen(body []byte) (Body, error) {
	if len(body) < 4 {
		return nil, ErrTruncated
	}
	if len(body) != 4 {
		return nil, ErrMalformed
	}
	return &OpenBody{ID: binary.BigEndian.Uint32(body[0:4])}, nil
}

func decodeMaxData(body []byte) (Body, error) {
	if len(body) < 12 {
		return nil, ErrTruncated
	}
	if len(body) != 12 {
		return nil, ErrMalformed
	}
	return &MaxDataBody{
		ID:    binary.BigEndian.Uint32(body[0:4]),
		Limit: binary.BigEndian.Uint64(body[4:12]),
	}, nil
}

func decodeReset(body []byte) (Body, error) {
	if len(body) < 6 {
		return nil, ErrTruncated
	}
	if len(body) != 6 {
		return nil, ErrMalformed
	}
	reset := &ResetBody{
		ID:   binary.BigEndian.Uint32(body[0:4]),
		Code: binary.BigEndian.Uint16(body[4:6]),
	}
	if err := validateResetCode(reset.Code); err != nil {
		return nil, err
	}
	return reset, nil
}

func decodeDatagram(body []byte) (Body, error) {
	if len(body) < 4 {
		return nil, ErrTruncated
	}
	dgram := &DatagramBody{
		Association: binary.BigEndian.Uint32(body[0:4]),
		Data:        body[4:],
	}
	if len(dgram.Data) == 0 {
		dgram.Data = nil
	}
	if err := validateDatagram(dgram.Association, len(dgram.Data)); err != nil {
		return nil, err
	}
	return dgram, nil
}

func decodeClose(body []byte) (Body, error) {
	if len(body) < 2 {
		return nil, ErrTruncated
	}
	if len(body) != 2 {
		return nil, ErrMalformed
	}
	closeBody := &CloseBody{Code: binary.BigEndian.Uint16(body[0:2])}
	if err := validateCloseCode(closeBody.Code); err != nil {
		return nil, err
	}
	return closeBody, nil
}

func (PingBody) encode(dst []byte) {}

func (b *ACKBody) encode(dst []byte) {
	binary.BigEndian.PutUint16(dst[0:2], b.Path)
	dst[2] = byte(len(b.Ranges))
	for i, r := range b.Ranges {
		off := 3 + i*16
		binary.BigEndian.PutUint64(dst[off:off+8], r.Lo)
		binary.BigEndian.PutUint64(dst[off+8:off+16], r.Hi)
	}
}

func (b *StreamBody) encode(dst []byte) {
	binary.BigEndian.PutUint32(dst[0:4], b.ID)
	binary.BigEndian.PutUint64(dst[4:12], b.Offset)
	if b.FIN {
		dst[12] = StreamFlagFIN
	} else {
		dst[12] = 0
	}
	copy(dst[13:], b.Data)
}

func (b *OpenBody) encode(dst []byte) {
	binary.BigEndian.PutUint32(dst[0:4], b.ID)
}

func (b *MaxDataBody) encode(dst []byte) {
	binary.BigEndian.PutUint32(dst[0:4], b.ID)
	binary.BigEndian.PutUint64(dst[4:12], b.Limit)
}

func (b *ResetBody) encode(dst []byte) {
	binary.BigEndian.PutUint32(dst[0:4], b.ID)
	binary.BigEndian.PutUint16(dst[4:6], b.Code)
}

func (b *DatagramBody) encode(dst []byte) {
	binary.BigEndian.PutUint32(dst[0:4], b.Association)
	copy(dst[4:], b.Data)
}

func (b *CloseBody) encode(dst []byte) {
	binary.BigEndian.PutUint16(dst[0:2], b.Code)
}

// bodySize validates body and returns its full encoded datagram size.
func bodySize(body Body) (int, error) {
	switch b := body.(type) {
	case *Member:
		if b.Group == 0 || !ValidTier(b.K, b.R) || b.Index >= b.K+b.R {
			return 0, ErrMalformed
		}
		return ShardSize, nil
	case *Abandon:
		if b.Group == 0 || b.Used == 0 || b.Used >= 8 {
			return 0, ErrMalformed
		}
		return HeaderSize + 9, nil
	case PingBody:
		return HeaderSize, nil
	case *ACKBody:
		if err := validateACKRanges(b.Ranges); err != nil {
			return 0, err
		}
		return HeaderSize + 3 + len(b.Ranges)*16, nil
	case *StreamBody:
		if err := validateStream(b.Offset, b.FIN, len(b.Data)); err != nil {
			return 0, err
		}
		return HeaderSize + 13 + len(b.Data), nil
	case *OpenBody:
		return HeaderSize + 4, nil
	case *MaxDataBody:
		return HeaderSize + 12, nil
	case *ResetBody:
		if err := validateResetCode(b.Code); err != nil {
			return 0, err
		}
		return HeaderSize + 6, nil
	case *DatagramBody:
		if err := validateDatagram(b.Association, len(b.Data)); err != nil {
			return 0, err
		}
		return HeaderSize + 4 + len(b.Data), nil
	case *CloseBody:
		if err := validateCloseCode(b.Code); err != nil {
			return 0, err
		}
		return HeaderSize + 2, nil
	default:
		return 0, ErrUnknownType
	}
}

func validateACKRanges(ranges []Range) error {
	if len(ranges) < 1 || len(ranges) > MaxACKRanges {
		return ErrMalformed
	}
	for i, r := range ranges {
		if r.Lo < 1 || r.Lo > r.Hi {
			return ErrMalformed
		}
		if i > 0 {
			prev := ranges[i-1]
			// Descending, non-overlapping, non-adjacent: hi+1 < prev.Lo.
			if r.Hi >= prev.Lo-1 {
				return ErrMalformed
			}
		}
	}
	return nil
}

func validateStream(offset uint64, fin bool, dataLen int) error {
	if dataLen > MaxStreamData {
		return ErrTooLarge
	}
	if dataLen == 0 && !fin {
		return ErrMalformed
	}
	if offset > math.MaxUint64-uint64(dataLen) {
		return ErrMalformed
	}
	return nil
}

func validateResetCode(code uint16) error {
	if code < ResetCancel || code > ResetProtocolError {
		return ErrMalformed
	}
	return nil
}

func validateDatagram(association uint32, dataLen int) error {
	if association == 0 {
		return ErrMalformed
	}
	if dataLen > MaxDatagramData {
		return ErrTooLarge
	}
	return nil
}

func validateCloseCode(code uint16) error {
	if code > CloseResourceExhausted {
		return ErrMalformed
	}
	return nil
}
