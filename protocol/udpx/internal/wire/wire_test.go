//go:build with_udpx

package wire_test

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"math"
	"testing"

	"github.com/sagernet/sing-box/protocol/udpx/internal/wire"

	"github.com/stretchr/testify/require"
)

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	require.NoError(t, err)
	return b
}

// The two golden vectors from docs/protocol/udpx-prototype.zh.md §1: OPEN
// stream 1 at PN 1, and the reverse-direction ACK confirming it.
const (
	goldenOpen = "0204" + "0000" + "0000000000000001" + "0004" + "00000001"
	goldenACK  = "0202" + "0000" + "0000000000000001" + "0013" +
		"0000" + "01" + "0000000000000001" + "0000000000000001"
)

func TestGoldenVectors(t *testing.T) {
	t.Run("open", func(t *testing.T) {
		raw := mustHex(t, goldenOpen)
		require.Len(t, raw, 18)
		frame, err := wire.Decode(raw)
		require.NoError(t, err)
		require.Equal(t, wire.TypeOpen, frame.Type)
		require.Equal(t, uint16(0), frame.Path)
		require.Equal(t, uint64(1), frame.PN)
		require.Equal(t, &wire.OpenBody{ID: 1}, frame.Body)

		var buf [wire.MaxDatagramSize]byte
		n, err := wire.Encode(buf[:], 0, 1, &wire.OpenBody{ID: 1})
		require.NoError(t, err)
		require.Equal(t, raw, buf[:n])
	})
	t.Run("ack", func(t *testing.T) {
		raw := mustHex(t, goldenACK)
		require.Len(t, raw, 33)
		frame, err := wire.Decode(raw)
		require.NoError(t, err)
		require.Equal(t, wire.TypeACK, frame.Type)
		require.Equal(t, uint16(0), frame.Path)
		require.Equal(t, uint64(1), frame.PN)
		require.Equal(t, &wire.ACKBody{
			Path:   0,
			Ranges: []wire.Range{{Lo: 1, Hi: 1}},
		}, frame.Body)

		var buf [wire.MaxDatagramSize]byte
		n, err := wire.Encode(buf[:], 0, 1, &wire.ACKBody{
			Path:   0,
			Ranges: []wire.Range{{Lo: 1, Hi: 1}},
		})
		require.NoError(t, err)
		require.Equal(t, raw, buf[:n])
	})
}

func pattern(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i*7 + 3)
	}
	return b
}

func expectedType(body wire.Body) wire.Type {
	switch body.(type) {
	case wire.PingBody:
		return wire.TypePing
	case *wire.ACKBody:
		return wire.TypeACK
	case *wire.StreamBody:
		return wire.TypeStream
	case *wire.OpenBody:
		return wire.TypeOpen
	case *wire.MaxDataBody:
		return wire.TypeMaxData
	case *wire.ResetBody:
		return wire.TypeReset
	case *wire.DatagramBody:
		return wire.TypeDatagram
	case *wire.CloseBody:
		return wire.TypeClose
	default:
		panic("unknown body")
	}
}

func descendingRanges(count int) []wire.Range {
	ranges := make([]wire.Range, count)
	hi := uint64(math.MaxUint64)
	for i := range ranges {
		ranges[i] = wire.Range{Lo: hi - 3, Hi: hi}
		hi -= 10
	}
	return ranges
}

func validBodies() []wire.Body {
	return []wire.Body{
		wire.PingBody{},
		&wire.ACKBody{Path: 0, Ranges: []wire.Range{{Lo: 1, Hi: 1}}},
		&wire.ACKBody{Path: 0xABCD, Ranges: []wire.Range{{Lo: 5, Hi: 9}, {Lo: 1, Hi: 2}}},
		&wire.ACKBody{Path: 0xFFFF, Ranges: descendingRanges(wire.MaxACKRanges)},
		&wire.StreamBody{ID: 1, Offset: 0, FIN: true},
		&wire.StreamBody{ID: 1, Offset: 0, Data: []byte{0x42}},
		&wire.StreamBody{ID: 0xFFFFFFFF, Offset: 0xDEADBEEFCAFE, FIN: true, Data: pattern(wire.MaxStreamData)},
		&wire.StreamBody{ID: 3, Offset: math.MaxUint64 - wire.MaxStreamData, Data: pattern(wire.MaxStreamData)},
		&wire.OpenBody{ID: 0xFFFFFFFF},
		&wire.MaxDataBody{ID: 1, Limit: 0},
		&wire.MaxDataBody{ID: 1, Limit: 262144},
		&wire.MaxDataBody{ID: 0xFFFFFFFF, Limit: math.MaxUint64},
		&wire.ResetBody{ID: 1, Code: wire.ResetCancel},
		&wire.ResetBody{ID: 1, Code: wire.ResetRetryExhausted},
		&wire.ResetBody{ID: 1, Code: wire.ResetRefused},
		&wire.ResetBody{ID: 0xFFFFFFFF, Code: wire.ResetProtocolError},
		&wire.DatagramBody{Association: 1},
		&wire.DatagramBody{Association: 0xFFFFFFFF, Data: pattern(wire.MaxDatagramData)},
		&wire.CloseBody{Code: wire.CloseNormal},
		&wire.CloseBody{Code: wire.CloseTimeout},
		&wire.CloseBody{Code: wire.CloseProtocolError},
		&wire.CloseBody{Code: wire.CloseResourceExhausted},
	}
}

// Every frame must survive encode → decode → re-encode byte-identically, at
// both PN and path extremes.
func TestRoundTripAllFrames(t *testing.T) {
	for _, body := range validBodies() {
		for _, tc := range []struct {
			path uint16
			pn   uint64
		}{
			{0, 1},
			{0xFFFF, math.MaxUint64},
		} {
			size := wire.EncodedSize(body)
			require.Positive(t, size)
			require.LessOrEqual(t, size, wire.MaxDatagramSize)

			var buf [wire.MaxDatagramSize]byte
			n, err := wire.Encode(buf[:], tc.path, tc.pn, body)
			require.NoError(t, err)
			require.Equal(t, size, n)

			frame, err := wire.Decode(buf[:n])
			require.NoError(t, err)
			require.Equal(t, expectedType(body), frame.Type)
			require.Equal(t, tc.path, frame.Path)
			require.Equal(t, tc.pn, frame.PN)
			require.Equal(t, body, frame.Body)

			var again [wire.MaxDatagramSize]byte
			m, err := wire.Encode(again[:], frame.Path, frame.PN, frame.Body)
			require.NoError(t, err)
			require.Equal(t, buf[:n], again[:m])
		}
	}
}

func TestEncodedSizeBoundaries(t *testing.T) {
	require.Equal(t, wire.HeaderSize, wire.EncodedSize(wire.PingBody{}))
	require.Equal(t, wire.MaxDatagramSize, wire.EncodedSize(&wire.StreamBody{ID: 1, Data: pattern(wire.MaxStreamData)}))
	require.Equal(t, wire.MaxDatagramSize, wire.EncodedSize(&wire.DatagramBody{Association: 1, Data: pattern(wire.MaxDatagramData)}))
	require.Equal(t, wire.HeaderSize+3+wire.MaxACKRanges*16, wire.EncodedSize(&wire.ACKBody{Ranges: descendingRanges(wire.MaxACKRanges)}))
	require.Equal(t, 0, wire.EncodedSize(nil))
	require.Equal(t, 0, wire.EncodedSize(&wire.StreamBody{ID: 1, Data: pattern(wire.MaxStreamData + 1)}))
}

func TestEncodeRejects(t *testing.T) {
	var buf [wire.MaxDatagramSize]byte
	cases := []struct {
		name string
		pn   uint64
		body wire.Body
		err  error
	}{
		{"zero pn", 0, wire.PingBody{}, wire.ErrMalformed},
		{"nil body", 1, nil, wire.ErrUnknownType},
		{"stream oversize", 1, &wire.StreamBody{ID: 1, Data: pattern(wire.MaxStreamData + 1)}, wire.ErrTooLarge},
		{"stream empty no fin", 1, &wire.StreamBody{ID: 1}, wire.ErrMalformed},
		{"stream offset overflow", 1, &wire.StreamBody{ID: 1, Offset: math.MaxUint64, Data: []byte{1}}, wire.ErrMalformed},
		{"datagram oversize", 1, &wire.DatagramBody{Association: 1, Data: pattern(wire.MaxDatagramData + 1)}, wire.ErrTooLarge},
		{"datagram zero association", 1, &wire.DatagramBody{}, wire.ErrMalformed},
		{"ack no ranges", 1, &wire.ACKBody{}, wire.ErrMalformed},
		{"ack too many ranges", 1, &wire.ACKBody{Ranges: descendingRanges(wire.MaxACKRanges + 1)}, wire.ErrMalformed},
		{"ack lo zero", 1, &wire.ACKBody{Ranges: []wire.Range{{Lo: 0, Hi: 5}}}, wire.ErrMalformed},
		{"ack lo above hi", 1, &wire.ACKBody{Ranges: []wire.Range{{Lo: 9, Hi: 5}}}, wire.ErrMalformed},
		{"ack ascending", 1, &wire.ACKBody{Ranges: []wire.Range{{Lo: 1, Hi: 2}, {Lo: 5, Hi: 9}}}, wire.ErrMalformed},
		{"ack overlapping", 1, &wire.ACKBody{Ranges: []wire.Range{{Lo: 5, Hi: 9}, {Lo: 3, Hi: 6}}}, wire.ErrMalformed},
		{"ack adjacent", 1, &wire.ACKBody{Ranges: []wire.Range{{Lo: 5, Hi: 9}, {Lo: 1, Hi: 4}}}, wire.ErrMalformed},
		{"reset code zero", 1, &wire.ResetBody{ID: 1, Code: 0}, wire.ErrMalformed},
		{"reset code unknown", 1, &wire.ResetBody{ID: 1, Code: 5}, wire.ErrMalformed},
		{"close code unknown", 1, &wire.CloseBody{Code: 4}, wire.ErrMalformed},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := wire.Encode(buf[:], 0, tc.pn, tc.body)
			require.ErrorIs(t, err, tc.err)
		})
	}

	t.Run("buffer too small", func(t *testing.T) {
		body := &wire.StreamBody{ID: 1, Data: pattern(100)}
		size := wire.EncodedSize(body)
		_, err := wire.Encode(buf[:size-1], 0, 1, body)
		require.ErrorIs(t, err, wire.ErrBufferTooSmall)
		_, err = wire.Encode(buf[:size], 0, 1, body)
		require.NoError(t, err)
	})
}

// header builds a datagram header declaring bodyLen, regardless of the actual
// payload supplied, so length-mismatch cases can be constructed.
func header(typ wire.Type, path uint16, pn uint64, bodyLen uint16, body []byte) []byte {
	raw := make([]byte, wire.HeaderSize+len(body))
	raw[0] = wire.Version
	raw[1] = byte(typ)
	binary.BigEndian.PutUint16(raw[2:4], path)
	binary.BigEndian.PutUint64(raw[4:12], pn)
	binary.BigEndian.PutUint16(raw[12:14], bodyLen)
	copy(raw[wire.HeaderSize:], body)
	return raw
}

func ackBody(path uint16, ranges []wire.Range) []byte {
	body := make([]byte, 3+16*len(ranges))
	binary.BigEndian.PutUint16(body[0:2], path)
	body[2] = byte(len(ranges))
	for i, r := range ranges {
		off := 3 + i*16
		binary.BigEndian.PutUint64(body[off:off+8], r.Lo)
		binary.BigEndian.PutUint64(body[off+8:off+16], r.Hi)
	}
	return body
}

func streamBody(id uint32, offset uint64, flags byte, data []byte) []byte {
	body := make([]byte, 13+len(data))
	binary.BigEndian.PutUint32(body[0:4], id)
	binary.BigEndian.PutUint64(body[4:12], offset)
	body[12] = flags
	copy(body[13:], data)
	return body
}

func TestDecodeRejects(t *testing.T) {
	open := mustHex(t, goldenOpen)
	ack := mustHex(t, goldenACK)
	ping := header(wire.TypePing, 0, 1, 0, nil)
	stream := header(wire.TypeStream, 0, 2, 14, streamBody(1, 0, wire.StreamFlagFIN, []byte{9}))
	dgram := header(wire.TypeDatagram, 0, 3, 5, append([]byte{0, 0, 0, 1}, 9))

	cases := []struct {
		name string
		raw  []byte
		err  error
	}{
		{"empty", nil, wire.ErrTruncated},
		{"header short", open[:wire.HeaderSize-1], wire.ErrTruncated},
		{"header only open", open[:wire.HeaderSize], wire.ErrLength},
		{"open truncated body", open[:len(open)-1], wire.ErrLength},
		{"ack truncated body", ack[:len(ack)-1], wire.ErrLength},
		{"ack header only", ack[:wire.HeaderSize], wire.ErrLength},
		{"ping trailing", append(append([]byte{}, ping...), 0), wire.ErrLength},
		{"open trailing", append(append([]byte{}, open...), 0), wire.ErrLength},
		{"declared length inflated", header(wire.TypeOpen, 0, 1, 5, open[wire.HeaderSize:]), wire.ErrLength},
		{"declared length deflated", header(wire.TypeOpen, 0, 1, 3, open[wire.HeaderSize:]), wire.ErrLength},
		{"pn zero", header(wire.TypeOpen, 0, 0, 4, open[wire.HeaderSize:]), wire.ErrMalformed},
		{"version zero", append([]byte{0}, open[1:]...), wire.ErrVersion},
		{"version one", append([]byte{1}, open[1:]...), wire.ErrVersion},
		{"version three", append([]byte{3}, open[1:]...), wire.ErrVersion},
		{"unknown type zero", header(0, 0, 1, 0, nil), wire.ErrUnknownType},
		{"unknown type nine", header(0x09, 0, 1, 0, nil), wire.ErrUnknownType},
		{"fec data type rejected in M1", header(0x10, 0, 1, 0, nil), wire.ErrUnknownType},
		{"fec parity type rejected in M1", header(0x11, 0, 1, 0, nil), wire.ErrUnknownType},
		{"abandon type rejected in M1", header(0x12, 0, 1, 0, nil), wire.ErrUnknownType},
		{"unknown type ff", header(0xFF, 0, 1, 0, nil), wire.ErrUnknownType},
		{"oversize datagram", make([]byte, wire.MaxDatagramSize+1), wire.ErrTooLarge},
		{"ping with body", header(wire.TypePing, 0, 1, 1, []byte{0}), wire.ErrMalformed},
		{"open trailing body", header(wire.TypeOpen, 0, 1, 5, append(open[wire.HeaderSize:], 0)), wire.ErrMalformed},
		{"open short body", header(wire.TypeOpen, 0, 1, 3, []byte{0, 0, 1}), wire.ErrTruncated},
		{"maxdata trailing body", header(wire.TypeMaxData, 0, 1, 13, make([]byte, 13)), wire.ErrMalformed},
		{"maxdata short body", header(wire.TypeMaxData, 0, 1, 11, make([]byte, 11)), wire.ErrTruncated},
		{"reset trailing body", header(wire.TypeReset, 0, 1, 7, make([]byte, 7)), wire.ErrMalformed},
		{"reset short body", header(wire.TypeReset, 0, 1, 5, make([]byte, 5)), wire.ErrTruncated},
		{"reset code zero", header(wire.TypeReset, 0, 1, 6, []byte{0, 0, 0, 1, 0, 0}), wire.ErrMalformed},
		{"reset code five", header(wire.TypeReset, 0, 1, 6, []byte{0, 0, 0, 1, 0, 5}), wire.ErrMalformed},
		{"close trailing body", header(wire.TypeClose, 0, 1, 3, make([]byte, 3)), wire.ErrMalformed},
		{"close short body", header(wire.TypeClose, 0, 1, 1, []byte{0}), wire.ErrTruncated},
		{"close code four", header(wire.TypeClose, 0, 1, 2, []byte{0, 4}), wire.ErrMalformed},
		{"datagram short body", header(wire.TypeDatagram, 0, 1, 3, []byte{0, 0, 1}), wire.ErrTruncated},
		{"datagram zero association", header(wire.TypeDatagram, 0, 1, 4, []byte{0, 0, 0, 0}), wire.ErrMalformed},
		{"stream short body", header(wire.TypeStream, 0, 1, 12, make([]byte, 12)), wire.ErrTruncated},
		{"stream reserved flag 02", header(wire.TypeStream, 0, 1, 14, streamBody(1, 0, 0x02, []byte{9})), wire.ErrReservedBits},
		{"stream reserved flag 80", header(wire.TypeStream, 0, 1, 14, streamBody(1, 0, 0x80, []byte{9})), wire.ErrReservedBits},
		{"stream empty no fin", header(wire.TypeStream, 0, 1, 13, streamBody(1, 0, 0, nil)), wire.ErrMalformed},
		{"stream offset overflow", header(wire.TypeStream, 0, 1, 14, streamBody(1, math.MaxUint64, 0, []byte{9})), wire.ErrMalformed},
		{"ack count zero", header(wire.TypeACK, 0, 1, 3, ackBody(0, nil)), wire.ErrMalformed},
		{"ack count mismatch", header(wire.TypeACK, 0, 1, 20, append(ackBody(0, []wire.Range{{Lo: 1, Hi: 1}}), 0)), wire.ErrMalformed},
		{"ack lo zero", header(wire.TypeACK, 0, 1, 19, ackBody(0, []wire.Range{{Lo: 0, Hi: 5}})), wire.ErrMalformed},
		{"ack lo above hi", header(wire.TypeACK, 0, 1, 19, ackBody(0, []wire.Range{{Lo: 9, Hi: 5}})), wire.ErrMalformed},
		{"ack ascending", header(wire.TypeACK, 0, 1, 35, ackBody(0, []wire.Range{{Lo: 1, Hi: 2}, {Lo: 5, Hi: 9}})), wire.ErrMalformed},
		{"ack overlapping", header(wire.TypeACK, 0, 1, 35, ackBody(0, []wire.Range{{Lo: 5, Hi: 9}, {Lo: 3, Hi: 6}})), wire.ErrMalformed},
		{"ack adjacent", header(wire.TypeACK, 0, 1, 35, ackBody(0, []wire.Range{{Lo: 5, Hi: 9}, {Lo: 1, Hi: 4}})), wire.ErrMalformed},
		{"ack truncated range", header(wire.TypeACK, 0, 1, 18, ackBody(0, []wire.Range{{Lo: 1, Hi: 1}})[:18]), wire.ErrMalformed},
		{"ack short fixed", header(wire.TypeACK, 0, 1, 2, []byte{0, 0}), wire.ErrTruncated},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := wire.Decode(tc.raw)
			require.ErrorIs(t, err, tc.err)
		})
	}

	t.Run("every prefix of golden vectors", func(t *testing.T) {
		for _, raw := range [][]byte{open, ack, stream, dgram} {
			for n := range len(raw) {
				_, err := wire.Decode(raw[:n])
				require.Error(t, err, "prefix length %d", n)
			}
			_, err := wire.Decode(raw)
			require.NoError(t, err)
		}
	})
}

// Decode must never allocate or trust declared lengths: a header claiming the
// maximum body with a tiny actual payload is rejected without panic.
func TestDecodeLengthLies(t *testing.T) {
	for _, bodyLen := range []uint16{0, 1, 1186, 0xFFFF} {
		raw := header(wire.TypeStream, 0, 1, bodyLen, []byte{1, 2, 3})
		_, err := wire.Decode(raw)
		require.Error(t, err)
	}
}

func FuzzDecode(f *testing.F) {
	f.Add(mustHexF(f, goldenOpen))
	f.Add(mustHexF(f, goldenACK))
	var buf [wire.MaxDatagramSize]byte
	for _, body := range validBodies() {
		n, err := wire.Encode(buf[:], 0x1234, 42, body)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(bytes.Clone(buf[:n]))
	}
	f.Add([]byte{})
	f.Add([]byte{2})
	f.Add(header(wire.TypeACK, 0, 1, 19, ackBody(0, []wire.Range{{Lo: 1, Hi: 1}})))

	f.Fuzz(func(t *testing.T, raw []byte) {
		frame, err := wire.Decode(raw)
		if err != nil {
			return
		}
		// Accepted datagrams are canonical: re-encoding must reproduce the
		// exact input bytes and the declared size.
		require.LessOrEqual(t, len(raw), wire.MaxDatagramSize)
		require.Equal(t, len(raw), wire.EncodedSize(frame.Body))
		var again [wire.MaxDatagramSize]byte
		n, err := wire.Encode(again[:], frame.Path, frame.PN, frame.Body)
		require.NoError(t, err)
		require.Equal(t, raw, again[:n])
	})
}

// FuzzACKRanges focuses mutation on the ACK count and range fields, the most
// structure-sensitive body in the format.
func FuzzACKRanges(f *testing.F) {
	f.Add(ackBody(0, []wire.Range{{Lo: 1, Hi: 1}}))
	f.Add(ackBody(0xFFFF, descendingRanges(wire.MaxACKRanges)))
	f.Add(ackBody(0, []wire.Range{{Lo: 5, Hi: 9}, {Lo: 1, Hi: 2}}))
	f.Add(ackBody(0, []wire.Range{{Lo: 0, Hi: 5}}))
	f.Add(ackBody(0, []wire.Range{{Lo: 9, Hi: 5}}))
	f.Add(ackBody(0, []wire.Range{{Lo: 5, Hi: 9}, {Lo: 1, Hi: 4}}))
	f.Add([]byte{0, 0})
	f.Add([]byte{0, 0, 0})
	f.Add([]byte{0, 0, 2, 1})

	f.Fuzz(func(t *testing.T, body []byte) {
		if len(body) > wire.MaxBodySize {
			return
		}
		raw := header(wire.TypeACK, 0, 1, uint16(len(body)), body)
		frame, err := wire.Decode(raw)
		if err != nil {
			return
		}
		ack, ok := frame.Body.(*wire.ACKBody)
		require.True(t, ok)
		require.NotEmpty(t, ack.Ranges)
		require.LessOrEqual(t, len(ack.Ranges), wire.MaxACKRanges)
		for i, r := range ack.Ranges {
			require.GreaterOrEqual(t, r.Lo, uint64(1))
			require.LessOrEqual(t, r.Lo, r.Hi)
			if i > 0 {
				require.Less(t, r.Hi+1, ack.Ranges[i-1].Lo)
			}
		}
		var again [wire.MaxDatagramSize]byte
		n, err := wire.Encode(again[:], frame.Path, frame.PN, frame.Body)
		require.NoError(t, err)
		require.Equal(t, raw, again[:n])
	})
}

func mustHexF(f *testing.F, s string) []byte {
	f.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		f.Fatal(err)
	}
	return b
}
