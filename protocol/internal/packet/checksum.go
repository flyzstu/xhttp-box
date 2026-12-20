//go:build linux && (with_kcp_over_tcp || with_udpx)

// Adapted from filefox/kcp-over-tcp v1.0.0 (AGPL-3.0), 2026-12-16. Local imports and build constraints.
package packet

import "encoding/binary"

// sumBytes accumulates the RFC 1071 one's-complement sum of 16-bit big-endian
// words. On little-endian hosts eight bytes are loaded per step into separate
// high/low byte lanes (each lane holds the words of one byte position); the
// lanes are folded independently and recombined, which is equivalent to
// big-endian accumulation because carries never cross a byte lane.
func sumBytes(b []byte) uint32 {
	var hi, lo uint64
	if nativeLittleEndian {
		for len(b) >= 8 {
			w := binary.LittleEndian.Uint64(b[:8])
			hi += w & 0x00FF00FF00FF00FF
			lo += (w >> 8) & 0x00FF00FF00FF00FF
			b = b[8:]
		}
		for len(b) >= 2 {
			hi += uint64(b[0])
			lo += uint64(b[1])
			b = b[2:]
		}
		if len(b) == 1 {
			hi += uint64(b[0])
		}
	} else {
		for len(b) >= 2 {
			hi += uint64(b[0])
			lo += uint64(b[1])
			b = b[2:]
		}
		if len(b) == 1 {
			hi += uint64(b[0])
		}
	}
	h := foldLane(hi)
	l := foldLane(lo)
	// Recombine in the 16-bit one's-complement domain: h<<8 + l (not OR,
	// since l may exceed one byte) then end-around fold carries back in.
	s := h<<8 + l
	for (s >> 16) != 0 {
		s = (s & 0xFFFF) + (s >> 16)
	}
	return s
}

// foldLane folds a byte-lane accumulator down to 16 bits with end-around
// carry (one's-complement addition).
func foldLane(v uint64) uint32 {
	for (v >> 32) != 0 {
		v = (v & 0xFFFFFFFF) + (v >> 32)
	}
	s := uint32(v)
	for (s >> 16) != 0 {
		s = (s & 0xFFFF) + (s >> 16)
	}
	return s
}

var nativeLittleEndian = binary.NativeEndian.Uint16([]byte{0x01, 0x00}) == 0x0001

func foldChecksum(sum uint32) uint16 {
	for (sum >> 16) != 0 {
		sum = (sum & 0xFFFF) + (sum >> 16)
	}
	return ^uint16(sum)
}

// IPv4Checksum computes the RFC 1071 header checksum for an IPv4 header.
// Callers must zero bytes [10:12] before computing for TX, or expect 0 for valid RX.
func IPv4Checksum(hdr []byte) uint16 {
	return foldChecksum(sumBytes(hdr))
}

// PseudoHeaderSum precomputes the constant portion of the IPv4 TCP pseudo-header sum
// (srcIP + dstIP + protocol), excluding the variable TCP segment length.
func PseudoHeaderSum(srcIP, dstIP [4]byte, proto uint8) uint32 {
	var sum uint32
	sum += uint32(binary.BigEndian.Uint16(srcIP[0:2]))
	sum += uint32(binary.BigEndian.Uint16(srcIP[2:4]))
	sum += uint32(binary.BigEndian.Uint16(dstIP[0:2]))
	sum += uint32(binary.BigEndian.Uint16(dstIP[2:4]))
	sum += uint32(proto)
	return sum
}

// TCPChecksum computes the TCP checksum using a precomputed pseudo-header sum and the TCP segment.
// For TX, bytes [16:18] of tcpSegment must be zeroed prior to calling.
// For RX verification, TCPChecksum returns 0 when the checksum is valid.
func TCPChecksum(pseudoSum uint32, tcpSegment []byte) uint16 {
	sum := pseudoSum + uint32(len(tcpSegment)) + sumBytes(tcpSegment)
	return foldChecksum(sum)
}
