//go:build linux && (with_kcp_over_tcp || with_udpx)

package packet

import (
	"encoding/hex"
	"net"
	"testing"

	"github.com/stretchr/testify/require"
)

// A frame built for transmission must parse back byte-identical: the checksum
// paths under test are exactly the ones the kernel bypass uses, so a mismatch
// here means every packet on the wire is rejected by the peer.
func TestBuildParseRoundTrip(t *testing.T) {
	srcMAC, _ := net.ParseMAC("02:00:00:00:00:01")
	dstMAC, _ := net.ParseMAC("02:00:00:00:00:02")
	tpl := NewHeaderTemplate(srcMAC, dstMAC, [4]byte{10, 0, 0, 1}, [4]byte{10, 0, 0, 2}, 40000, 443)
	var buf [MaxFrameSize]byte

	for _, size := range []int{0, 1, 100, MaxPlaintextLen} {
		payload := make([]byte, size)
		for i := range payload {
			payload[i] = byte(i)
		}
		copy(buf[FixedHeaderLen:], payload)
		n, err := tpl.BuildDataFrame(buf[:FixedHeaderLen+size], size, 1000, 2000, 0x1234)
		require.NoError(t, err)
		require.Equal(t, FixedHeaderLen+size, n)

		var parsed ParsedFrame
		require.NoError(t, ParseFrame(buf[:n], true, &parsed), "size %d", size)
		require.Equal(t, [4]byte{10, 0, 0, 1}, parsed.SrcIP)
		require.Equal(t, [4]byte{10, 0, 0, 2}, parsed.DstIP)
		require.Equal(t, uint16(40000), parsed.SrcPort)
		require.Equal(t, uint16(443), parsed.DstPort)
		require.Equal(t, uint32(1000), parsed.Seq)
		require.Equal(t, uint32(2000), parsed.Ack)
		require.Equal(t, FlagPSH|FlagACK, parsed.Flags)
		require.Equal(t, payload, parsed.Payload)
	}
}

// Control frames carry no payload but must be distinguishable by flags.
func TestBuildControlFlags(t *testing.T) {
	srcMAC, _ := net.ParseMAC("02:00:00:00:00:01")
	dstMAC, _ := net.ParseMAC("02:00:00:00:00:02")
	tpl := NewHeaderTemplate(srcMAC, dstMAC, [4]byte{10, 0, 0, 1}, [4]byte{10, 0, 0, 2}, 40000, 443)
	var buf [MaxFrameSize]byte
	var parsed ParsedFrame

	n := tpl.BuildSYN(buf[:], 7, 1)
	require.Equal(t, SYNFrameLen, n)
	require.NoError(t, ParseFrame(buf[:n], true, &parsed))
	require.Equal(t, FlagSYN, parsed.Flags)

	n = tpl.BuildACK(buf[:], 8, 9, 2)
	require.NoError(t, ParseFrame(buf[:n], true, &parsed))
	require.Equal(t, FlagACK, parsed.Flags)
	require.Equal(t, uint32(8), parsed.Seq)
	require.Equal(t, uint32(9), parsed.Ack)

	n = tpl.BuildRST(buf[:], 8, 9, 3)
	require.NoError(t, ParseFrame(buf[:n], true, &parsed))
	require.Equal(t, FlagRST|FlagACK, parsed.Flags)
}

// A corrupted checksum must be rejected when verification is on and ignored
// when it is off, which is the documented escape hatch for middleboxes that
// rewrite headers.
func TestChecksumVerificationToggle(t *testing.T) {
	srcMAC, _ := net.ParseMAC("02:00:00:00:00:01")
	dstMAC, _ := net.ParseMAC("02:00:00:00:00:02")
	tpl := NewHeaderTemplate(srcMAC, dstMAC, [4]byte{10, 0, 0, 1}, [4]byte{10, 0, 0, 2}, 40000, 443)
	var buf [MaxFrameSize]byte
	copy(buf[FixedHeaderLen:], "hello")
	n, err := tpl.BuildDataFrame(buf[:], 5, 1, 2, 4)
	require.NoError(t, err)
	buf[FixedHeaderLen] ^= 0xFF

	var parsed ParsedFrame
	require.ErrorIs(t, ParseFrame(buf[:n], true, &parsed), ErrBadTCPChecksum)
	require.NoError(t, ParseFrame(buf[:n], false, &parsed))

	copy(buf[FixedHeaderLen:], "hello")
	n, err = tpl.BuildDataFrame(buf[:], 5, 1, 2, 5)
	require.NoError(t, err)
	buf[EthHeaderLen+10] ^= 0xFF // IPv4 header checksum field
	require.ErrorIs(t, ParseFrame(buf[:n], true, &parsed), ErrBadIPv4Checksum)
}

// Rejects structural garbage instead of reading out of bounds.
func TestParseRejectsMalformed(t *testing.T) {
	var parsed ParsedFrame
	require.Error(t, ParseFrame(nil, false, &parsed))
	require.Error(t, ParseFrame(make([]byte, EthHeaderLen), false, &parsed))

	srcMAC, _ := net.ParseMAC("02:00:00:00:00:01")
	dstMAC, _ := net.ParseMAC("02:00:00:00:00:02")
	tpl := NewHeaderTemplate(srcMAC, dstMAC, [4]byte{10, 0, 0, 1}, [4]byte{10, 0, 0, 2}, 1, 2)
	var buf [MaxFrameSize]byte
	copy(buf[FixedHeaderLen:], "payload")
	n, err := tpl.BuildDataFrame(buf[:], 7, 1, 2, 6)
	require.NoError(t, err)
	require.ErrorIs(t, ParseFrame(buf[:n-1], false, &parsed), ErrBadIPv4Header)

	var nonIP [EthHeaderLen]byte
	nonIP[12], nonIP[13] = 0x86, 0xDD
	require.ErrorIs(t, ParseFrame(nonIP[:], false, &parsed), ErrNotIPv4)
}

// VLAN-tagged frames shift every offset by four bytes; a parse that ignores
// the tag reads the wrong ports.
func TestParseVLAN(t *testing.T) {
	srcMAC, _ := net.ParseMAC("02:00:00:00:00:01")
	dstMAC, _ := net.ParseMAC("02:00:00:00:00:02")
	tpl := NewHeaderTemplate(srcMAC, dstMAC, [4]byte{10, 0, 0, 1}, [4]byte{10, 0, 0, 2}, 40000, 443)
	var buf [MaxFrameSize]byte
	copy(buf[FixedHeaderLen:], "vlan")
	n, err := tpl.BuildDataFrame(buf[:], 4, 1, 2, 7)
	require.NoError(t, err)

	var tagged [MaxFrameSize]byte
	copy(tagged[:12], buf[:12])
	tagged[12], tagged[13] = byte(EtherTypeVLAN>>8), byte(EtherTypeVLAN&0xFF)
	// 802.1Q: after the VLAN TPID come the TCI (2B) and the inner ethertype (2B).
	tagged[16], tagged[17] = byte(EtherTypeIPv4>>8), byte(EtherTypeIPv4&0xFF)
	tagged[14], tagged[15] = 0x00, 0x64 // TC/PRI + VLAN ID 100
	copy(tagged[EthHeaderLen+VLANHeaderLen:], buf[EthHeaderLen:n])
	taggedLen := n + VLANHeaderLen

	var parsed ParsedFrame
	require.NoError(t, ParseFrame(tagged[:taggedLen], false, &parsed))
	require.Equal(t, uint16(443), parsed.DstPort)
	require.Equal(t, []byte("vlan"), parsed.Payload)
}

// The header template is shared across goroutines by the mux; building must
// not mutate it.
func TestHeaderTemplateIsReadOnly(t *testing.T) {
	srcMAC, _ := net.ParseMAC("02:00:00:00:00:01")
	dstMAC, _ := net.ParseMAC("02:00:00:00:00:02")
	tpl := NewHeaderTemplate(srcMAC, dstMAC, [4]byte{10, 0, 0, 1}, [4]byte{10, 0, 0, 2}, 1, 2)
	before := tpl.hdr
	var buf [MaxFrameSize]byte
	tpl.BuildSYN(buf[:], 1, 1)
	tpl.BuildACK(buf[:], 1, 1, 2)
	_, _ = tpl.BuildDataFrame(buf[:], 1, 1, 1, 3)
	require.Equal(t, before, tpl.hdr)
	require.Equal(t, hex.EncodeToString(before[:]), hex.EncodeToString(tpl.hdr[:]))
}
