//go:build linux && (with_kcp_over_tcp || with_udpx)

// Adapted from filefox/kcp-over-tcp v1.0.0 (AGPL-3.0), 2026-12-16. Local imports and build constraints.
package socks5

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
)

const (
	ProtoVer byte = 0x01
	CmdTCP   byte = 0x01
	CmdUDP   byte = 0x02

	AddrIPv4   byte = 0x01
	AddrDomain byte = 0x03
	AddrIPv6   byte = 0x04

	MaxUDPPayload = 65507
)

var (
	ErrUnsupportedVersion = errors.New("unsupported subprotocol version")
	ErrUnsupportedCommand = errors.New("unsupported subprotocol command")
	ErrUnsupportedAddr    = errors.New("unsupported address type")
	ErrUDPPayloadTooLarge = errors.New("udp payload exceeds max size")
	ErrBufferTooSmall     = errors.New("udp read buffer too small")
	ErrUDPFragmented      = errors.New("fragmented socks5 udp datagrams are not supported")
	ErrNoDatagram         = errors.New("no udp datagram available")
)

func encodeAddress(dst []byte, addr string) ([]byte, error) {
	if addr == "" {
		return append(dst, AddrIPv4, 0, 0, 0, 0, 0, 0), nil
	}
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("split host:port %q: %w", addr, err)
	}
	portNum, err := strconv.Atoi(portStr)
	if err != nil || portNum < 0 || portNum > 65535 {
		return nil, fmt.Errorf("invalid port %q", portStr)
	}
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			dst = append(dst, AddrIPv4)
			dst = append(dst, ip4...)
		} else {
			dst = append(dst, AddrIPv6)
			dst = append(dst, ip.To16()...)
		}
	} else {
		if len(host) == 0 || len(host) > 255 {
			return nil, fmt.Errorf("invalid domain length %d", len(host))
		}
		dst = append(dst, AddrDomain, byte(len(host)))
		dst = append(dst, host...)
	}
	var p [2]byte
	binary.BigEndian.PutUint16(p[:], uint16(portNum))
	dst = append(dst, p[:]...)
	return dst, nil
}

func readAddress(r io.Reader) (string, error) {
	var atyp [1]byte
	if _, err := io.ReadFull(r, atyp[:]); err != nil {
		return "", err
	}
	var host string
	switch atyp[0] {
	case AddrIPv4:
		var ip [4]byte
		if _, err := io.ReadFull(r, ip[:]); err != nil {
			return "", err
		}
		host = net.IP(ip[:]).String()
	case AddrIPv6:
		var ip [16]byte
		if _, err := io.ReadFull(r, ip[:]); err != nil {
			return "", err
		}
		host = net.IP(ip[:]).String()
	case AddrDomain:
		var ln [1]byte
		if _, err := io.ReadFull(r, ln[:]); err != nil {
			return "", err
		}
		dom := make([]byte, ln[0])
		if _, err := io.ReadFull(r, dom); err != nil {
			return "", err
		}
		host = string(dom)
	default:
		return "", fmt.Errorf("%w: 0x%02x", ErrUnsupportedAddr, atyp[0])
	}
	var portBuf [2]byte
	if _, err := io.ReadFull(r, portBuf[:]); err != nil {
		return "", err
	}
	port := binary.BigEndian.Uint16(portBuf[:])
	return net.JoinHostPort(host, strconv.Itoa(int(port))), nil
}

// WriteStreamHeader writes [1B Ver=0x01][1B Cmd][1B AddrType][Addr][2B Port].
func WriteStreamHeader(w io.Writer, cmd byte, addr string) error {
	if cmd != CmdTCP && cmd != CmdUDP {
		return fmt.Errorf("%w: 0x%02x", ErrUnsupportedCommand, cmd)
	}
	buf := make([]byte, 0, 2+260)
	buf = append(buf, ProtoVer, cmd)
	var err error
	buf, err = encodeAddress(buf, addr)
	if err != nil {
		return err
	}
	_, err = w.Write(buf)
	return err
}

// ReadStreamHeader reads [1B Ver][1B Cmd][1B AddrType][Addr][2B Port].
func ReadStreamHeader(r io.Reader) (byte, string, error) {
	var hdr [2]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, "", err
	}
	if hdr[0] != ProtoVer {
		return 0, "", fmt.Errorf("%w: 0x%02x", ErrUnsupportedVersion, hdr[0])
	}
	if hdr[1] != CmdTCP && hdr[1] != CmdUDP {
		return 0, "", fmt.Errorf("%w: 0x%02x", ErrUnsupportedCommand, hdr[1])
	}
	addr, err := readAddress(r)
	if err != nil {
		return 0, "", err
	}
	return hdr[1], addr, nil
}

// WriteUDPFrame writes [2B PayloadLen][AddrType][Addr][2B Port][Payload].
func WriteUDPFrame(w io.Writer, addr string, payload []byte) error {
	if len(payload) > MaxUDPPayload {
		return fmt.Errorf("%w: %d > %d", ErrUDPPayloadTooLarge, len(payload), MaxUDPPayload)
	}
	buf := make([]byte, 2, 2+260+len(payload))
	binary.BigEndian.PutUint16(buf[0:2], uint16(len(payload)))
	var err error
	buf, err = encodeAddress(buf, addr)
	if err != nil {
		return err
	}
	buf = append(buf, payload...)
	_, err = w.Write(buf)
	return err
}

// ReadUDPFrame reads a length-prefixed UDP frame into buf and returns (addr, payloadSlice, err).
func ReadUDPFrame(r io.Reader, buf []byte) (string, []byte, error) {
	var lenBuf [2]byte
	if _, err := io.ReadFull(r, lenBuf[:]); err != nil {
		return "", nil, err
	}
	payloadLen := int(binary.BigEndian.Uint16(lenBuf[:]))
	if payloadLen > MaxUDPPayload {
		return "", nil, fmt.Errorf("%w: %d", ErrUDPPayloadTooLarge, payloadLen)
	}
	if payloadLen > len(buf) {
		return "", nil, fmt.Errorf("%w: need %d, have %d", ErrBufferTooSmall, payloadLen, len(buf))
	}
	addr, err := readAddress(r)
	if err != nil {
		return "", nil, err
	}
	if _, err := io.ReadFull(r, buf[:payloadLen]); err != nil {
		return "", nil, err
	}
	return addr, buf[:payloadLen], nil
}

// ErrNoData reports that a non-blocking read found no frame ready yet.
var ErrNoData = errors.New("no frame ready")

// UDPFrame is a frame read without blocking: Target is the address, Payload
// aliases the caller's buffer.
type UDPFrame struct {
	Target  string
	Payload []byte
}

// PacketReader is anything that can pump a length-prefixed datagram stream
// without blocking: faketcp connections hand over the tunnel's next frame
// instead, because a short deadline on their queue races the network.
type PacketReader interface {
	// ReadUDPFrameNonBlocking returns ErrNoData when no frame is queued.
	ReadUDPFrameNonBlocking(buf []byte) (UDPFrame, error)
	// NextReadSignal wakes a reader blocked in ReadUDPFrameNonBlocking once a
	// frame arrives, the peer goes away, or the poll interval passes. Each
	// call arms one signal; a signal must never be dropped, because nothing
	// else would wake the reader.
	NextReadSignal() <-chan struct{}
}

// ReadyWaiter returns the reader's next-read signal, or nil when the reader
// cannot provide one.
func ReadyWaiter(r io.Reader) <-chan struct{} {
	pr, ok := r.(PacketReader)
	if !ok {
		return nil
	}
	return pr.NextReadSignal()
}

// ReadUDPFrameIfReady reads one frame when the reader already has one queued
// and otherwise returns ErrNoData: every frame is length-prefixed and written
// whole, so a queued frame is complete on the first byte.
func ReadUDPFrameIfReady(r io.Reader, buf []byte) (UDPFrame, error) {
	pr, ok := r.(PacketReader)
	if !ok {
		var lenBuf [2]byte
		if _, err := io.ReadFull(r, lenBuf[:]); err != nil {
			return UDPFrame{}, err
		}
		return readUDPFrameBody(r, binary.BigEndian.Uint16(lenBuf[:]), buf)
	}
	return pr.ReadUDPFrameNonBlocking(buf)
}

func readUDPFrameBody(r io.Reader, payloadLen uint16, buf []byte) (UDPFrame, error) {
	if int(payloadLen) > MaxUDPPayload {
		return UDPFrame{}, fmt.Errorf("%w: %d", ErrUDPPayloadTooLarge, payloadLen)
	}
	if int(payloadLen) > len(buf) {
		return UDPFrame{}, fmt.Errorf("%w: need %d, have %d", ErrBufferTooSmall, payloadLen, len(buf))
	}
	addr, err := readAddress(r)
	if err != nil {
		return UDPFrame{}, err
	}
	if _, err := io.ReadFull(r, buf[:payloadLen]); err != nil {
		return UDPFrame{}, err
	}
	return UDPFrame{Target: addr, Payload: buf[:payloadLen]}, nil
}

// ParseSOCKS5UDPDatagram parses an RFC 1928 UDP request/reply datagram.
func ParseSOCKS5UDPDatagram(pkt []byte) (string, []byte, error) {
	if len(pkt) < 10 {
		return "", nil, io.ErrUnexpectedEOF
	}
	if pkt[2] != 0x00 {
		return "", nil, ErrUDPFragmented
	}
	off := 3
	atyp := pkt[off]
	off++
	var host string
	switch atyp {
	case AddrIPv4:
		if len(pkt) < off+4+2 {
			return "", nil, io.ErrUnexpectedEOF
		}
		host = net.IP(pkt[off : off+4]).String()
		off += 4
	case AddrIPv6:
		if len(pkt) < off+16+2 {
			return "", nil, io.ErrUnexpectedEOF
		}
		host = net.IP(pkt[off : off+16]).String()
		off += 16
	case AddrDomain:
		if len(pkt) < off+1 {
			return "", nil, io.ErrUnexpectedEOF
		}
		dlen := int(pkt[off])
		off++
		if len(pkt) < off+dlen+2 {
			return "", nil, io.ErrUnexpectedEOF
		}
		host = string(pkt[off : off+dlen])
		off += dlen
	default:
		return "", nil, fmt.Errorf("%w: 0x%02x", ErrUnsupportedAddr, atyp)
	}
	port := binary.BigEndian.Uint16(pkt[off : off+2])
	off += 2
	return net.JoinHostPort(host, strconv.Itoa(int(port))), pkt[off:], nil
}

// BuildSOCKS5UDPDatagram constructs an RFC 1928 UDP datagram into dst[:0].
func BuildSOCKS5UDPDatagram(dst []byte, target string, payload []byte) ([]byte, error) {
	if len(payload) > MaxUDPPayload {
		return nil, fmt.Errorf("%w: %d", ErrUDPPayloadTooLarge, len(payload))
	}
	dst = append(dst[:0], 0x00, 0x00, 0x00) // RSV(2B) + FRAG(0)
	var err error
	dst, err = encodeAddress(dst, target)
	if err != nil {
		return nil, err
	}
	dst = append(dst, payload...)
	return dst, nil
}
