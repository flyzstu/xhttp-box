//go:build linux && (with_kcp_over_tcp || with_udpx)

// Adapted from filefox/kcp-over-tcp v1.0.0 (AGPL-3.0), 2026-12-16. Local imports and build constraints.
package rawlink

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"runtime"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

func htons(v uint16) uint16 {
	return (v << 8) | (v >> 8)
}

// buildAFPacketBPF compiles a minimal kernel cBPF program filtering only the
// target Fake-TCP IPv4, IPv6, or dual-stack IPv4+IPv6 TCP flow.
func buildAFPacketBPF(spec FilterSpec) []unix.SockFilter {
	if spec.IsServer && spec.DualStack {
		return buildAFPacketBPFDualStackServer(spec.Port)
	}
	if spec.IsIPv6() {
		return buildAFPacketBPFV6(spec)
	}
	return buildAFPacketBPFV4(spec)
}

func buildAFPacketBPFDualStackServer(port uint16) []unix.SockFilter {
	p := uint32(port)
	return []unix.SockFilter{
		{Code: unix.BPF_LD | unix.BPF_H | unix.BPF_ABS, K: 12},                     // (0) EtherType
		{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jt: 0, Jf: 7, K: 0x0800},  // (1) IPv4? else -> (9)
		{Code: unix.BPF_LD | unix.BPF_B | unix.BPF_ABS, K: 23},                     // (2) IPv4 proto
		{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jt: 0, Jf: 11, K: 6},      // (3) TCP? else -> drop (15)
		{Code: unix.BPF_LD | unix.BPF_H | unix.BPF_ABS, K: 20},                     // (4) IPv4 frag flags/offset
		{Code: unix.BPF_JMP | unix.BPF_JSET | unix.BPF_K, Jt: 9, Jf: 0, K: 0x1fff}, // (5) fragmented? -> drop (15)
		{Code: unix.BPF_LDX | unix.BPF_B | unix.BPF_MSH, K: 14},                    // (6) X = IPv4 IHL
		{Code: unix.BPF_LD | unix.BPF_H | unix.BPF_IND, K: 16},                     // (7) TCP dst port
		{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jt: 5, Jf: 6, K: p},       // (8) == port -> accept (14) else drop (15)
		{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jt: 0, Jf: 5, K: 0x86DD},  // (9) IPv6? else -> drop (15)
		{Code: unix.BPF_LD | unix.BPF_B | unix.BPF_ABS, K: 20},                     // (10) IPv6 next header
		{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jt: 0, Jf: 3, K: 6},       // (11) TCP? else -> drop (15)
		{Code: unix.BPF_LD | unix.BPF_H | unix.BPF_ABS, K: 56},                     // (12) IPv6 TCP dst port
		{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jt: 0, Jf: 1, K: p},       // (13) == port -> accept (14) else drop (15)
		{Code: unix.BPF_RET | unix.BPF_K, K: 1600},                                 // (14) accept
		{Code: unix.BPF_RET | unix.BPF_K, K: 0},                                    // (15) drop
	}
}

func buildAFPacketBPFV4(spec FilterSpec) []unix.SockFilter {
	var f []unix.SockFilter
	const (
		jmpDrop   = 0xFE
		jmpAccept = 0xFF
	)

	// [0] EtherType == 0x0800 (IPv4)
	f = append(f,
		unix.SockFilter{Code: unix.BPF_LD | unix.BPF_H | unix.BPF_ABS, K: 12},
		unix.SockFilter{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jt: 0, Jf: jmpDrop, K: 0x0800},
	)
	// IPv4 Protocol == 6 (TCP) at offset 14+9=23
	f = append(f,
		unix.SockFilter{Code: unix.BPF_LD | unix.BPF_B | unix.BPF_ABS, K: 23},
		unix.SockFilter{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jt: 0, Jf: jmpDrop, K: 6},
	)

	if spec.IsServer {
		if spec.LocalIP.IsValid() && !spec.LocalIP.IsUnspecified() {
			ip4 := spec.LocalIP.Unmap().As4()
			dstIP := binary.BigEndian.Uint32(ip4[:])
			f = append(f,
				unix.SockFilter{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_ABS, K: 30},
				unix.SockFilter{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jt: 0, Jf: jmpDrop, K: dstIP},
			)
		}
		// Non-fragmented IPv4 check (Flags/FragOffset at 14+6=20, mask 0x1fff == 0)
		f = append(f,
			unix.SockFilter{Code: unix.BPF_LD | unix.BPF_H | unix.BPF_ABS, K: 20},
			unix.SockFilter{Code: unix.BPF_JMP | unix.BPF_JSET | unix.BPF_K, Jt: jmpDrop, Jf: 0, K: 0x1fff},
			unix.SockFilter{Code: unix.BPF_LDX | unix.BPF_B | unix.BPF_MSH, K: 14},
			unix.SockFilter{Code: unix.BPF_LD | unix.BPF_H | unix.BPF_IND, K: 16},
			unix.SockFilter{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jt: jmpAccept, Jf: jmpDrop, K: uint32(spec.Port)},
		)
		return finalizeAFPacketBPF(f, jmpAccept, jmpDrop)
	}

	if spec.LocalIP.IsValid() && !spec.LocalIP.IsUnspecified() {
		ip4 := spec.LocalIP.Unmap().As4()
		dstIP := binary.BigEndian.Uint32(ip4[:])
		f = append(f,
			unix.SockFilter{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_ABS, K: 30},
			unix.SockFilter{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jt: 0, Jf: jmpDrop, K: dstIP},
		)
	}
	// Non-fragmented IPv4 check + X = IPv4 header length
	f = append(f,
		unix.SockFilter{Code: unix.BPF_LD | unix.BPF_H | unix.BPF_ABS, K: 20},
		unix.SockFilter{Code: unix.BPF_JMP | unix.BPF_JSET | unix.BPF_K, Jt: jmpDrop, Jf: 0, K: 0x1fff},
		unix.SockFilter{Code: unix.BPF_LDX | unix.BPF_B | unix.BPF_MSH, K: 14},
	)

	peers := spec.clientPeers()
	// Keep cBPF jump offsets strictly within uint8 bounds (<254 insns); >50 peers fall back to localIP+TCP match.
	if len(peers) == 0 || len(peers) > 50 {
		return finalizeAFPacketBPF(f, jmpAccept, jmpDrop)
	}
	for idx, p := range peers {
		r4 := p.RemoteIP.Unmap().As4()
		srcIP := binary.BigEndian.Uint32(r4[:])
		isLast := idx == len(peers)-1
		jfSrc := uint8(2)
		jfPort := uint8(0)
		if isLast {
			jfSrc = jmpDrop
			jfPort = jmpDrop
		}
		f = append(f,
			unix.SockFilter{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_ABS, K: 26},
			unix.SockFilter{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jt: 0, Jf: jfSrc, K: srcIP},
			unix.SockFilter{Code: unix.BPF_LD | unix.BPF_H | unix.BPF_IND, K: 14},
			unix.SockFilter{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jt: jmpAccept, Jf: jfPort, K: uint32(p.Port)},
		)
	}
	return finalizeAFPacketBPF(f, jmpAccept, jmpDrop)
}

func buildAFPacketBPFV6(spec FilterSpec) []unix.SockFilter {
	var f []unix.SockFilter
	const (
		jmpDrop   = 0xFE
		jmpAccept = 0xFF
	)

	// EtherType == 0x86DD (IPv6)
	f = append(f,
		unix.SockFilter{Code: unix.BPF_LD | unix.BPF_H | unix.BPF_ABS, K: 12},
		unix.SockFilter{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jt: 0, Jf: jmpDrop, K: 0x86DD},
	)
	// IPv6 Next Header == 6 (TCP) at offset 14+6=20
	f = append(f,
		unix.SockFilter{Code: unix.BPF_LD | unix.BPF_B | unix.BPF_ABS, K: 20},
		unix.SockFilter{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jt: 0, Jf: jmpDrop, K: 6},
	)

	appendIPv6Match := func(baseOff uint32, ip16 [16]byte, jfWord [4]uint8) {
		for w := range 4 {
			val := binary.BigEndian.Uint32(ip16[w*4 : w*4+4])
			f = append(f,
				unix.SockFilter{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_ABS, K: baseOff + uint32(w*4)},
				unix.SockFilter{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jt: 0, Jf: jfWord[w], K: val},
			)
		}
	}

	if spec.IsServer {
		if spec.LocalIP.IsValid() && !spec.LocalIP.IsUnspecified() {
			// IPv6 DstAddr at offset 14+24=38
			appendIPv6Match(38, spec.LocalIP.Unmap().As16(), [4]uint8{jmpDrop, jmpDrop, jmpDrop, jmpDrop})
		}
		// TCP DstPort at offset 14+40+2=56
		f = append(f,
			unix.SockFilter{Code: unix.BPF_LD | unix.BPF_H | unix.BPF_ABS, K: 56},
			unix.SockFilter{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jt: jmpAccept, Jf: jmpDrop, K: uint32(spec.Port)},
		)
		return finalizeAFPacketBPF(f, jmpAccept, jmpDrop)
	}

	// Client mode: match IPv6 DstAddr == LocalIP at offset 38
	if spec.LocalIP.IsValid() && !spec.LocalIP.IsUnspecified() {
		appendIPv6Match(38, spec.LocalIP.Unmap().As16(), [4]uint8{jmpDrop, jmpDrop, jmpDrop, jmpDrop})
	}

	peers := spec.clientPeers()
	// Each IPv6 peer check emits 10 instructions (8 for SrcAddr + 2 for SrcPort);
	// keep total program < 254 insns so uint8 cBPF jump offsets never overflow.
	if len(peers) == 0 || len(peers) > 20 {
		return finalizeAFPacketBPF(f, jmpAccept, jmpDrop)
	}

	for idx, p := range peers {
		isLast := idx == len(peers)-1
		jfWords := [4]uint8{8, 6, 4, 2}
		jfPort := uint8(0)
		if isLast {
			jfWords = [4]uint8{jmpDrop, jmpDrop, jmpDrop, jmpDrop}
			jfPort = jmpDrop
		}
		// IPv6 SrcAddr at offset 14+8=22
		appendIPv6Match(22, p.RemoteIP.Unmap().As16(), jfWords)
		// TCP SrcPort at offset 14+40+0=54
		f = append(f,
			unix.SockFilter{Code: unix.BPF_LD | unix.BPF_H | unix.BPF_ABS, K: 54},
			unix.SockFilter{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jt: jmpAccept, Jf: jfPort, K: uint32(p.Port)},
		)
	}

	return finalizeAFPacketBPF(f, jmpAccept, jmpDrop)
}

func finalizeAFPacketBPF(f []unix.SockFilter, jmpAccept, jmpDrop uint8) []unix.SockFilter {
	acceptIdx := len(f)
	dropIdx := acceptIdx + 1
	f = append(f,
		unix.SockFilter{Code: unix.BPF_RET | unix.BPF_K, K: 1600},
		unix.SockFilter{Code: unix.BPF_RET | unix.BPF_K, K: 0},
	)

	// Resolve placeholder jump offsets relative to next instruction (i+1).
	for i := range acceptIdx {
		switch f[i].Jt {
		case jmpAccept:
			f[i].Jt = uint8(acceptIdx - (i + 1))
		case jmpDrop:
			f[i].Jt = uint8(dropIdx - (i + 1))
		}
		switch f[i].Jf {
		case jmpAccept:
			f[i].Jf = uint8(acceptIdx - (i + 1))
		case jmpDrop:
			f[i].Jf = uint8(dropIdx - (i + 1))
		}
	}
	return f
}

type afPacketLink struct {
	fdMu    sync.RWMutex
	fd      int
	ifindex int
	rxBuf   [1600]byte

	closed atomic.Bool
}

// OpenLive opens a pure-Go zero-CGO Linux AF_PACKET raw Ethernet socket with a
// kernel-attached cBPF filter and 8MB socket buffers.
func OpenLive(ifaceName string, spec FilterSpec) (RawLink, error) {
	iface, err := net.InterfaceByName(ifaceName)
	if err != nil {
		return nil, fmt.Errorf("interface %q: %w", ifaceName, err)
	}

	proto := htons(unix.ETH_P_ALL)
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_CLOEXEC, int(proto))
	if err != nil {
		return nil, fmt.Errorf("AF_PACKET socket: %w", err)
	}
	ok := false
	defer func() {
		if !ok {
			_ = unix.Close(fd)
		}
	}()

	// Attach kernel cBPF filter BEFORE binding so unrelated traffic never enters the socket queue.
	prog := buildAFPacketBPF(spec)
	fprog := unix.SockFprog{
		Len:    uint16(len(prog)),
		Filter: &prog[0],
	}
	if err := unix.SetsockoptSockFprog(fd, unix.SOL_SOCKET, unix.SO_ATTACH_FILTER, &fprog); err != nil {
		return nil, fmt.Errorf("SO_ATTACH_FILTER: %w", err)
	}

	// Best-effort large kernel RX/TX buffers to sustain high PPS bursts without drops.
	_ = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUFFORCE, 8*1024*1024)
	_ = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_SNDBUFFORCE, 8*1024*1024)
	_ = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUF, 8*1024*1024)
	_ = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_SNDBUF, 8*1024*1024)

	// Bounded recv timeout so Close() promptly unblocks ZeroCopyReadPacketData.
	tv := unix.Timeval{Sec: 0, Usec: 100_000}
	if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv); err != nil {
		return nil, fmt.Errorf("SO_RCVTIMEO: %w", err)
	}

	sll := unix.SockaddrLinklayer{
		Protocol: proto,
		Ifindex:  iface.Index,
	}
	if err := unix.Bind(fd, &sll); err != nil {
		return nil, fmt.Errorf("AF_PACKET bind(%q): %w", ifaceName, err)
	}

	ok = true
	return &afPacketLink{
		fd:      fd,
		ifindex: iface.Index,
	}, nil
}

func (a *afPacketLink) ZeroCopyReadPacketData() ([]byte, error) {
	bufLen := uintptr(len(a.rxBuf))
	for {
		a.fdMu.RLock()
		if a.closed.Load() || a.fd < 0 {
			a.fdMu.RUnlock()
			return nil, io.EOF
		}
		n, _, errno := syscall.Syscall6(unix.SYS_RECVFROM, uintptr(a.fd), uintptr(unsafe.Pointer(&a.rxBuf[0])), bufLen, 0, 0, 0)
		a.fdMu.RUnlock()
		if errno == 0 {
			return a.rxBuf[:n], nil
		}
		if errno == syscall.EAGAIN || errno == syscall.EWOULDBLOCK || errno == syscall.EINTR {
			continue
		}
		if a.closed.Load() {
			return nil, io.EOF
		}
		return nil, errno
	}
}

func (a *afPacketLink) WritePacketData(data []byte) error {
	if a.closed.Load() {
		return ErrLinkClosed
	}
	// AF_PACKET sendto is thread-safe in the kernel, but keep writeMu minimal or
	// directly use raw syscall without allocating a Sockaddr interface!
	var rsa unix.RawSockaddrLinklayer
	rsa.Family = unix.AF_PACKET
	rsa.Ifindex = int32(a.ifindex)

	rsaLen := uintptr(unsafe.Sizeof(rsa))

	for attempt := range 4 {
		a.fdMu.RLock()
		if a.closed.Load() || a.fd < 0 {
			a.fdMu.RUnlock()
			return ErrLinkClosed
		}
		_, _, errno := syscall.Syscall6(
			unix.SYS_SENDTO,
			uintptr(a.fd),
			uintptr(unsafe.Pointer(unsafe.SliceData(data))),
			uintptr(len(data)),
			uintptr(unix.MSG_DONTWAIT),
			uintptr(unsafe.Pointer(&rsa)),
			rsaLen,
		)
		a.fdMu.RUnlock()
		if errno == 0 {
			return nil
		}
		if errno == syscall.EAGAIN || errno == syscall.EWOULDBLOCK || errno == syscall.ENOBUFS {
			if a.closed.Load() {
				return ErrLinkClosed
			}
			if attempt == 0 {
				runtime.Gosched()
			} else {
				time.Sleep(time.Duration(attempt) * 200 * time.Microsecond)
			}
			continue
		}
		if errno == syscall.EINTR {
			continue
		}
		if a.closed.Load() {
			return ErrLinkClosed
		}
		return errno
	}
	// Best-effort L2 tail drop under extreme TX saturation; KCP ARQ recovers cleanly.
	return nil
}

func (a *afPacketLink) Close() error {
	if a.closed.Swap(true) {
		return nil
	}
	a.fdMu.Lock()
	fd := a.fd
	a.fd = -1
	var err error
	if fd >= 0 {
		err = unix.Close(fd)
	}
	a.fdMu.Unlock()
	return err
}
