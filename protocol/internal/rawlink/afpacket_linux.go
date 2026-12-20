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
// target Fake-TCP IPv4/TCP flow (with dynamic IPv4 IHL handling).
func buildAFPacketBPF(spec FilterSpec) []unix.SockFilter {
	var f []unix.SockFilter
	// Helper to append jump placeholders resolved at the end to accept/drop.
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
		if spec.LocalIP != ([4]byte{}) {
			dstIP := binary.BigEndian.Uint32(spec.LocalIP[:])
			f = append(f,
				unix.SockFilter{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_ABS, K: 30},
				unix.SockFilter{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jt: 0, Jf: jmpDrop, K: dstIP},
			)
		}
	} else {
		srcIP := binary.BigEndian.Uint32(spec.RemoteIP[:])
		dstIP := binary.BigEndian.Uint32(spec.LocalIP[:])
		f = append(f,
			unix.SockFilter{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_ABS, K: 26},
			unix.SockFilter{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jt: 0, Jf: jmpDrop, K: srcIP},
			unix.SockFilter{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_ABS, K: 30},
			unix.SockFilter{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jt: 0, Jf: jmpDrop, K: dstIP},
		)
	}

	// Non-fragmented IPv4 check (Flags/FragOffset at 14+6=20, mask 0x1fff == 0)
	f = append(f,
		unix.SockFilter{Code: unix.BPF_LD | unix.BPF_H | unix.BPF_ABS, K: 20},
		unix.SockFilter{Code: unix.BPF_JMP | unix.BPF_JSET | unix.BPF_K, Jt: jmpDrop, Jf: 0, K: 0x1fff},
	)

	// X = 4 * (byte[14] & 0x0f) = IPv4 header length
	f = append(f,
		unix.SockFilter{Code: unix.BPF_LDX | unix.BPF_B | unix.BPF_MSH, K: 14},
	)

	// TCP port match: server checks dst port [X+16], client checks src port [X+14]
	portOff := uint32(14)
	if spec.IsServer {
		portOff = 16
	}
	f = append(f,
		unix.SockFilter{Code: unix.BPF_LD | unix.BPF_H | unix.BPF_IND, K: portOff},
		unix.SockFilter{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jt: jmpAccept, Jf: jmpDrop, K: uint32(spec.Port)},
	)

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
