//go:build linux && (with_kcp_over_tcp || with_udpx)

// Adapted from filefox/kcp-over-tcp v1.0.0 (AGPL-3.0), 2026-12-16. Local imports and build constraints.
package rawlink

import (
	"fmt"
	"net"
)

// RawLink abstracts L2 Ethernet frame capture and injection (libpcap/Npcap or MockLink).
type RawLink interface {
	ZeroCopyReadPacketData() ([]byte, error)
	WritePacketData(data []byte) error
	Close() error
}

// NetEnv holds resolved local interface, IPv4, MAC, and next-hop gateway addresses.
type NetEnv struct {
	InterfaceName string
	LocalIP       [4]byte
	LocalMAC      [6]byte
	GatewayIP     [4]byte
	GatewayMAC    [6]byte
}

// FilterSpec describes the Fake-TCP flow to capture in the kernel BPF filter.
type FilterSpec struct {
	IsServer bool
	LocalIP  [4]byte
	RemoteIP [4]byte
	Port     uint16
}

func (s FilterSpec) BPFString() string {
	if s.IsServer {
		return BuildServerBPF(s.LocalIP, s.Port)
	}
	return BuildClientBPF(s.LocalIP, s.RemoteIP, s.Port)
}

func formatIPv4(ip [4]byte) string {
	return net.IP(ip[:]).String()
}

// BuildServerBPF constructs a kernel BPF filter capturing only Fake-TCP packets
// destined to the server's listen IP and port.
func BuildServerBPF(listenIP [4]byte, listenPort uint16) string {
	if listenIP == ([4]byte{}) {
		return fmt.Sprintf("tcp and dst port %d", listenPort)
	}
	return fmt.Sprintf("tcp and dst host %s and dst port %d", formatIPv4(listenIP), listenPort)
}

// BuildClientBPF constructs a kernel BPF filter capturing only Fake-TCP packets
// coming from the server IP:port to this host's local IP.
func BuildClientBPF(localIP, serverIP [4]byte, serverPort uint16) string {
	return fmt.Sprintf("tcp and src host %s and src port %d and dst host %s",
		formatIPv4(serverIP), serverPort, formatIPv4(localIP))
}

func parseOverrideMAC(s string) ([6]byte, error) {
	var out [6]byte
	mac, err := net.ParseMAC(s)
	if err != nil || len(mac) != 6 {
		return out, fmt.Errorf("invalid MAC %q", s)
	}
	copy(out[:], mac)
	return out, nil
}

func parseOverrideIPv4(s string) ([4]byte, error) {
	var out [4]byte
	ip := net.ParseIP(s)
	if ip == nil || ip.To4() == nil {
		return out, fmt.Errorf("invalid IPv4 %q", s)
	}
	copy(out[:], ip.To4())
	return out, nil
}

func interfaceIPv4(iface *net.Interface) ([4]byte, error) {
	var out [4]byte
	addrs, err := iface.Addrs()
	if err != nil {
		return out, err
	}
	for _, a := range addrs {
		var ip net.IP
		switch v := a.(type) {
		case *net.IPNet:
			ip = v.IP
		case *net.IPAddr:
			ip = v.IP
		}
		if ip4 := ip.To4(); ip4 != nil {
			copy(out[:], ip4)
			return out, nil
		}
	}
	return out, fmt.Errorf("no IPv4 address on interface %s", iface.Name)
}

var ErrLinkClosed = net.ErrClosed
