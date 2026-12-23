//go:build linux && (with_kcp_over_tcp || with_udpx)

// Adapted from filefox/kcp-over-tcp (AGPL-3.0). Local imports and build constraints.
package rawlink

import (
	"fmt"
	"net"
	"net/netip"
)

// RawLink abstracts L2 Ethernet frame capture and injection (AF_PACKET/BPF/libpcap/Npcap or MockLink).
type RawLink interface {
	ZeroCopyReadPacketData() ([]byte, error)
	WritePacketData(data []byte) error
	Close() error
}

// NetEnv holds resolved local interface, IP (IPv4 or IPv6), MAC, and next-hop gateway addresses.
type NetEnv struct {
	InterfaceName string
	LocalIP       netip.Addr
	LocalMAC      [6]byte
	GatewayIP     netip.Addr
	GatewayMAC    [6]byte
}

// RemotePeer identifies a remote Fake-TCP server endpoint (IPv4/IPv6 + port).
type RemotePeer struct {
	RemoteIP netip.Addr
	Port     uint16
}

// FilterSpec describes the Fake-TCP flow to capture in the kernel BPF filter.
// When Peers is non-empty on a client FilterSpec, the filter matches all listed
// RemotePeer endpoints sharing LocalIP on the same interface.
type FilterSpec struct {
	IsServer  bool
	DualStack bool // server mode: capture both IPv4 and IPv6 TCP packets to Port
	LocalIP   netip.Addr
	RemoteIP  netip.Addr
	Port      uint16
	Peers     []RemotePeer
}

// IsIPv6 reports whether this FilterSpec targets IPv6 traffic.
func (s FilterSpec) IsIPv6() bool {
	if s.LocalIP.IsValid() {
		return s.LocalIP.Unmap().Is6()
	}
	if s.RemoteIP.IsValid() {
		return s.RemoteIP.Unmap().Is6()
	}
	for _, p := range s.Peers {
		if p.RemoteIP.IsValid() {
			return p.RemoteIP.Unmap().Is6()
		}
	}
	return false
}

func (s FilterSpec) clientPeers() []RemotePeer {
	if len(s.Peers) > 0 {
		out := make([]RemotePeer, 0, len(s.Peers))
		seen := make(map[RemotePeer]struct{}, len(s.Peers))
		for _, p := range s.Peers {
			if p.Port == 0 || !p.RemoteIP.IsValid() {
				continue
			}
			p.RemoteIP = p.RemoteIP.Unmap()
			if _, ok := seen[p]; !ok {
				seen[p] = struct{}{}
				out = append(out, p)
			}
		}
		if len(out) > 0 {
			return out
		}
	}
	if s.RemoteIP.IsValid() || s.Port != 0 {
		return []RemotePeer{{RemoteIP: s.RemoteIP.Unmap(), Port: s.Port}}
	}
	return nil
}

func (s FilterSpec) BPFString() string {
	if s.IsServer {
		if s.DualStack {
			return BuildDualStackServerBPF(s.Port)
		}
		return BuildServerBPF(s.LocalIP, s.Port)
	}
	peers := s.clientPeers()
	if len(peers) == 1 {
		return BuildClientBPF(s.LocalIP, peers[0].RemoteIP, peers[0].Port)
	}
	return BuildClientMultiBPF(s.LocalIP, peers)
}

func formatIP(ip netip.Addr) string {
	if !ip.IsValid() {
		return "0.0.0.0"
	}
	return ip.Unmap().String()
}

// BuildDualStackServerBPF constructs a libpcap BPF filter capturing both IPv4 and IPv6
// Fake-TCP packets destined to listenPort.
func BuildDualStackServerBPF(listenPort uint16) string {
	return fmt.Sprintf("(tcp and dst port %d) or (ip6 and tcp and dst port %d)", listenPort, listenPort)
}

// BuildServerBPF constructs a kernel BPF filter capturing only Fake-TCP packets
// destined to the server's listen IP (IPv4 or IPv6) and port.
func BuildServerBPF(listenIP netip.Addr, listenPort uint16) string {
	if listenIP.IsValid() {
		listenIP = listenIP.Unmap()
	}
	if listenIP.IsValid() && listenIP.Is6() {
		if listenIP.IsUnspecified() {
			return fmt.Sprintf("ip6 and tcp and dst port %d", listenPort)
		}
		return fmt.Sprintf("ip6 and tcp and dst host %s and dst port %d", listenIP.String(), listenPort)
	}
	if !listenIP.IsValid() || listenIP.IsUnspecified() {
		return fmt.Sprintf("tcp and dst port %d", listenPort)
	}
	return fmt.Sprintf("tcp and dst host %s and dst port %d", listenIP.String(), listenPort)
}

// BuildClientBPF constructs a kernel BPF filter capturing only Fake-TCP packets
// coming from the server IP:port to this host's local IP.
func BuildClientBPF(localIP, serverIP netip.Addr, serverPort uint16) string {
	localIP = localIP.Unmap()
	serverIP = serverIP.Unmap()
	prefix := "tcp"
	if localIP.Is6() || serverIP.Is6() {
		prefix = "ip6 and tcp"
	}
	return fmt.Sprintf("%s and src host %s and src port %d and dst host %s",
		prefix, formatIP(serverIP), serverPort, formatIP(localIP))
}

// BuildClientMultiBPF constructs a kernel BPF filter capturing Fake-TCP packets
// from any of the listed remote servers to this host's local IP.
func BuildClientMultiBPF(localIP netip.Addr, peers []RemotePeer) string {
	if len(peers) == 1 {
		return BuildClientBPF(localIP, peers[0].RemoteIP, peers[0].Port)
	}
	localIP = localIP.Unmap()
	prefix := "tcp"
	if localIP.Is6() || (len(peers) > 0 && peers[0].RemoteIP.Is6()) {
		prefix = "ip6 and tcp"
	}
	out := fmt.Sprintf("%s and dst host %s and (", prefix, formatIP(localIP))
	for i, p := range peers {
		if i > 0 {
			out += " or "
		}
		out += fmt.Sprintf("(src host %s and src port %d)", formatIP(p.RemoteIP), p.Port)
	}
	out += ")"
	return out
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

func parseOverrideIP(s string) (netip.Addr, error) {
	ip, err := netip.ParseAddr(s)
	if err != nil || ip.Zone() != "" {
		return netip.Addr{}, fmt.Errorf("invalid IP %q", s)
	}
	return ip.Unmap(), nil
}

func interfaceIPv4(iface *net.Interface) (netip.Addr, error) {
	addrs, err := iface.Addrs()
	if err != nil {
		return netip.Addr{}, err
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
			var b [4]byte
			copy(b[:], ip4)
			return netip.AddrFrom4(b), nil
		}
	}
	return netip.Addr{}, fmt.Errorf("no IPv4 address on interface %s", iface.Name)
}

func interfaceHasIP(iface *net.Interface, want netip.Addr) bool {
	want = want.Unmap()
	addrs, err := iface.Addrs()
	if err != nil {
		return false
	}
	for _, a := range addrs {
		var ip net.IP
		switch v := a.(type) {
		case *net.IPNet:
			ip = v.IP
		case *net.IPAddr:
			ip = v.IP
		}
		if addr, ok := netip.AddrFromSlice(ip); ok && addr.Unmap() == want {
			return true
		}
	}
	return false
}

// interfaceIPv6 picks the best IPv6 address on iface (preferring global unicast,
// then ULA/private, and only falling back to link-local when allowLinkLocal is true).
func interfaceIPv6(iface *net.Interface, allowLinkLocal bool) (netip.Addr, error) {
	addrs, err := iface.Addrs()
	if err != nil {
		return netip.Addr{}, err
	}
	var ula, linkLocal netip.Addr
	for _, a := range addrs {
		var ip net.IP
		switch v := a.(type) {
		case *net.IPNet:
			ip = v.IP
		case *net.IPAddr:
			ip = v.IP
		}
		addr, ok := netip.AddrFromSlice(ip)
		if !ok {
			continue
		}
		addr = addr.Unmap()
		if !addr.Is6() || addr.IsLoopback() || addr.IsMulticast() || addr.IsUnspecified() {
			continue
		}
		if addr.IsGlobalUnicast() && !addr.IsPrivate() {
			return addr, nil
		}
		if addr.IsPrivate() && !ula.IsValid() {
			ula = addr
		}
		if addr.IsLinkLocalUnicast() && !linkLocal.IsValid() {
			linkLocal = addr
		}
	}
	if ula.IsValid() {
		return ula, nil
	}
	if allowLinkLocal && linkLocal.IsValid() {
		return linkLocal, nil
	}
	return netip.Addr{}, fmt.Errorf("no usable IPv6 address on interface %s", iface.Name)
}

// probeLocalIPv6 asks the OS kernel (RFC 6724) which source IPv6 address it selects
// when reaching probeTarget, and verifies that the address belongs to iface (when non-nil).
func probeLocalIPv6(probeTarget netip.Addr, iface *net.Interface) (netip.Addr, bool) {
	if !probeTarget.IsValid() || !probeTarget.Is6() || probeTarget.IsUnspecified() {
		probeTarget = netip.MustParseAddr("2001:4860:4860::8888")
	}
	dialAddr := probeTarget
	if dialAddr.IsLinkLocalUnicast() && iface != nil {
		dialAddr = dialAddr.WithZone(iface.Name)
	}
	conn, err := net.Dial("udp6", net.JoinHostPort(dialAddr.String(), "9"))
	if err != nil {
		return netip.Addr{}, false
	}
	defer conn.Close()
	ua, ok := conn.LocalAddr().(*net.UDPAddr)
	if !ok || ua == nil {
		return netip.Addr{}, false
	}
	local, ok := netip.AddrFromSlice(ua.IP)
	if !ok {
		return netip.Addr{}, false
	}
	local = local.Unmap()
	if !local.Is6() || local.IsUnspecified() {
		return netip.Addr{}, false
	}
	if iface != nil && !interfaceHasIP(iface, local) {
		return netip.Addr{}, false
	}
	return local, true
}

var ErrLinkClosed = net.ErrClosed
