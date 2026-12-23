//go:build linux && (with_kcp_over_tcp || with_udpx)

// Adapted from filefox/kcp-over-tcp (AGPL-3.0). Local imports and build constraints.
package rawlink

import (
	"bufio"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math/bits"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// parseProcHexIPv4 decodes the little-endian per-byte hex of /proc/net/route:
// 0102A8C0 is 192.168.2.1. Explicit byte assembly keeps it independent of host
// endianness.
func parseProcHexIPv4(hexStr string) ([4]byte, error) {
	var out [4]byte
	v, err := strconv.ParseUint(hexStr, 16, 32)
	if err != nil {
		return out, err
	}
	out[0], out[1], out[2], out[3] = byte(v), byte(v>>8), byte(v>>16), byte(v>>24)
	return out, nil
}

func parseProcHexIPv6(hexStr string) (netip.Addr, error) {
	if len(hexStr) != 32 {
		return netip.Addr{}, fmt.Errorf("invalid hex IPv6 length %d", len(hexStr))
	}
	var b [16]byte
	if _, err := hex.Decode(b[:], []byte(hexStr)); err != nil {
		return netip.Addr{}, err
	}
	return netip.AddrFrom16(b), nil
}

// onLink reports whether target sits inside one of iface's networks of matching address family.
func onLink(iface *net.Interface, target netip.Addr) bool {
	if !target.IsValid() {
		return false
	}
	target = target.Unmap()
	addrs, err := iface.Addrs()
	if err != nil {
		return false
	}
	for _, addr := range addrs {
		prefix, err := netip.ParsePrefix(addr.String())
		if err != nil || prefix.Addr().Unmap().Is6() != target.Is6() {
			continue
		}
		if prefix.Contains(target) {
			return true
		}
	}
	return false
}

// isLoopback reports whether ip is on 127.0.0.0/8 or ::1.
func isLoopback(ip netip.Addr) bool {
	return ip.IsValid() && ip.Unmap().IsLoopback()
}

type routeEntryV4 struct {
	iface   string
	dest    uint32
	gateway [4]byte
	mask    uint32
	metric  int
}

func readLinuxRoutesV4() ([]routeEntryV4, error) {
	f, err := os.Open("/proc/net/route")
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var routes []routeEntryV4
	sc := bufio.NewScanner(f)
	first := true
	for sc.Scan() {
		if first {
			first = false
			continue
		}
		fields := strings.Fields(sc.Text())
		if len(fields) < 8 {
			continue
		}
		flags, err := strconv.ParseUint(fields[3], 16, 32)
		if err != nil || (flags&0x1) == 0 {
			continue
		}
		destIP, err := parseProcHexIPv4(fields[1])
		if err != nil {
			continue
		}
		gwIP, err := parseProcHexIPv4(fields[2])
		if err != nil {
			continue
		}
		maskIP, err := parseProcHexIPv4(fields[7])
		if err != nil {
			continue
		}
		metric, _ := strconv.Atoi(fields[6])
		routes = append(routes, routeEntryV4{
			iface:   fields[0],
			dest:    binary.BigEndian.Uint32(destIP[:]),
			gateway: gwIP,
			mask:    binary.BigEndian.Uint32(maskIP[:]),
			metric:  metric,
		})
	}
	return routes, sc.Err()
}

func lookupRouteLinuxV4(targetIP [4]byte) (ifaceName string, nextHop netip.Addr, err error) {
	routes, err := readLinuxRoutesV4()
	if err != nil {
		return "", netip.Addr{}, err
	}
	target := binary.BigEndian.Uint32(targetIP[:])
	bestIdx := -1
	bestPrefix := -1
	for i, r := range routes {
		if (target & r.mask) != (r.dest & r.mask) {
			continue
		}
		prefix := bits.OnesCount32(r.mask)
		if bestIdx == -1 || prefix > bestPrefix || (prefix == bestPrefix && r.metric < routes[bestIdx].metric) {
			bestIdx = i
			bestPrefix = prefix
		}
	}
	if bestIdx == -1 {
		return "", netip.Addr{}, fmt.Errorf("no route to %s in /proc/net/route", netip.AddrFrom4(targetIP))
	}
	best := routes[bestIdx]
	if best.gateway == ([4]byte{}) {
		nextHop = netip.AddrFrom4(targetIP)
	} else {
		nextHop = netip.AddrFrom4(best.gateway)
	}
	return best.iface, nextHop, nil
}

type routeEntryV6 struct {
	iface   string
	prefix  netip.Prefix
	gateway netip.Addr
	metric  uint64
}

func readLinuxRoutesV6() ([]routeEntryV6, error) {
	f, err := os.Open("/proc/net/ipv6_route")
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var routes []routeEntryV6
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 10 {
			continue
		}
		flags, err := strconv.ParseUint(fields[8], 16, 32)
		if err != nil || (flags&0x1) == 0 { // RTF_UP
			continue
		}
		if (flags & 0x00200000) != 0 { // RTF_REJECT
			continue
		}
		iface := fields[9]
		if iface == "lo" {
			continue
		}
		destIP, err := parseProcHexIPv6(fields[0])
		if err != nil {
			continue
		}
		prefixLen, err := strconv.ParseUint(fields[1], 16, 8)
		if err != nil || prefixLen > 128 {
			continue
		}
		gwIP, err := parseProcHexIPv6(fields[4])
		if err != nil {
			continue
		}
		metric, _ := strconv.ParseUint(fields[5], 16, 64)
		routes = append(routes, routeEntryV6{
			iface:   iface,
			prefix:  netip.PrefixFrom(destIP, int(prefixLen)).Masked(),
			gateway: gwIP,
			metric:  metric,
		})
	}
	return routes, sc.Err()
}

func lookupRouteLinuxV6(targetIP netip.Addr) (ifaceName string, nextHop netip.Addr, err error) {
	routes, err := readLinuxRoutesV6()
	if err != nil {
		return "", netip.Addr{}, err
	}
	bestIdx := -1
	bestBits := -1
	for i, r := range routes {
		if !r.prefix.Contains(targetIP) {
			continue
		}
		b := r.prefix.Bits()
		if bestIdx == -1 || b > bestBits || (b == bestBits && r.metric < routes[bestIdx].metric) {
			bestIdx = i
			bestBits = b
		}
	}
	if bestIdx == -1 {
		return "", netip.Addr{}, fmt.Errorf("no route to %s in /proc/net/ipv6_route", targetIP)
	}
	best := routes[bestIdx]
	if best.gateway.IsUnspecified() {
		nextHop = targetIP
	} else {
		nextHop = best.gateway
	}
	return best.iface, nextHop, nil
}

func lookupARPLinux(ip netip.Addr, ifaceName string) ([6]byte, bool, error) {
	var mac [6]byte
	f, err := os.Open("/proc/net/arp")
	if err != nil {
		return mac, false, err
	}
	defer f.Close()

	wantIP := ip.Unmap().String()
	sc := bufio.NewScanner(f)
	first := true
	for sc.Scan() {
		if first {
			first = false
			continue
		}
		fields := strings.Fields(sc.Text())
		if len(fields) < 6 {
			continue
		}
		if fields[0] != wantIP {
			continue
		}
		if ifaceName != "" && fields[5] != ifaceName {
			continue
		}
		if fields[3] == "00:00:00:00:00:00" {
			continue
		}
		parsed, err := net.ParseMAC(fields[3])
		if err != nil || len(parsed) != 6 {
			continue
		}
		copy(mac[:], parsed)
		return mac, true, nil
	}
	return mac, false, sc.Err()
}

// lookupNDPLinux queries the Linux IPv6 neighbor table via Netlink RTM_GETNEIGH (AF_INET6).
func lookupNDPLinux(ip netip.Addr, ifindex int) ([6]byte, bool, error) {
	var zero [6]byte
	want := ip.Unmap().As16()

	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_ROUTE)
	if err != nil {
		return zero, false, err
	}
	defer unix.Close(fd)

	tv := unix.Timeval{Sec: 1, Usec: 0}
	_ = unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv)

	if err := unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return zero, false, err
	}

	// Build NLMSG_HDR (16B) + ndmsg (12B) = 28 bytes.
	var req [28]byte
	binary.NativeEndian.PutUint32(req[0:4], 28)
	binary.NativeEndian.PutUint16(req[4:6], unix.RTM_GETNEIGH)
	binary.NativeEndian.PutUint16(req[6:8], unix.NLM_F_REQUEST|unix.NLM_F_DUMP)
	binary.NativeEndian.PutUint32(req[8:12], 1)
	req[16] = unix.AF_INET6 // ndm_family

	if err := unix.Sendto(fd, req[:], 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return zero, false, err
	}

	const validNUD = unix.NUD_REACHABLE | unix.NUD_STALE | unix.NUD_DELAY | unix.NUD_PROBE | unix.NUD_PERMANENT
	buf := make([]byte, 64*1024)
	for {
		n, _, err := unix.Recvfrom(fd, buf, 0)
		if err != nil {
			return zero, false, err
		}
		msgs, err := syscall.ParseNetlinkMessage(buf[:n])
		if err != nil {
			return zero, false, err
		}
		for _, msg := range msgs {
			if msg.Header.Type == unix.NLMSG_DONE {
				return zero, false, nil
			}
			if msg.Header.Type == unix.NLMSG_ERROR {
				return zero, false, errors.New("netlink RTM_GETNEIGH error")
			}
			if msg.Header.Type != unix.RTM_NEWNEIGH || len(msg.Data) < 12 {
				continue
			}
			if msg.Data[0] != unix.AF_INET6 {
				continue
			}
			msgIfindex := int(int32(binary.NativeEndian.Uint32(msg.Data[4:8])))
			if ifindex > 0 && msgIfindex != ifindex {
				continue
			}
			state := binary.NativeEndian.Uint16(msg.Data[8:10])
			if (state & validNUD) == 0 {
				continue
			}
			var matchedIP bool
			var lladdr [6]byte
			var hasLL bool
			b := msg.Data[12:]
			for len(b) >= 4 {
				rtaLen := int(binary.NativeEndian.Uint16(b[0:2]))
				rtaType := binary.NativeEndian.Uint16(b[2:4])
				if rtaLen < 4 || rtaLen > len(b) {
					break
				}
				val := b[4:rtaLen]
				switch rtaType {
				case unix.NDA_DST:
					if len(val) == 16 && [16]byte(val) == want {
						matchedIP = true
					}
				case unix.NDA_LLADDR:
					if len(val) == 6 {
						copy(lladdr[:], val)
						hasLL = true
					}
				}
				aligned := (rtaLen + 3) &^ 3
				if aligned > len(b) {
					break
				}
				b = b[aligned:]
			}
			if matchedIP && hasLL && lladdr != zero {
				return lladdr, true, nil
			}
		}
	}
}

func warmNeighbor(ip netip.Addr, ifaceName string) {
	ip = ip.Unmap()
	if ip.Is6() {
		dialIP := ip
		if dialIP.IsLinkLocalUnicast() && ifaceName != "" {
			dialIP = dialIP.WithZone(ifaceName)
		}
		conn, err := net.DialTimeout("udp6", net.JoinHostPort(dialIP.String(), "9"), 200*time.Millisecond)
		if err == nil {
			_, _ = conn.Write([]byte{0})
			_ = conn.Close()
		}
		return
	}
	conn, err := net.DialTimeout("udp4", net.JoinHostPort(ip.String(), "9"), 200*time.Millisecond)
	if err == nil {
		_, _ = conn.Write([]byte{0})
		_ = conn.Close()
	}
}

func findInterfaceByIP(want netip.Addr) (*net.Interface, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	for i := range ifaces {
		if interfaceHasIP(&ifaces[i], want) {
			return &ifaces[i], nil
		}
	}
	return nil, fmt.Errorf("no interface has IP %s", want)
}

// DiscoverNetEnv resolves local interface, local IP/MAC, and (when targetIP is
// valid, non-unspecified, and non-loopback) next-hop gateway IP and MAC on Linux,
// honoring manual overrides.
// Pass netip.IPv4Unspecified() (or zero Addr) for IPv4 server discovery, or
// netip.IPv6Unspecified() for IPv6 server discovery.
func DiscoverNetEnv(targetIP netip.Addr, ifaceOverride, localIPOverride, gatewayMACOverride string) (*NetEnv, error) {
	env := &NetEnv{}

	var localIPOverrideVal netip.Addr
	hasLocalIPOverride := false
	if localIPOverride != "" {
		ip, err := parseOverrideIP(localIPOverride)
		if err != nil {
			return nil, err
		}
		localIPOverrideVal = ip
		hasLocalIPOverride = true
	}

	if targetIP.IsValid() {
		targetIP = targetIP.Unmap()
	}
	isV6 := (targetIP.IsValid() && targetIP.Is6()) || (hasLocalIPOverride && localIPOverrideVal.Is6())
	isLo := isLoopback(targetIP)
	// A loopback peer is on-link; the route table says nothing about it.
	needGateway := targetIP.IsValid() && !targetIP.IsUnspecified() && !isLo

	var routeIface string
	var nextHop netip.Addr
	if isLo {
		routeIface = "lo"
	} else if needGateway {
		var err error
		if isV6 {
			routeIface, nextHop, err = lookupRouteLinuxV6(targetIP)
		} else {
			routeIface, nextHop, err = lookupRouteLinuxV4(targetIP.As4())
		}
		if err != nil && (ifaceOverride == "" || gatewayMACOverride == "") {
			return nil, fmt.Errorf("route discovery failed: %w", err)
		}
		env.GatewayIP = nextHop
	} else if ifaceOverride == "" && (!hasLocalIPOverride || localIPOverrideVal.IsUnspecified()) {
		// Server mode: pick default route interface (try requested family first,
		// then fall back to the other family so dual-stack [::] works on IPv4-only hosts too).
		if isV6 {
			if rIface, _, err := lookupRouteLinuxV6(netip.MustParseAddr("2001:4860:4860::8888")); err == nil {
				routeIface = rIface
			} else if rIface, _, err := lookupRouteLinuxV4([4]byte{8, 8, 8, 8}); err == nil {
				routeIface = rIface
			}
		} else {
			if rIface, _, err := lookupRouteLinuxV4([4]byte{8, 8, 8, 8}); err == nil {
				routeIface = rIface
			} else if rIface, _, err := lookupRouteLinuxV6(netip.MustParseAddr("2001:4860:4860::8888")); err == nil {
				routeIface = rIface
			}
		}
	}

	var iface *net.Interface
	var err error
	switch {
	case ifaceOverride != "":
		iface, err = net.InterfaceByName(ifaceOverride)
		if err != nil {
			return nil, fmt.Errorf("interface %q: %w", ifaceOverride, err)
		}
	case hasLocalIPOverride && !localIPOverrideVal.IsUnspecified():
		iface, err = findInterfaceByIP(localIPOverrideVal)
		if err != nil && routeIface != "" {
			iface, err = net.InterfaceByName(routeIface)
		}
		if err != nil {
			return nil, err
		}
	case routeIface != "":
		iface, err = net.InterfaceByName(routeIface)
		if err != nil {
			return nil, fmt.Errorf("interface %q: %w", routeIface, err)
		}
	default:
		// Final fallback for server mode without a default route: pick the first up Ethernet NIC.
		if !needGateway {
			if ifaces, ierr := net.Interfaces(); ierr == nil {
				for i := range ifaces {
					if (ifaces[i].Flags&net.FlagUp) != 0 && (ifaces[i].Flags&net.FlagLoopback) == 0 && len(ifaces[i].HardwareAddr) == 6 {
						iface = &ifaces[i]
						break
					}
				}
			}
		}
		if iface == nil {
			return nil, errors.New("could not determine network interface; specify interface in config")
		}
	}

	env.InterfaceName = iface.Name
	if len(iface.HardwareAddr) == 6 {
		copy(env.LocalMAC[:], iface.HardwareAddr)
	}
	if hasLocalIPOverride && !localIPOverrideVal.IsUnspecified() {
		env.LocalIP = localIPOverrideVal
	} else if isV6 {
		if isLo {
			env.LocalIP = netip.MustParseAddr("::1")
		} else if probed, ok := probeLocalIPv6(targetIP, iface); ok {
			env.LocalIP = probed
		} else if ip, err := interfaceIPv6(iface, targetIP.IsLinkLocalUnicast()); err == nil {
			env.LocalIP = ip
		} else if !needGateway {
			// Server listening on [::]:port can still accept packets for any IPv6 on this NIC.
			env.LocalIP = netip.IPv6Unspecified()
		} else {
			return nil, err
		}
	} else {
		ip, err := interfaceIPv4(iface)
		if err != nil {
			return nil, err
		}
		env.LocalIP = ip
	}

	// A peer on our own subnet is the next hop itself; the gateway is only for
	// traffic that leaves it.
	if needGateway && (!env.GatewayIP.IsValid() || env.GatewayIP.IsUnspecified() || onLink(iface, targetIP)) {
		env.GatewayIP = targetIP
	}
	if !needGateway {
		return env, nil
	}

	if gatewayMACOverride != "" {
		mac, err := parseOverrideMAC(gatewayMACOverride)
		if err != nil {
			return nil, err
		}
		env.GatewayMAC = mac
		return env, nil
	}

	if needGateway {
		if !env.GatewayIP.IsValid() || env.GatewayIP.IsUnspecified() {
			env.GatewayIP = targetIP
		}
		if isV6 {
			mac, ok, err := lookupNDPLinux(env.GatewayIP, iface.Index)
			if err != nil {
				return nil, fmt.Errorf("query IPv6 neighbor table: %w", err)
			}
			if !ok {
				warmNeighbor(env.GatewayIP, env.InterfaceName)
				for range 6 {
					time.Sleep(50 * time.Millisecond)
					mac, ok, err = lookupNDPLinux(env.GatewayIP, iface.Index)
					if err == nil && ok {
						break
					}
				}
			}
			if !ok {
				return nil, fmt.Errorf("could not resolve IPv6 NDP MAC for next-hop %s on %s; set gateway_mac manually", env.GatewayIP, env.InterfaceName)
			}
			env.GatewayMAC = mac
		} else {
			mac, ok, err := lookupARPLinux(env.GatewayIP, env.InterfaceName)
			if err != nil {
				return nil, fmt.Errorf("read /proc/net/arp: %w", err)
			}
			if !ok {
				warmNeighbor(env.GatewayIP, env.InterfaceName)
				for range 5 {
					time.Sleep(50 * time.Millisecond)
					mac, ok, err = lookupARPLinux(env.GatewayIP, env.InterfaceName)
					if err == nil && ok {
						break
					}
				}
			}
			if !ok {
				return nil, fmt.Errorf("could not resolve MAC for next-hop %s on %s; set gateway_mac manually", env.GatewayIP, env.InterfaceName)
			}
			env.GatewayMAC = mac
		}
	}
	return env, nil
}
