//go:build linux && (with_kcp_over_tcp || with_udpx)

// Adapted from filefox/kcp-over-tcp v1.0.0 (AGPL-3.0), 2026-12-16. Local imports and build constraints.
package rawlink

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"math/bits"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"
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

// onLink reports whether target sits inside one of iface's IPv4 networks.
func onLink(iface *net.Interface, target [4]byte) bool {
	addrs, err := iface.Addrs()
	if err != nil {
		return false
	}
	targetAddr := netip.AddrFrom4(target)
	for _, addr := range addrs {
		prefix, err := netip.ParsePrefix(addr.String())
		if err != nil || !prefix.Addr().Is4() {
			continue
		}
		if prefix.Contains(targetAddr) {
			return true
		}
	}
	return false
}

// isLoopback reports whether ip is on 127.0.0.0/8.
func isLoopback(ip [4]byte) bool {
	return ip[0] == 127
}

type routeEntry struct {
	iface   string
	dest    uint32
	gateway [4]byte
	mask    uint32
	metric  int
}

func readLinuxRoutes() ([]routeEntry, error) {
	f, err := os.Open("/proc/net/route")
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var routes []routeEntry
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
		routes = append(routes, routeEntry{
			iface:   fields[0],
			dest:    binary.BigEndian.Uint32(destIP[:]),
			gateway: gwIP,
			mask:    binary.BigEndian.Uint32(maskIP[:]),
			metric:  metric,
		})
	}
	return routes, sc.Err()
}

func lookupRouteLinux(targetIP [4]byte) (ifaceName string, nextHop [4]byte, err error) {
	routes, err := readLinuxRoutes()
	if err != nil {
		return "", nextHop, err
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
		return "", nextHop, fmt.Errorf("no route to %s in /proc/net/route", formatIPv4(targetIP))
	}
	best := routes[bestIdx]
	if best.gateway == ([4]byte{}) {
		nextHop = targetIP
	} else {
		nextHop = best.gateway
	}
	return best.iface, nextHop, nil
}

func lookupARPLinux(ip [4]byte, ifaceName string) ([6]byte, bool, error) {
	var mac [6]byte
	f, err := os.Open("/proc/net/arp")
	if err != nil {
		return mac, false, err
	}
	defer f.Close()

	wantIP := formatIPv4(ip)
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

func warmARP(ip [4]byte) {
	conn, err := net.DialTimeout("udp4", fmt.Sprintf("%s:9", formatIPv4(ip)), 200*time.Millisecond)
	if err == nil {
		_, _ = conn.Write([]byte{0})
		_ = conn.Close()
	}
}

func findInterfaceByIPv4(want [4]byte) (*net.Interface, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	for i := range ifaces {
		ip, err := interfaceIPv4(&ifaces[i])
		if err == nil && ip == want {
			return &ifaces[i], nil
		}
	}
	return nil, fmt.Errorf("no interface has IPv4 %s", formatIPv4(want))
}

// DiscoverNetEnv resolves local interface, local IP/MAC, and (when targetIP != 0)
// next-hop gateway IP and MAC on Linux, honoring manual overrides.
func DiscoverNetEnv(targetIP [4]byte, ifaceOverride, localIPOverride, gatewayMACOverride string) (*NetEnv, error) {
	env := &NetEnv{}

	var routeIface string
	var nextHop [4]byte
	// A loopback peer is on-link; the route table says nothing about it.
	needGateway := targetIP != ([4]byte{}) && !isLoopback(targetIP)
	if isLoopback(targetIP) {
		routeIface = "lo"
	} else if needGateway && ifaceOverride == "" {
		var err error
		routeIface, nextHop, err = lookupRouteLinux(targetIP)
		if err != nil && ifaceOverride == "" {
			return nil, fmt.Errorf("route discovery failed: %w", err)
		}
		env.GatewayIP = nextHop
	} else if ifaceOverride == "" && localIPOverride == "" {
		// Server mode: pick default route interface.
		if rIface, _, err := lookupRouteLinux([4]byte{8, 8, 8, 8}); err == nil {
			routeIface = rIface
		}
	}

	var localIPOverrideVal [4]byte
	hasLocalIPOverride := false
	if localIPOverride != "" {
		ip, err := parseOverrideIPv4(localIPOverride)
		if err != nil {
			return nil, err
		}
		localIPOverrideVal = ip
		hasLocalIPOverride = true
	}

	var iface *net.Interface
	var err error
	switch {
	case ifaceOverride != "":
		iface, err = net.InterfaceByName(ifaceOverride)
		if err != nil {
			return nil, fmt.Errorf("interface %q: %w", ifaceOverride, err)
		}
	case hasLocalIPOverride && localIPOverrideVal != ([4]byte{}):
		iface, err = findInterfaceByIPv4(localIPOverrideVal)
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
		return nil, errors.New("could not determine network interface; specify interface in config")
	}

	env.InterfaceName = iface.Name
	if len(iface.HardwareAddr) == 6 {
		copy(env.LocalMAC[:], iface.HardwareAddr)
	}
	if hasLocalIPOverride && localIPOverrideVal != ([4]byte{}) {
		env.LocalIP = localIPOverrideVal
	} else {
		ip, err := interfaceIPv4(iface)
		if err != nil {
			return nil, err
		}
		env.LocalIP = ip
	}

	// A peer on our own subnet is the next hop itself; the gateway is only for
	// traffic that leaves it.
	if needGateway && (env.GatewayIP == ([4]byte{}) || onLink(iface, targetIP)) {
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
		if env.GatewayIP == ([4]byte{}) {
			env.GatewayIP = targetIP
		}
		mac, ok, err := lookupARPLinux(env.GatewayIP, env.InterfaceName)
		if err != nil {
			return nil, fmt.Errorf("read /proc/net/arp: %w", err)
		}
		if !ok {
			warmARP(env.GatewayIP)
			for range 5 {
				time.Sleep(50 * time.Millisecond)
				mac, ok, err = lookupARPLinux(env.GatewayIP, env.InterfaceName)
				if err == nil && ok {
					break
				}
			}
		}
		if !ok {
			return nil, fmt.Errorf("could not resolve MAC for next-hop %s on %s; set gateway_mac manually", formatIPv4(env.GatewayIP), env.InterfaceName)
		}
		env.GatewayMAC = mac
	}
	return env, nil
}
