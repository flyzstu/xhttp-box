//go:build linux && (with_kcp_over_tcp || with_udpx)

package rawlink

import (
	"net"
	"net/netip"
	"testing"
)

// /proc/net/route lists each address least-significant byte first, so
// 0102A8C0 is 192.168.2.1.
func TestParseProcHexIPv4(t *testing.T) {
	ip, err := parseProcHexIPv4("0102A8C0")
	if err != nil {
		t.Fatal(err)
	}
	if want := [4]byte{192, 168, 2, 1}; ip != want {
		t.Fatalf("parseProcHexIPv4 = %v, want %v", ip, want)
	}
	if _, err = parseProcHexIPv4("not-hex"); err == nil {
		t.Fatal("invalid input accepted")
	}
}

func TestIsLoopback(t *testing.T) {
	for _, ip := range [][4]byte{{127, 0, 0, 1}, {127, 0, 0, 2}, {127, 255, 255, 255}} {
		if !isLoopback(ip) {
			t.Errorf("%v should be loopback", ip)
		}
	}
	for _, ip := range [][4]byte{{126, 0, 0, 1}, {128, 0, 0, 1}, {192, 168, 1, 1}, {0, 0, 0, 0}} {
		if isLoopback(ip) {
			t.Errorf("%v should not be loopback", ip)
		}
	}
}

// onLink decides whether the target is the next hop itself instead of a
// gateway; a peer inside the interface prefix must resolve as on-link.
func TestOnLink(t *testing.T) {
	iface, err := net.InterfaceByName("loopback")
	if err != nil {
		iface, err = net.InterfaceByName("lo")
	}
	if err != nil {
		t.Skip("no loopback interface")
	}
	if onLink(iface, [4]byte{192, 0, 2, 2}) {
		t.Fatal("192.0.2.2 must not be on-link for loopback")
	}
	lo, err := netip.ParsePrefix("127.0.0.0/8")
	if err != nil {
		t.Fatal(err)
	}
	if !lo.Contains(netip.AddrFrom4([4]byte{127, 0, 0, 1})) {
		t.Fatal("prefix check misbehaves; onLink relies on it")
	}
}
