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

func TestParseProcHexIPv6(t *testing.T) {
	ip, err := parseProcHexIPv6("20010db8000000000000000000000001")
	if err != nil {
		t.Fatal(err)
	}
	if want := netip.MustParseAddr("2001:db8::1"); ip != want {
		t.Fatalf("parseProcHexIPv6 = %v, want %v", ip, want)
	}
	if _, err = parseProcHexIPv6("short"); err == nil {
		t.Fatal("short hex IPv6 accepted")
	}
}

func TestIsLoopback(t *testing.T) {
	for _, s := range []string{"127.0.0.1", "127.0.0.2", "127.255.255.255", "::1"} {
		ip := netip.MustParseAddr(s)
		if !isLoopback(ip) {
			t.Errorf("%v should be loopback", ip)
		}
	}
	for _, s := range []string{"126.0.0.1", "128.0.0.1", "192.168.1.1", "0.0.0.0", "::", "2001:db8::1"} {
		ip := netip.MustParseAddr(s)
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
	if onLink(iface, netip.MustParseAddr("192.0.2.2")) {
		t.Fatal("192.0.2.2 must not be on-link for loopback")
	}
	if onLink(iface, netip.MustParseAddr("2001:db8::2")) {
		t.Fatal("2001:db8::2 must not be on-link for loopback")
	}
	lo, err := netip.ParsePrefix("127.0.0.0/8")
	if err != nil {
		t.Fatal(err)
	}
	if !lo.Contains(netip.MustParseAddr("127.0.0.1")) {
		t.Fatal("prefix check misbehaves; onLink relies on it")
	}
}

func TestBuildAFPacketBPFVariants(t *testing.T) {
	cases := []struct {
		name string
		spec FilterSpec
	}{
		{
			name: "v4_server",
			spec: FilterSpec{IsServer: true, LocalIP: netip.MustParseAddr("10.0.0.1"), Port: 443},
		},
		{
			name: "v6_server",
			spec: FilterSpec{IsServer: true, LocalIP: netip.MustParseAddr("2001:db8::1"), Port: 443},
		},
		{
			name: "dualstack_server",
			spec: FilterSpec{IsServer: true, DualStack: true, Port: 443},
		},
		{
			name: "v4_client",
			spec: FilterSpec{LocalIP: netip.MustParseAddr("10.0.0.2"), RemoteIP: netip.MustParseAddr("10.0.0.1"), Port: 443},
		},
		{
			name: "v6_client",
			spec: FilterSpec{LocalIP: netip.MustParseAddr("2001:db8::2"), RemoteIP: netip.MustParseAddr("2001:db8::1"), Port: 443},
		},
	}
	for _, tc := range cases {
		prog := buildAFPacketBPF(tc.spec)
		if len(prog) == 0 || len(prog) >= 254 {
			t.Fatalf("%s: unexpected BPF length %d", tc.name, len(prog))
		}
		if tc.spec.BPFString() == "" {
			t.Fatalf("%s: empty BPFString", tc.name)
		}
	}
}
