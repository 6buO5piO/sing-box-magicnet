package route

import (
	"net"
	"net/netip"
	"slices"
	"testing"

	"github.com/sagernet/netlink"
)

func TestGatewaysFromRoutes(t *testing.T) {
	testCases := []struct {
		name     string
		routes   []netlink.Route
		expected []netip.Addr
	}{
		{
			name: "plain default route on interface",
			routes: []netlink.Route{
				{LinkIndex: 2, Gw: net.ParseIP("192.0.2.1")},
			},
			expected: []netip.Addr{netip.MustParseAddr("192.0.2.1")},
		},
		{
			name: "route on other interface",
			routes: []netlink.Route{
				{LinkIndex: 3, Gw: net.ParseIP("192.0.2.1")},
			},
			expected: nil,
		},
		{
			name: "on-link route without gateway",
			routes: []netlink.Route{
				{LinkIndex: 2},
			},
			expected: nil,
		},
		{
			name: "multipath collects matching nexthops only",
			routes: []netlink.Route{
				{LinkIndex: 2, MultiPath: []*netlink.NexthopInfo{
					{LinkIndex: 2, Gw: net.ParseIP("192.0.2.1")},
					{LinkIndex: 3, Gw: net.ParseIP("198.51.100.1")},
					{LinkIndex: 2},
				}},
			},
			expected: []netip.Addr{netip.MustParseAddr("192.0.2.1")},
		},
		{
			name: "ipv4-mapped gateway is unmapped",
			routes: []netlink.Route{
				{LinkIndex: 2, Gw: net.ParseIP("::ffff:192.0.2.1")},
			},
			expected: []netip.Addr{netip.MustParseAddr("192.0.2.1")},
		},
		{
			name: "ipv6 gateway",
			routes: []netlink.Route{
				{LinkIndex: 2, Gw: net.ParseIP("fe80::1")},
			},
			expected: []netip.Addr{netip.MustParseAddr("fe80::1")},
		},
	}
	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			got := gatewaysFromRoutes(2, testCase.routes)
			if !slices.Equal(got, testCase.expected) {
				t.Fatalf("gatewaysFromRoutes() = %v, want %v", got, testCase.expected)
			}
		})
	}
}

func TestSystemGatewaysUnknownInterface(t *testing.T) {
	// Interface index 0 never matches a RouteGet result.
	if gateways := systemGateways(0); len(gateways) != 0 {
		t.Fatalf("systemGateways(0) = %v, want empty", gateways)
	}
}
