package route

import (
	"net"
	"net/netip"
	"slices"

	"github.com/sagernet/netlink"
)

// lx: systemGateways used to dump the whole routing table with
// RouteListFiltered on every network-environment update. On hosts with a
// large table (for example bird) that scan dominates CPU and memory
// (issue #340). Two single-route lookups for documentation destinations
// (RFC 5737 / RFC 3849, never routed to a real host) return the effective
// default gateway of each family without dumping the table: RouteGet is a
// kernel FIB lookup, no packet is sent.
func systemGateways(interfaceIndex int) []netip.Addr {
	var gateways []netip.Addr
	for _, destination := range []string{"203.0.113.1", "2001:db8::1"} {
		routes, err := netlink.RouteGet(net.ParseIP(destination))
		if err != nil {
			continue
		}
		gateways = append(gateways, gatewaysFromRoutes(interfaceIndex, routes)...)
	}
	return gateways
}

func gatewaysFromRoutes(interfaceIndex int, routes []netlink.Route) []netip.Addr {
	var gateways []netip.Addr
	appendGateway := func(gatewayIP net.IP) {
		if gatewayIP == nil {
			return
		}
		gateway, valid := netip.AddrFromSlice(gatewayIP)
		if valid {
			gateways = append(gateways, gateway.Unmap())
		}
	}
	for _, currentRoute := range routes {
		if len(currentRoute.MultiPath) > 0 {
			for _, nexthop := range currentRoute.MultiPath {
				if nexthop.LinkIndex == interfaceIndex {
					appendGateway(nexthop.Gw)
				}
			}
			continue
		}
		if currentRoute.LinkIndex == interfaceIndex {
			appendGateway(currentRoute.Gw)
		}
	}
	return gateways
}

func systemNeighborHardwareAddresses(interfaceIndex int, addresses []netip.Addr) map[netip.Addr]net.HardwareAddr {
	neighbors, err := netlink.NeighList(interfaceIndex, netlink.FAMILY_ALL)
	if err != nil {
		return nil
	}
	hardwareAddresses := make(map[netip.Addr]net.HardwareAddr)
	for _, neighbor := range neighbors {
		if neighbor.State&(netlink.NUD_INCOMPLETE|netlink.NUD_FAILED) != 0 {
			continue
		}
		if len(neighbor.HardwareAddr) == 0 {
			continue
		}
		neighborAddress, valid := netip.AddrFromSlice(neighbor.IP)
		if !valid {
			continue
		}
		neighborAddress = neighborAddress.Unmap()
		if !slices.Contains(addresses, neighborAddress) {
			continue
		}
		hardwareAddresses[neighborAddress] = neighbor.HardwareAddr
	}
	return hardwareAddresses
}
