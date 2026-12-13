//go:build !linux || android

package route

import (
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common/logger"
)

// lx: on non-Linux platforms and Android the sing-tun monitor already
// filters appropriately (Android additionally needs its VPN route
// messages), so keep using it there. See network_monitor_linux_lx.go.
func newNetworkUpdateMonitor(logger logger.Logger) (tun.NetworkUpdateMonitor, error) {
	return tun.NewNetworkUpdateMonitor(logger)
}
