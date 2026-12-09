//go:build !(android && cgo)

package dialer

import (
	"syscall"

	"github.com/sagernet/sing/common/control"
)

// AndroidNetworkHandleResolver is only used on Android cgo builds; see android_bind.go.
var AndroidNetworkHandleResolver func(name string) (int64, error)

// AndroidNetworkNetIdResolver is only used on Android cgo builds; see android_bind.go.
var AndroidNetworkNetIdResolver func(name string) (int32, error)

// androidNetworkControl is a no-op outside of Android cgo builds.
func androidNetworkControl(tcpName, udpName string) control.Func {
	return func(network, address string, conn syscall.RawConn) error {
		return nil
	}
}
