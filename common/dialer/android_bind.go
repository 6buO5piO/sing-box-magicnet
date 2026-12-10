//go:build android && cgo

package dialer

/*
#include <dlfcn.h>
#include <errno.h>
#include <stddef.h>
#include <stdint.h>

typedef int (*androidSetSockNetwork_t)(uint64_t networkHandle, int socketFd);

static androidSetSockNetwork_t find_androidSetSockNetwork(void) {
	// libandroid.so is a public library (public.libraries.txt), so it is
	// reachable from the restricted app linker namespace on Android 7+,
	// unlike libnetd_client.so. android_setsocknetwork() (API 23+) is the
	// same native function that android.net.Network.bindSocket() uses.
	void *lib = dlopen("libandroid.so", RTLD_NOW | RTLD_LOCAL);
	if (lib == NULL) {
		return NULL;
	}
	return (androidSetSockNetwork_t) dlsym(lib, "android_setsocknetwork");
}

static int android_bind_available(void) {
	return find_androidSetSockNetwork() != NULL;
}

static int bind_socket_to_network(uint64_t networkHandle, int socketFd) {
	static androidSetSockNetwork_t sym = NULL;
	if (sym == NULL) {
		sym = find_androidSetSockNetwork();
	}
	if (sym == NULL) {
		return -ENOSYS;
	}
	return sym(networkHandle, socketFd);
}

typedef int (*setNetworkForSocket_t)(unsigned int netId, int socketFd);

static void *find_setNetworkForSocket(void) {
	void *sym = dlsym(RTLD_DEFAULT, "setNetworkForSocket");
	if (sym != NULL) {
		return sym;
	}
	void *lib = dlopen("libnetd_client.so", RTLD_NOW);
	if (lib == NULL) {
		return NULL;
	}
	return dlsym(lib, "setNetworkForSocket");
}

static int call_setNetworkForSocket(unsigned int netId, int socketFd) {
	static setNetworkForSocket_t sym = NULL;
	if (sym == NULL) {
		sym = find_setNetworkForSocket();
	}
	if (sym == NULL) {
		return -ENOSYS;
	}
	return sym(netId, socketFd);
}
*/
import "C"

import (
	"errors"
	"strings"
	"sync"
	"syscall"

	"github.com/sagernet/sing/common/control"
	E "github.com/sagernet/sing/common/exceptions"
)

// AndroidNetworkHandleResolver resolves a logical Android network name (such
// as "mms" or "default") into an Android network handle. It is registered by
// libcore and called at dial time, so network changes are always picked up
// immediately.
var AndroidNetworkHandleResolver func(name string) (int64, error)

// AndroidNetworkNetIdResolver resolves a logical Android network name into a
// raw netId. It is intended for root daemons that run outside the app
// sandbox: such processes can reach libnetd_client through the system linker
// namespace and bind by netId directly, without framework Network objects.
// Optional; used only when AndroidNetworkHandleResolver is nil.
var AndroidNetworkNetIdResolver func(name string) (int32, error)

var bindOnce sync.Once
var bindAvailable bool

// bindToAndroidNetwork attaches a socket fd to the given Android network
// handle (Network.getNetworkHandle()). It routes all traffic of this socket
// through that network (and its APN), bypassing the VPN of our own process.
func bindToAndroidNetwork(fd int, networkHandle int64) error {
	bindOnce.Do(func() {
		bindAvailable = C.android_bind_available() != 0
	})
	if !bindAvailable {
		return errors.New("android_setsocknetwork is not available on this device (requires Android 6.0+)")
	}
	ret := int(C.bind_socket_to_network(C.uint64_t(networkHandle), C.int(fd)))
	if ret != 0 {
		if ret < 0 {
			// netd client returns negative errno
			return E.Cause(syscall.Errno(-ret), "bind socket to android network ", networkHandle)
		}
		return E.New("bind socket to android network failed: ", ret)
	}
	return nil
}

// bindToAndroidNetworkByNetId attaches a socket fd to the Android network
// with the given netId through the netd client. The netd client library is
// reachable from the system linker namespace, so this path works for root
// daemons even though it is unavailable inside the app sandbox.
func bindToAndroidNetworkByNetId(fd int, netId int32) error {
	ret := int(C.call_setNetworkForSocket(C.uint(netId), C.int(fd)))
	if ret != 0 {
		if ret < 0 {
			// netd client returns negative errno
			return E.Cause(syscall.Errno(-ret), "setNetworkForSocket")
		}
		return E.New("setNetworkForSocket failed: ", ret)
	}
	return nil
}

// androidNetworkControl returns a control function which binds each socket to
// the Android network selected by protocol: TCP sockets to the network named
// tcpName (e.g. the MMS APN), UDP sockets to udpName (e.g. the default
// network). An empty name or an unresolvable network means no binding.
func androidNetworkControl(tcpName, udpName string) control.Func {
	return func(network, address string, conn syscall.RawConn) error {
		var bindName string
		if strings.HasPrefix(network, "tcp") {
			bindName = tcpName
		} else if strings.HasPrefix(network, "udp") {
			bindName = udpName
		}
		if bindName == "" {
			return nil
		}
		if AndroidNetworkHandleResolver != nil {
			handle, err := AndroidNetworkHandleResolver(bindName)
			if err != nil {
				return E.Cause(err, "resolve android network ", bindName)
			}
			if handle > 0 {
				return control.Raw(conn, func(fd uintptr) error {
					return bindToAndroidNetwork(int(fd), handle)
				})
			}
			if AndroidNetworkNetIdResolver == nil {
				// target network is not available right now, use default routing
				return nil
			}
			// handle unavailable but a netId resolver exists: fall through
		}
		if AndroidNetworkNetIdResolver != nil {
			netId, err := AndroidNetworkNetIdResolver(bindName)
			if err != nil {
				return E.Cause(err, "resolve android network ", bindName)
			}
			if netId <= 0 {
				// target network is not available right now, use default routing
				return nil
			}
			return control.Raw(conn, func(fd uintptr) error {
				return bindToAndroidNetworkByNetId(int(fd), netId)
			})
		}
		return nil
	}
}
