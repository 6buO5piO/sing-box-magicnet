//go:build linux && !android

package route

// lx: filtered Linux network monitor (issue #340).
//
// The sing-tun network monitor pinned in go.mod emits an update for every
// netlink route/link/address message. On hosts where a routing daemon
// (for example bird) churns a large number of non-default routes, that
// wakes the sing-tun default-interface check about once a second, and each
// check dumps the whole main routing table. This monitor mirrors the
// upstream sing-tun fix: only messages that can change the default
// interface (link/address events, default-route add/delete, and connected
// routes) are forwarded, and ordinary gateway routes are dropped here, in
// the read loop, before any callback runs.

import (
	"errors"
	"os"
	"slices"
	"sync"
	"syscall"
	"time"

	"github.com/sagernet/netlink/nl"
	"github.com/sagernet/sing-tun"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	"github.com/sagernet/sing/common/x/list"

	"golang.org/x/sys/unix"
)

const (
	lxNetlinkGroups            = unix.RTMGRP_LINK | unix.RTMGRP_IPV4_IFADDR | unix.RTMGRP_IPV6_IFADDR | unix.RTMGRP_IPV4_ROUTE | unix.RTMGRP_IPV6_ROUTE
	lxNetlinkReceiveBufferSize = 1 << 20
)

type lxNetworkUpdateMonitor struct {
	socket *os.File
	update chan struct{}
	close  chan struct{}

	access    sync.Mutex
	callbacks list.List[tun.NetworkUpdateCallback]
	logger    logger.Logger
}

var _ tun.NetworkUpdateMonitor = (*lxNetworkUpdateMonitor)(nil)

func newNetworkUpdateMonitor(logger logger.Logger) (tun.NetworkUpdateMonitor, error) {
	return &lxNetworkUpdateMonitor{
		update: make(chan struct{}, 1),
		close:  make(chan struct{}),
		logger: logger,
	}, nil
}

func (m *lxNetworkUpdateMonitor) Start() error {
	netlinkSocket, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, unix.NETLINK_ROUTE)
	if err != nil {
		return E.Cause(err, "create netlink socket")
	}
	err = unix.Bind(netlinkSocket, &unix.SockaddrNetlink{
		Family: unix.AF_NETLINK,
		Groups: uint32(lxNetlinkGroups),
	})
	if err != nil {
		unix.Close(netlinkSocket)
		// gVisor rejects these netlink groups with EOPNOTSUPP, or EACCES in
		// releases before 2025-11. Mirror sing-tun: run without a socket
		// rather than failing startup.
		if E.IsMulti(err, unix.EOPNOTSUPP, unix.EACCES) {
			return nil
		}
		return E.Cause(err, "subscribe netlink groups")
	}
	err = unix.SetsockoptInt(netlinkSocket, unix.SOL_SOCKET, unix.SO_RCVBUFFORCE, lxNetlinkReceiveBufferSize)
	if err != nil {
		unix.SetsockoptInt(netlinkSocket, unix.SOL_SOCKET, unix.SO_RCVBUF, lxNetlinkReceiveBufferSize)
	}
	m.socket = os.NewFile(uintptr(netlinkSocket), "netlink")
	go m.loopRead()
	go m.loopUpdate(time.Second)
	return nil
}

func (m *lxNetworkUpdateMonitor) loopRead() {
	buffer := make([]byte, unix.Getpagesize())
	for {
		n, err := m.socket.Read(buffer)
		if err != nil && !errors.Is(err, unix.ENOBUFS) {
			select {
			case <-m.close:
			default:
				m.logger.Error("read netlink socket: ", err)
			}
			return
		}
		if err == nil && !lxIsNetworkUpdate(buffer[:n]) {
			continue
		}
		select {
		case m.update <- struct{}{}:
		default:
		}
	}
}

// lxIsNetworkUpdate reports whether a raw netlink read batch can affect the
// default interface or the network environment. Ordinary routes reached
// through a gateway (the bulk of a routing daemon's table) cannot, and are
// filtered out. Anything unparseable is treated as an update (fail open).
func lxIsNetworkUpdate(buffer []byte) bool {
	messages, err := syscall.ParseNetlinkMessage(buffer)
	if err != nil || len(messages) == 0 {
		return true
	}
	return slices.ContainsFunc(messages, func(message syscall.NetlinkMessage) bool {
		if message.Header.Type != unix.RTM_NEWROUTE && message.Header.Type != unix.RTM_DELROUTE {
			return true
		}
		if len(message.Data) < unix.SizeofRtMsg {
			return true
		}
		if nl.DeserializeRtMsg(message.Data).Dst_len == 0 {
			return true
		}
		attributes, err := syscall.ParseNetlinkRouteAttr(&message)
		if err != nil {
			return true
		}
		var hasInterface, hasNextHop bool
		for _, attribute := range attributes {
			switch attribute.Attr.Type {
			case unix.RTA_OIF:
				hasInterface = true
			case unix.RTA_GATEWAY, unix.RTA_VIA:
				hasNextHop = true
			}
		}
		return hasInterface && !hasNextHop
	})
}

func (m *lxNetworkUpdateMonitor) loopUpdate(minDuration time.Duration) {
	timer := time.NewTimer(minDuration)
	timer.Stop()
	defer timer.Stop()
	var (
		timerC  <-chan time.Time
		pending bool
	)
	for {
		select {
		case <-m.close:
			return
		case <-m.update:
		case <-timerC:
			if pending {
				m.emit()
				pending = false
				timer.Reset(minDuration)
				continue
			}
			timerC = nil
			continue
		}
		if timerC != nil {
			pending = true
			continue
		}
		m.emit()
		timer.Reset(minDuration)
		timerC = timer.C
	}
}

func (m *lxNetworkUpdateMonitor) Close() error {
	select {
	case <-m.close:
		return os.ErrClosed
	default:
	}
	close(m.close)
	if m.socket != nil {
		return m.socket.Close()
	}
	return nil
}

func (m *lxNetworkUpdateMonitor) RegisterCallback(callback tun.NetworkUpdateCallback) *list.Element[tun.NetworkUpdateCallback] {
	m.access.Lock()
	defer m.access.Unlock()
	return m.callbacks.PushBack(callback)
}

func (m *lxNetworkUpdateMonitor) UnregisterCallback(element *list.Element[tun.NetworkUpdateCallback]) {
	m.access.Lock()
	defer m.access.Unlock()
	m.callbacks.Remove(element)
}

func (m *lxNetworkUpdateMonitor) emit() {
	m.access.Lock()
	callbacks := m.callbacks.Array()
	m.access.Unlock()
	for _, callback := range callbacks {
		callback()
	}
}
