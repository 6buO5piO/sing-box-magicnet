//go:build linux && !android

package route

import (
	"encoding/binary"
	"testing"

	"golang.org/x/sys/unix"
)

type lxTestAttr struct {
	attrType uint16
	value    []byte
}

// lxTestMessage builds one netlink message: nlmsghdr + rtmsg + attributes,
// aligned the way the kernel sends them.
func lxTestMessage(messageType uint16, dstLen uint8, attrs []lxTestAttr) []byte {
	const headerLen = 16 // sizeof nlmsghdr
	const rtMsgLen = 12  // sizeof rtmsg
	length := headerLen + rtMsgLen
	for _, attr := range attrs {
		attrLen := 4 + len(attr.value)
		length += (attrLen + 3) &^ 3
	}
	buffer := make([]byte, length)
	binary.NativeEndian.PutUint32(buffer[0:4], uint32(length))
	binary.NativeEndian.PutUint16(buffer[4:6], messageType)
	// rtmsg starts at offset 16.
	buffer[headerLen] = unix.AF_INET
	buffer[headerLen+1] = dstLen
	buffer[headerLen+4] = unix.RT_TABLE_MAIN
	buffer[headerLen+7] = unix.RTN_UNICAST
	offset := headerLen + rtMsgLen
	for _, attr := range attrs {
		binary.NativeEndian.PutUint16(buffer[offset:offset+2], uint16(4+len(attr.value)))
		binary.NativeEndian.PutUint16(buffer[offset+2:offset+4], attr.attrType)
		copy(buffer[offset+4:], attr.value)
		offset += (4 + len(attr.value) + 3) &^ 3
	}
	return buffer
}

func lxTestUint32Attr(attrType uint16, value uint32) lxTestAttr {
	data := make([]byte, 4)
	binary.NativeEndian.PutUint32(data, value)
	return lxTestAttr{attrType: attrType, value: data}
}

func TestLxIsNetworkUpdate(t *testing.T) {
	gatewayAttr := lxTestAttr{attrType: unix.RTA_GATEWAY, value: []byte{192, 0, 2, 1}}
	interfaceAttr := lxTestUint32Attr(unix.RTA_OIF, 2)
	testCases := []struct {
		name     string
		buffer   []byte
		expected bool
	}{
		{
			name:     "ordinary gateway route is filtered",
			buffer:   lxTestMessage(unix.RTM_NEWROUTE, 24, []lxTestAttr{interfaceAttr, gatewayAttr}),
			expected: false,
		},
		{
			name:     "gateway route deletion is filtered",
			buffer:   lxTestMessage(unix.RTM_DELROUTE, 32, []lxTestAttr{interfaceAttr, gatewayAttr}),
			expected: false,
		},
		{
			name:     "route via another family is filtered",
			buffer:   lxTestMessage(unix.RTM_NEWROUTE, 24, []lxTestAttr{interfaceAttr, {attrType: unix.RTA_VIA, value: []byte{0, 2, 192, 0, 2, 1}}}),
			expected: false,
		},
		{
			name:     "default route add passes",
			buffer:   lxTestMessage(unix.RTM_NEWROUTE, 0, []lxTestAttr{interfaceAttr, gatewayAttr}),
			expected: true,
		},
		{
			name:     "default route delete passes",
			buffer:   lxTestMessage(unix.RTM_DELROUTE, 0, []lxTestAttr{interfaceAttr, gatewayAttr}),
			expected: true,
		},
		{
			name:     "connected route passes",
			buffer:   lxTestMessage(unix.RTM_NEWROUTE, 24, []lxTestAttr{interfaceAttr}),
			expected: true,
		},
		{
			name:     "gateway route without interface is filtered",
			buffer:   lxTestMessage(unix.RTM_NEWROUTE, 24, []lxTestAttr{gatewayAttr}),
			expected: false,
		},
		{
			name:     "link message passes",
			buffer:   lxTestMessage(unix.RTM_NEWLINK, 0, nil),
			expected: true,
		},
		{
			name:     "unparseable buffer passes",
			buffer:   []byte{1, 2},
			expected: true,
		},
	}
	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			if got := lxIsNetworkUpdate(testCase.buffer); got != testCase.expected {
				t.Fatalf("lxIsNetworkUpdate() = %v, want %v", got, testCase.expected)
			}
		})
	}
}
