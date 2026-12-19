package control

import (
	"bytes"
	"context"
	"encoding/binary"
	"syscall"

	"golang.org/x/sys/unix"
)

// NETLINK_NETFILTER uses native-endian netlink headers and aligned attributes.
// Only the count leaves this function. A reusable buffer holds one batch of
// opaque entries. No allocation, address parsing or storage per source.
func countMemory(ctx context.Context, name string, limit int) (int, error) {
	if !memoryName.MatchString(name) || limit < 1 || limit > 262144 {
		return 0, errCounters
	}
	socket, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_NETFILTER)
	if err != nil {
		return 0, err
	}
	defer unix.Close(socket)
	kernel := &unix.SockaddrNetlink{Family: unix.AF_NETLINK}
	if err = unix.Bind(socket, kernel); err != nil {
		return 0, err
	}
	const header = unix.NLMSG_HDRLEN
	const nft = unix.NFNL_SUBSYS_NFTABLES << 8
	request := make([]byte, header+4, 128)
	binary.NativeEndian.PutUint16(request[4:], nft|unix.NFT_MSG_GETSETELEM)
	binary.NativeEndian.PutUint16(request[6:], unix.NLM_F_REQUEST|unix.NLM_F_DUMP)
	binary.NativeEndian.PutUint32(request[8:], 1)
	request[header] = unix.NFPROTO_INET
	add := func(kind uint16, text string) {
		length := 4 + len(text) + 1
		request = binary.NativeEndian.AppendUint16(request, uint16(length))
		request = binary.NativeEndian.AppendUint16(request, kind)
		request = append(request, text...)
		request = append(request, make([]byte, 1+(-length&3))...)
	}
	add(unix.NFTA_SET_ELEM_LIST_TABLE, "gre_manager")
	add(unix.NFTA_SET_ELEM_LIST_SET, name)
	binary.NativeEndian.PutUint32(request, uint32(len(request)))
	if err = unix.Sendto(socket, request, 0, kernel); err != nil {
		return 0, err
	}
	var buf [65536]byte
	defer clear(buf[:])
	poll := []unix.PollFd{{Fd: int32(socket), Events: unix.POLLIN}}
	total := 0
	for ctx.Err() == nil {
		ready, e := unix.Poll(poll, 100)
		if e == unix.EINTR || ready == 0 {
			continue
		}
		if e != nil {
			return 0, e
		}
		size, peer, e := unix.Recvfrom(socket, buf[:], unix.MSG_TRUNC|unix.MSG_DONTWAIT)
		if e == unix.EINTR || e == unix.EAGAIN {
			continue
		}
		addr, ok := peer.(*unix.SockaddrNetlink)
		if e != nil || !ok || addr.Pid != 0 || size < header || size > len(buf) {
			return 0, errCounters
		}
		messages, e := syscall.ParseNetlinkMessage(buf[:size])
		if e != nil {
			return 0, errCounters
		}
		for _, msg := range messages {
			if msg.Header.Seq != 1 || msg.Header.Flags&unix.NLM_F_DUMP_INTR != 0 {
				return 0, errCounters
			}
			switch msg.Header.Type {
			case unix.NLMSG_DONE:
				if len(msg.Data) > 0 && (len(msg.Data) < 4 || binary.NativeEndian.Uint32(msg.Data) != 0) {
					return 0, errCounters
				}
				return total, nil
			case nft | unix.NFT_MSG_NEWSETELEM:
				n, valid := countBatch(msg.Data, name)
				if !valid || n > limit-total {
					return 0, errCounters
				}
				total += n
			default:
				return 0, errCounters
			}
		}
	}
	return 0, ctx.Err()
}

func mapAttribute(raw []byte) (uint16, []byte, []byte, bool) {
	if len(raw) < 4 {
		return 0, nil, nil, false
	}
	length := int(binary.NativeEndian.Uint16(raw))
	next := (length + 3) &^ 3
	if length < 4 || next > len(raw) {
		return 0, nil, nil, false
	}
	return binary.NativeEndian.Uint16(raw[2:]) & 0x3fff, raw[4:length], raw[next:], true
}

func countBatch(raw []byte, name string) (int, bool) {
	if len(raw) < 4 || raw[0] != unix.NFPROTO_INET {
		return 0, false
	}
	raw = raw[4:]
	var table, matched, list bool
	n := 0
	for len(raw) > 0 {
		kind, value, tail, ok := mapAttribute(raw)
		if !ok {
			return 0, false
		}
		raw = tail
		switch kind {
		case unix.NFTA_SET_ELEM_LIST_TABLE:
			table = bytes.Equal(value, []byte("gre_manager\x00"))
		case unix.NFTA_SET_ELEM_LIST_SET:
			matched = len(value) == len(name)+1 && value[len(name)] == 0 && string(value[:len(name)]) == name
		case unix.NFTA_SET_ELEM_LIST_ELEMENTS:
			list = true
			for len(value) > 0 {
				typ, element, rest, valid := mapAttribute(value)
				if !valid || typ != unix.NFTA_LIST_ELEM || len(element) == 0 {
					return 0, false
				}
				n++
				value = rest
			}
		}
	}
	return n, table && matched && list
}
