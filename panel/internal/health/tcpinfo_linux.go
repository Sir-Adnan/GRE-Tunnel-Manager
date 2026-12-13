//go:build linux

package health

import (
	"net"

	"golang.org/x/sys/unix"
)

// handshake reads how a new connection was made: the opening packets that had
// to be sent again and the round trip the kernel measured in milliseconds (0
// when it has none). A lost opening packet is repeated after a full second;
// without this it would pass for a very slow answer.
func handshake(conn net.Conn) (resent int, rtt float64) {
	tcp, ok := conn.(*net.TCPConn)
	if !ok {
		return 0, 0
	}
	raw, e := tcp.SyscallConn()
	if e != nil {
		return 0, 0
	}
	_ = raw.Control(func(fd uintptr) {
		if info, e := unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO); e == nil {
			resent, rtt = int(info.Total_retrans), float64(info.Rtt)/1000
		}
	})
	return resent, rtt
}
