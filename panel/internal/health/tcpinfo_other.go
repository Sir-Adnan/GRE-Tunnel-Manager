//go:build !linux

package health

import "net"

func handshake(net.Conn) (resent int, rtt float64) { return 0, 0 }
