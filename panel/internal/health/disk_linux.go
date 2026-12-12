//go:build linux

package health

import "syscall"

// diskShare reads how full the system's file system is.
func diskShare() *float64 {
	var s syscall.Statfs_t
	if e := syscall.Statfs("/", &s); e != nil {
		return nil
	}
	return usedShare(s.Blocks, s.Bfree, s.Bavail)
}
