//go:build !linux

package control

import "context"

func countMemory(context.Context, string, int) (int, error) { return 0, errCounters }
