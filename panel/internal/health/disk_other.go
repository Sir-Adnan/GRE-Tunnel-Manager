//go:build !linux

package health

func diskShare() *float64 { return nil }
