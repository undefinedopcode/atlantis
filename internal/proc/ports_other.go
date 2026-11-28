//go:build !linux

package proc

func listening() (map[uint64]Listener, bool) { return nil, false }
func sockets(int) ([]uint64, bool)           { return nil, false }
func parents() map[int]int                   { return nil }
func startTime(int) uint64                   { return 0 }
