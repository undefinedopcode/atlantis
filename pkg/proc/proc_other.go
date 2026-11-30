//go:build !linux && !darwin && !windows

package proc

func cwd(int) string       { return "" }
func tty(int) string       { return "" }
func argv(int) []string    { return nil }
func environ(int) []string { return nil }
func exe(int) string       { return "" }
func name(int) string      { return "" }
func parent(int) int       { return 0 }
func uid(int) int          { return -1 }
