//go:build !linux

package web

// diskSpace cannot tell on this system: nothing is refused for space.
func diskSpace(string) (free, total uint64, ok bool) { return 0, 0, false }
