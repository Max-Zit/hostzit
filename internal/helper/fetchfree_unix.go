//go:build !windows

package helper

import "syscall"

// diskFreeFetch is the space a write may still use on the file system of
// dir (ok false: not known). A variable for the tests.
var diskFreeFetch = func(dir string) (uint64, bool) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(dir, &st); err != nil {
		return 0, false
	}
	return st.Bavail * uint64(st.Bsize), true // #nosec G115 -- a block size is positive
}
