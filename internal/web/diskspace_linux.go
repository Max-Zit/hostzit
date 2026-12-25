//go:build linux

package web

import "golang.org/x/sys/unix"

// diskSpace answers the free bytes (for an unprivileged user) and the size
// of the file system of dir.
func diskSpace(dir string) (free, total uint64, ok bool) {
	var st unix.Statfs_t
	if err := unix.Statfs(dir, &st); err != nil {
		return 0, 0, false
	}
	bs := uint64(st.Bsize) // #nosec G115 -- a block size is positive
	return st.Bavail * bs, st.Blocks * bs, true
}
