//go:build !windows

package backup

import (
	"io/fs"
	"os"
	"syscall"
)

// chownLike gives p the owner and group of ref. Only root can (and needs
// to): run as the service user the files are already its own.
func chownLike(p string, ref fs.FileInfo) error {
	st, ok := ref.Sys().(*syscall.Stat_t)
	if !ok || os.Geteuid() != 0 {
		return nil
	}
	return os.Lchown(p, int(st.Uid), int(st.Gid))
}
