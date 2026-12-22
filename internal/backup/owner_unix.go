//go:build !windows

package backup

import (
	"io/fs"
	"os"
	"syscall"
)

// noFollow: opening a file never follows a link in its last part.
const noFollow = syscall.O_NOFOLLOW

// ids are the owner and group of ref, when this process is root: only
// root can (and needs to) give files away; run as the service user the
// files are already its own.
func ids(ref fs.FileInfo) (uid, gid int, ok bool) {
	st, isUnix := ref.Sys().(*syscall.Stat_t)
	if !isUnix || os.Geteuid() != 0 {
		return 0, 0, false
	}
	return int(st.Uid), int(st.Gid), true
}

// lchownLike gives name below root (not a link's target) the owner and
// group of ref.
func lchownLike(root *os.Root, name string, ref fs.FileInfo) error {
	if uid, gid, ok := ids(ref); ok {
		return root.Lchown(name, uid, gid)
	}
	return nil
}

// fchownLike gives an open file the owner and group of ref.
func fchownLike(f *os.File, ref fs.FileInfo) error {
	if uid, gid, ok := ids(ref); ok {
		return f.Chown(uid, gid)
	}
	return nil
}
