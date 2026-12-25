//go:build !windows

package backup

import (
	"errors"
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

// ownerOnlyDir accepts a folder that only root or this process's user
// owns and that nobody else can write (a staging folder made inside it
// cannot be swapped by others).
func ownerOnlyDir(fi fs.FileInfo) error {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return errors.New("the owner of the folder is unknown")
	}
	if st.Uid != 0 && int(st.Uid) != os.Geteuid() {
		return errors.New("the folder above it belongs to another user")
	}
	if fi.Mode().Perm()&0o022 != 0 {
		return errors.New("the folder above it can be written by others")
	}
	return nil
}

// freeBytes is the space an unprivileged write may still use on the file
// system of dir (ok false: not known).
func freeBytes(dir string) (uint64, bool) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(dir, &st); err != nil {
		return 0, false
	}
	return st.Bavail * uint64(st.Bsize), true // #nosec G115 -- a block size is positive
}
