//go:build linux

package helper

import (
	"os"
	"syscall"
	"time"
)

// changeTime is the inode change time of a file: when it was written into
// this directory, also when the copy kept the original modification time
// (rsync -a, scp -p).
func changeTime(fi os.FileInfo) time.Time {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return time.Unix(st.Ctim.Unix())
	}
	return fi.ModTime()
}
