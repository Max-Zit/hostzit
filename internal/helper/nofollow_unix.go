//go:build !windows

package helper

import (
	"errors"
	"os"
	"syscall"
)

const openNoFollow = syscall.O_NOFOLLOW | syscall.O_DIRECTORY

const noFollowFile = syscall.O_NOFOLLOW

// noBlockFile: opening a FIFO an account put in place of a file must not
// wait for a writer.
const noBlockFile = syscall.O_NONBLOCK

// fileOwner is the uid of a file.
func fileOwner(st os.FileInfo) (int, bool) {
	s, ok := st.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return int(s.Uid), true
}

// fileLinks is the number of hard links of a file.
func fileLinks(st os.FileInfo) (uint64, bool) {
	s, ok := st.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return uint64(s.Nlink), true // #nosec G115 -- a link count is never negative
}

// refusedOpen: opening a spool file failed because it is a link (O_NOFOLLOW
// gives ELOOP, EMLINK on BSD) or a socket (ENXIO), not for a passing reason.
func refusedOpen(err error) bool {
	return errors.Is(err, syscall.ELOOP) || errors.Is(err, syscall.EMLINK) || errors.Is(err, syscall.ENXIO)
}
