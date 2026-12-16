//go:build !windows

package helper

import (
	"os"
	"syscall"
)

// lockFile takes an exclusive flock on path (made 0600 when missing) and
// returns its release.
func lockFile(path string) (func(), error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|noFollowFile, 0o600) // #nosec G304 -- fixed path of the shared nginx lock
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil { // #nosec G115 -- a file descriptor fits an int
		_ = f.Close()
		return nil, err
	}
	return func() {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN) // #nosec G115 -- a file descriptor fits an int
		_ = f.Close()
	}, nil
}
