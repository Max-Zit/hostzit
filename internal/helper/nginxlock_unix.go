//go:build !windows

package helper

import (
	"errors"
	"fmt"
	"os"
	"syscall"
	"time"
)

// lockWait is how long lockFile waits for the lock (tests shorten it).
var lockWait = 60 * time.Second

// lockFile takes an exclusive flock on path (made 0600 when missing) and
// returns its release. It waits at most lockWait: a program that hangs while
// holding the lock (EmailZit's helper) must not block every nginx change of
// HostZit forever.
func lockFile(path string) (func(), error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|noFollowFile, 0o600) // #nosec G304 -- fixed path of the shared nginx lock
	if err != nil {
		return nil, err
	}
	deadline := time.Now().Add(lockWait)
	for {
		err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) // #nosec G115 -- a file descriptor fits an int
		if err == nil {
			break
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) && !errors.Is(err, syscall.EINTR) {
			_ = f.Close()
			return nil, err
		}
		if time.Now().After(deadline) {
			_ = f.Close()
			return nil, fmt.Errorf("%s is held by another program (EmailZit?) for more than %s; try again later", path, lockWait)
		}
		time.Sleep(200 * time.Millisecond)
	}
	return func() {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN) // #nosec G115 -- a file descriptor fits an int
		_ = f.Close()
	}, nil
}
