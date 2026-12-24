//go:build windows

package helper

import (
	"os"
	"syscall"
	"time"
)

// changeTime: on Windows (tests only) the creation time, which a copy
// that keeps the modification time does not keep either.
func changeTime(fi os.FileInfo) time.Time {
	if d, ok := fi.Sys().(*syscall.Win32FileAttributeData); ok {
		return time.Unix(0, d.CreationTime.Nanoseconds())
	}
	return fi.ModTime()
}
