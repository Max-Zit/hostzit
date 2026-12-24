//go:build !linux && !windows

package helper

import (
	"os"
	"time"
)

// changeTime: elsewhere only the modification time is known.
func changeTime(fi os.FileInfo) time.Time { return fi.ModTime() }
