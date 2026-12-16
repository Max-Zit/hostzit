//go:build !windows

package helper

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// A FIFO in place of a message must neither hang the helper nor be read.
func TestReadAccountFileFIFO(t *testing.T) {
	root := t.TempDir()
	o := &OS{Root: root}
	dir := filepath.Join(root, "var/spool/hostzit/shop")
	_ = os.MkdirAll(dir, 0o700)
	if err := syscall.Mkfifo(filepath.Join(dir, "f.eml"), 0o600); err != nil {
		t.Skip("no FIFO:", err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := o.ReadAccountFile("/var/spool/hostzit/shop/f.eml", 100)
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("FIFO read")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the helper waits on a FIFO")
	}
}
