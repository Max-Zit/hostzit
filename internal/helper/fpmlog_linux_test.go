//go:build linux

package helper

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// D26: a FIFO as the FPM master's log (its open would block the start of
// PHP-FPM inside account.apply) is replaced by a regular file.
func TestFPMLogReadyFIFO(t *testing.T) {
	h, _, root, _ := newTest(t)
	logs := filepath.Join(root, "home", "shop", "logs")
	if err := os.MkdirAll(logs, 0o700); err != nil {
		t.Fatal(err)
	}
	log := filepath.Join(logs, "php83-fpm.log")
	if err := syscall.Mkfifo(log, 0o600); err != nil {
		t.Skip("no FIFO:", err)
	}
	if fixed, err := h.fpmLogReady("shop", os.Getuid(), "8.3"); !fixed || err != nil {
		t.Fatalf("fifo: %v %v", fixed, err)
	}
	if fi, err := os.Lstat(log); err != nil || !fi.Mode().IsRegular() {
		t.Fatalf("still not a regular file: %v %v", fi, err)
	}
}
