package helper

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// D26: before PHP-FPM starts, a link (or FIFO, socket, device) at the
// master's log is replaced by an empty regular file; a regular file and a
// folder stay as they are, and a missing log is left for FPM to create.
func TestFPMLogReady(t *testing.T) {
	h, _, root, _ := newTest(t)
	logs := filepath.Join(root, "home", "shop", "logs")
	if err := os.MkdirAll(logs, 0o700); err != nil {
		t.Fatal(err)
	}
	log := filepath.Join(logs, "php84-fpm.log")
	if fixed, err := h.fpmLogReady("shop", 1000005, "8.4"); fixed || err != nil {
		t.Fatalf("missing: %v %v", fixed, err)
	}
	if _, err := os.Lstat(log); !os.IsNotExist(err) {
		t.Fatal("a missing log was created")
	}
	_ = os.WriteFile(log, []byte("old lines\n"), 0o600)
	if fixed, err := h.fpmLogReady("shop", 1000005, "8.4"); fixed || err != nil {
		t.Fatalf("regular: %v %v", fixed, err)
	}
	if b, _ := os.ReadFile(log); string(b) != "old lines\n" {
		t.Fatalf("a regular log was changed: %q", b)
	}
	if _, err := h.fpmLogReady("shop", 1, "8;4"); err == nil {
		t.Fatal("invalid version accepted")
	}
	if runtime.GOOS == "windows" {
		return // links need rights here; FIFOs: fpmlog_linux_test.go
	}
	_ = os.Remove(log)
	target := filepath.Join(root, "elsewhere")
	_ = os.WriteFile(target, []byte("keep"), 0o600)
	if err := os.Symlink(target, log); err != nil {
		t.Fatal(err)
	}
	if fixed, err := h.fpmLogReady("shop", 1000005, "8.4"); !fixed || err != nil {
		t.Fatalf("link: %v %v", fixed, err)
	}
	if fi, err := os.Lstat(log); err != nil || !fi.Mode().IsRegular() || fi.Size() != 0 {
		t.Fatalf("not a fresh regular file: %v %v", fi, err)
	}
	if b, _ := os.ReadFile(target); string(b) != "keep" {
		t.Fatal("the link's target was touched")
	}
}
