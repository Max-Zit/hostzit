package helper

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// D17: adopting a received archive never replaces one of the same name
// that waits for its import; the waiting one stays as it was.
func TestAdoptArchiveNoReplace(t *testing.T) {
	from, to := t.TempDir(), filepath.Join(t.TempDir(), "import")
	name := "hostzit-20261225-101010-abc.tar.gz"
	_ = os.WriteFile(filepath.Join(from, name), []byte("first"), 0o600)
	if err := adoptArchive(from, to, name); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(from, name)); !os.IsNotExist(err) {
		t.Fatalf("still in the transfer folder: %v", err)
	}
	_ = os.WriteFile(filepath.Join(from, name), []byte("second"), 0o600)
	err := adoptArchive(from, to, name)
	if err == nil || !strings.Contains(err.Error(), "already waiting") {
		t.Fatalf("second adopt: %v", err)
	}
	if b, _ := os.ReadFile(filepath.Join(to, name)); string(b) != "first" {
		t.Fatalf("the waiting archive was replaced: %q", b)
	}
	if err := adoptArchive(from, to, "hostzit-missing.tar.gz"); err == nil {
		t.Fatal("a missing archive was adopted")
	}
}
