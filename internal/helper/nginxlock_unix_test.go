//go:build !windows

package helper

import (
	"path/filepath"
	"testing"
	"time"
)

// While EmailZit holds /run/zit-nginx.lock, HostZit's helper neither writes
// nor tests nor reloads nginx's configuration.
func TestNginxApplyWaitsForSharedLock(t *testing.T) {
	h, fr, root, _ := newTest(t)
	unlock, err := lockFile(filepath.Join(root, "run", "zit-nginx.lock"))
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		done <- h.nginxApply(t.Context(), map[string][]byte{"/etc/nginx/conf.d/hostzit.conf": []byte("# x\n")}, nil)
	}()
	select {
	case <-done:
		t.Fatal("nginx changed while the shared lock was held")
	case <-time.After(300 * time.Millisecond):
	}
	if fr.has("nginx -t") {
		t.Fatal("nginx tested while the shared lock was held")
	}
	unlock()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("nginxApply still waits after the lock was released")
	}
	if !fr.has("systemctl reload nginx") {
		t.Fatal("no reload")
	}
}
