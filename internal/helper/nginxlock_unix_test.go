//go:build !windows

package helper

import (
	"path/filepath"
	"strings"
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

// A lock that is never released (EmailZit hangs inside it) ends in a clear
// error after lockWait instead of blocking every nginx change.
func TestNginxLockTimesOut(t *testing.T) {
	h, _, root, _ := newTest(t)
	old := lockWait
	lockWait = 500 * time.Millisecond
	t.Cleanup(func() { lockWait = old })
	unlock, err := lockFile(filepath.Join(root, "run", "zit-nginx.lock"))
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	done := make(chan error, 1)
	go func() {
		done <- h.nginxApply(t.Context(), map[string][]byte{"/etc/nginx/conf.d/hostzit.conf": []byte("# x\n")}, nil)
	}()
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "held by another program") {
			t.Fatalf("lock wait ended with %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("still waiting for the lock")
	}
}
