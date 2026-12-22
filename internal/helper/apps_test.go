package helper

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/max-zit/hostzit/internal/hosting"
)

// An application gets its unit plus the root-owned socket nginx uses and the
// forwarder into the cage; removing it removes all three, and a missing
// socket-proxyd is a clear error instead of a site that answers 502.
func TestApplyAppsProxy(t *testing.T) {
	h, fr, root, _ := newTest(t)
	for _, p := range []string{"/usr/bin/node", "/usr/bin/npm"} {
		full := filepath.Join(root, filepath.FromSlash(p))
		_ = os.MkdirAll(filepath.Dir(full), 0o755)
		_ = os.WriteFile(full, []byte("x"), 0o755)
	}
	a := testAccount()
	a.Limits.Apps = 2
	a.Apps = []hosting.App{{Name: "api", Kind: "node", Root: "apps/api", Command: "node server.js"}}
	if r := call(t, h, "account.apply", a); r.OK || !strings.Contains(r.Error, "systemd-socket-proxyd") {
		t.Fatalf("without socket-proxyd: %+v", r)
	}
	full := filepath.Join(root, filepath.FromSlash(hosting.AppProxyBin))
	_ = os.MkdirAll(filepath.Dir(full), 0o755)
	_ = os.WriteFile(full, []byte("x"), 0o755)
	if r := call(t, h, "account.apply", a); !r.OK {
		t.Fatal(r.Error)
	}
	if s := read(t, root, "/etc/systemd/system/hz-appsock-shop-api.socket"); !strings.Contains(s, "ListenStream=/run/hostzit-apps/shop/app-api.sock") || !strings.Contains(s, "SocketGroup=hostzit-web") {
		t.Error(s)
	}
	if s := read(t, root, "/etc/systemd/system/hz-appsock-shop-api.service"); !strings.Contains(s, "systemd-socket-proxyd --connections-max=4096 /.sock/app-api.sock") {
		t.Error(s)
	}
	_ = read(t, root, "/etc/systemd/system/hz-app-shop-api.service")
	// a changed socket: the forwarder stops with it (a socket restart while
	// it runs would leave no socket file and a refused start), then the
	// socket starts again
	stop, start := fr.indexOf("systemctl stop hz-appsock-shop-api.service hz-appsock-shop-api.socket"), fr.indexOf("systemctl start hz-appsock-shop-api.socket")
	if stop < 0 || start < stop || fr.has("systemctl restart hz-appsock-shop-api.socket") || fr.has("try-restart") {
		t.Errorf("socket change: stop %d start %d in %v", stop, start, fr.calls)
	}
	for _, want := range []string{"systemctl enable hz-app-shop-api.service hz-appsock-shop-api.socket",
		"systemctl reset-failed hz-appsock-shop-api.socket hz-appsock-shop-api.service", "systemctl restart hz-app-shop-api.service"} {
		if !fr.has(want) {
			t.Errorf("missing call %q in %v", want, fr.calls)
		}
	}
	// only the forwarder changed: a running one restarts, the socket stays
	_ = os.Remove(filepath.Join(root, "etc/systemd/system/hz-appsock-shop-api.service"))
	fr.mu.Lock()
	fr.calls = nil
	fr.mu.Unlock()
	if r := call(t, h, "account.apply", a); !r.OK {
		t.Fatal(r.Error)
	}
	if !fr.has("systemctl try-restart hz-appsock-shop-api.service") || fr.has("systemctl stop hz-appsock") || !fr.has("systemctl start hz-appsock-shop-api.socket") {
		t.Errorf("forwarder change: %v", fr.calls)
	}

	// suspended: everything of the application stops
	a.Suspended = true
	if r := call(t, h, "account.apply", a); !r.OK {
		t.Fatal(r.Error)
	}
	if !fr.has("systemctl disable --now hz-appsock-shop-api.socket hz-appsock-shop-api.service hz-app-shop-api.service") {
		t.Errorf("suspend: %v", fr.calls)
	}

	// removed: all three units go
	a.Suspended, a.Apps = false, nil
	if r := call(t, h, "account.apply", a); !r.OK {
		t.Fatal(r.Error)
	}
	for _, u := range []string{"hz-app-shop-api.service", "hz-appsock-shop-api.socket", "hz-appsock-shop-api.service"} {
		if !fr.has("systemctl disable --now " + u) {
			t.Errorf("%s not stopped: %v", u, fr.calls)
		}
		if _, err := os.Stat(filepath.Join(root, "etc", "systemd", "system", u)); err == nil {
			t.Errorf("%s left behind", u)
		}
	}
}

func TestAppProxyUnitNames(t *testing.T) {
	for n, want := range map[string]bool{
		"hz-appsock-shop-api.socket": true, "hz-appsock-shop-api.service": true, "hz-appsock-shop1-api.socket": false,
		"hz-app-shop-api.service": false, "hz-appsock-shop-api.timer": false,
	} {
		if isAppProxyUnit(n, "shop") != want {
			t.Errorf("%s: want %v", n, want)
		}
	}
	if !isAppUnit("hz-app-shop-web.service", "shop") || isAppUnit("hz-appsock-shop-api.service", "shop") {
		t.Error("isAppUnit")
	}
}

// indexOf: the position of the first call containing sub (-1: none).
func (f *fakeRun) indexOf(sub string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	for i, c := range f.calls {
		if strings.Contains(c, sub) {
			return i
		}
	}
	return -1
}
