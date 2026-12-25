package helper

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/max-zit/hostzit/internal/hosting"
)

// D12: the variables of an application go into a root-only file, not into
// its world-readable unit; a changed variable restarts the application,
// and the file goes with the application (and with its last variable).
func TestApplyAppsEnvFile(t *testing.T) {
	h, fr, root, _ := newTest(t)
	for _, p := range []string{"/usr/bin/node", "/usr/bin/npm", hosting.AppProxyBin} {
		full := filepath.Join(root, filepath.FromSlash(p))
		_ = os.MkdirAll(filepath.Dir(full), 0o755)
		_ = os.WriteFile(full, []byte("x"), 0o755)
	}
	a := testAccount()
	a.Limits.Apps = 2
	a.Apps = []hosting.App{{Name: "api", Kind: "node", Root: "apps/api", Command: "node server.js", Env: map[string]string{"DATABASE_URL": "mysql://u:secret@x/db"}}}
	if r := call(t, h, "account.apply", a); !r.OK {
		t.Fatal(r.Error)
	}
	unit := read(t, root, "/etc/systemd/system/hz-app-shop-api.service")
	if strings.Contains(unit, "secret") || !strings.Contains(unit, "EnvironmentFile=/etc/hostzit/apps/hz-app-shop-api.env") {
		t.Fatalf("unit: %s", unit)
	}
	envPath := "/etc/hostzit/apps/hz-app-shop-api.env"
	if s := read(t, root, envPath); !strings.Contains(s, `DATABASE_URL="mysql://u:secret@x/db"`) {
		t.Fatalf("env file: %s", s)
	}
	if runtime.GOOS != "windows" {
		if fi, _ := os.Stat(filepath.Join(root, filepath.FromSlash(envPath))); fi == nil || fi.Mode().Perm() != 0o600 {
			t.Fatalf("env file mode: %v", fi)
		}
		if fi, _ := os.Stat(filepath.Join(root, "etc", "hostzit", "apps")); fi == nil || fi.Mode().Perm() != 0o700 {
			t.Fatalf("env folder mode: %v", fi)
		}
	}

	// nothing changed: no restart
	fr.mu.Lock()
	fr.calls = nil
	fr.mu.Unlock()
	if r := call(t, h, "account.apply", a); !r.OK {
		t.Fatal(r.Error)
	}
	if fr.has("systemctl restart hz-app-shop-api.service") {
		t.Error("restarted without a change")
	}
	// only a variable changed: the unit is the same, the application restarts
	a.Apps[0].Env["DATABASE_URL"] = "mysql://u:other@x/db"
	if r := call(t, h, "account.apply", a); !r.OK {
		t.Fatal(r.Error)
	}
	if !fr.has("systemctl restart hz-app-shop-api.service") || !strings.Contains(read(t, root, envPath), "other") {
		t.Errorf("variable change: %v", fr.calls)
	}

	// the last variable removed: the file goes, the unit no longer names it
	a.Apps[0].Env = nil
	if r := call(t, h, "account.apply", a); !r.OK {
		t.Fatal(r.Error)
	}
	if _, err := os.Stat(filepath.Join(root, filepath.FromSlash(envPath))); err == nil {
		t.Error("env file of an application without variables left behind")
	}
	if strings.Contains(read(t, root, "/etc/systemd/system/hz-app-shop-api.service"), "EnvironmentFile") {
		t.Error("unit still names the env file")
	}

	// the application removed: its file goes too
	a.Apps[0].Env = map[string]string{"A": "1"}
	if r := call(t, h, "account.apply", a); !r.OK {
		t.Fatal(r.Error)
	}
	a.Apps = nil
	if r := call(t, h, "account.apply", a); !r.OK {
		t.Fatal(r.Error)
	}
	if _, err := os.Stat(filepath.Join(root, filepath.FromSlash(envPath))); err == nil {
		t.Error("env file of a removed application left behind")
	}
}
