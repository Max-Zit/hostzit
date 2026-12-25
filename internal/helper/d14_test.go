package helper

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// D14: without secondaries nobody may copy the zones (PowerDNS's default
// allows loopback, which every hosting account reaches); with secondaries
// only they may. Servers updated from 0.15 get the file at setup.
func TestNoSecondariesNoAXFR(t *testing.T) {
	h, fr, root, _ := newTest(t)
	conf := filepath.Join(root, filepath.FromSlash(secondaryConf))
	readConf := func() string { b, _ := os.ReadFile(conf); return string(b) }

	// an update of a server that never had secondaries: no file yet
	_ = os.MkdirAll(filepath.Dir(conf), 0o755)
	h.secondaryConfUpgrade(t.Context())
	if _, err := os.Stat(conf); err == nil {
		t.Fatal("written on a server without HostZit's PowerDNS")
	}
	_ = os.WriteFile(filepath.Join(root, filepath.FromSlash(pdnsConf)), []byte("launch=gsqlite3\n"), 0o640)
	h.secondaryConfUpgrade(t.Context())
	if s := readConf(); !strings.Contains(s, "\nallow-axfr-ips=\n") || strings.Contains(s, "primary=yes") || !fr.has("restart pdns") {
		t.Fatalf("upgrade:\n%s\n%v", s, fr.calls)
	}
	fr.calls = nil
	h.secondaryConfUpgrade(t.Context())
	if fr.has("restart pdns") {
		t.Fatal("a second setup restarted PowerDNS again")
	}

	if r := call(t, h, "dns.secondaries", secondariesArgs{IPs: []string{"192.0.2.53"}}); !r.OK {
		t.Fatal(r.Error)
	}
	if s := readConf(); !strings.Contains(s, "\nallow-axfr-ips=192.0.2.53\n") {
		t.Fatalf("with a secondary:\n%s", s)
	}
	if r := call(t, h, "dns.secondaries", secondariesArgs{}); !r.OK {
		t.Fatal(r.Error)
	}
	if s := readConf(); !strings.Contains(s, "\nallow-axfr-ips=\n") || strings.Contains(s, "192.0.2.53") || h.dnsCatalog() != "" {
		t.Fatalf("secondaries removed:\n%s", s)
	}
}
