package helper

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// D24: site.log, site.cache.purge, cert.install and site.delete check that
// the site id belongs to the named account (its nginx configuration is in
// that account's folder) and never touch another account's site.
func TestSiteOpsCheckAccount(t *testing.T) {
	h, _, root, _ := newTest(t)
	put := func(p, s string) {
		full := filepath.Join(root, filepath.FromSlash(p))
		_ = os.MkdirAll(filepath.Dir(full), 0o755)
		_ = os.WriteFile(full, []byte(s), 0o644)
	}
	exists := func(p string) bool {
		_, err := os.Stat(filepath.Join(root, filepath.FromSlash(p)))
		return err == nil
	}
	// site 5 belongs to blog
	put("/etc/nginx/zit.d/hostzit/sites/blog/5.conf", "server {}")
	put("/var/cache/hostzit/pages/5/a/x", "page")
	put("/var/log/hostzit/sites/5/access.log", "GET /secret\n")
	put("/var/lib/hostzit/certs/5/privkey.pem", "key")

	if r := call(t, h, "site.cache.purge", siteRef{Account: "shop", ID: 5}); !r.OK || !strings.Contains(string(r.Result), `"removed":0`) || !exists("/var/cache/hostzit/pages/5/a/x") {
		t.Fatalf("purge of another account's site: %+v", r)
	}
	if r := call(t, h, "site.log", logArgs{Account: "shop", ID: 5, Kind: "access"}); !r.OK || strings.Contains(string(r.Result), "secret") {
		t.Fatalf("log of another account's site: %+v", r)
	}
	if r := call(t, h, "cert.install", certArgs{Account: "shop", ID: 5, FullChain: "x", Key: "y"}); r.OK || !strings.Contains(r.Error, "does not belong") {
		t.Fatalf("certificate for another account's site: %+v", r)
	}
	if r := call(t, h, "site.delete", siteRef{Account: "shop", ID: 5}); r.OK || !strings.Contains(r.Error, "does not belong") {
		t.Fatalf("delete of another account's site: %+v", r)
	}
	for _, p := range []string{"/etc/nginx/zit.d/hostzit/sites/blog/5.conf", "/var/cache/hostzit/pages/5/a/x", "/var/log/hostzit/sites/5/access.log", "/var/lib/hostzit/certs/5/privkey.pem"} {
		if !exists(p) {
			t.Errorf("%s of blog's site removed", p)
		}
	}
	// the owner may
	if r := call(t, h, "site.cache.purge", siteRef{Account: "blog", ID: 5}); !r.OK || !strings.Contains(string(r.Result), `"removed":1`) {
		t.Fatalf("purge by the owner: %+v", r)
	}
	if r := call(t, h, "site.delete", siteRef{Account: "blog", ID: 5}); !r.OK {
		t.Fatalf("delete by the owner: %+v", r)
	}
	if exists("/var/lib/hostzit/certs/5") || exists("/etc/nginx/zit.d/hostzit/sites/blog/5.conf") {
		t.Error("the owner's delete left files")
	}
}
