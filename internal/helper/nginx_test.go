package helper

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/max-zit/hostzit/internal/hosting"
)

// The password files of protected folders go with the configuration: a
// change nginx refuses (test or reload) puts them back as well, so the
// running configuration never points at a password file that is gone.
func TestNginxApplyRollsBackPasswordsAndReload(t *testing.T) {
	h, fr, root, _ := newTest(t)
	if r := call(t, h, "account.apply", testAccount()); !r.OK {
		t.Fatal(r.Error)
	}
	s := hosting.Site{ID: 4, Account: "shop", Domain: "shop.test.com", DocRoot: "sites/shop.test.com/public", PHPVersion: "8.4", UploadMB: 32,
		Protected: []hosting.Protected{{Path: "/private", Users: []hosting.HTUser{{Name: "ana", Hash: "$2a$10$abcdefghijklmnopqrstuuJ3Wq0x8m2Qe3OQ9cRkDuB6m4bkLQ8Wq"}}}}}
	if r := call(t, h, "site.apply", siteApplyArgs{Site: s}); !r.OK {
		t.Fatal(r.Error)
	}
	pw := filepath.Join(root, filepath.FromSlash(hosting.HtpasswdPath(4, 0)))
	if b, err := os.ReadFile(pw); err != nil || !strings.Contains(string(b), "ana:") {
		t.Fatalf("password file: %q %v", b, err)
	}
	// the folder is no longer protected, but nginx refuses the change
	fr.fail["nginx -t"] = true
	s.Protected = nil
	if r := call(t, h, "site.apply", siteApplyArgs{Site: s}); r.OK {
		t.Fatal("refused change applied")
	}
	if _, err := os.Stat(pw); err != nil {
		t.Fatal("password file of the running configuration removed")
	}
	delete(fr.fail, "nginx -t")
	// the reload of a running nginx fails: the files go back too
	fr.fail["systemctl reload nginx"] = true
	s.Domain = "other.test.com"
	if r := call(t, h, "site.apply", siteApplyArgs{Site: s}); r.OK || !strings.Contains(r.Error, "nothing was changed") {
		t.Fatalf("%+v", r)
	}
	if conf := read(t, root, "/etc/nginx/zit.d/hostzit/sites/shop/4.conf"); !strings.Contains(conf, "server_name shop.test.com;") {
		t.Fatal("configuration not restored after the failed reload")
	}
	if _, err := os.Stat(pw); err != nil {
		t.Fatal("password file not restored after the failed reload")
	}
}
