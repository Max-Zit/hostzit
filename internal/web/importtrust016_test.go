package web

import (
	"context"
	"encoding/json"
	"net/url"
	"strings"
	"testing"
)

// D4 + D19: an archive's manifest (Import page: a customer's backup, a
// fetched remote archive) never sets the password hash or the e-mail
// address, and its package is a hint only; a move's manifest from the
// source panel (API) still does all three.
func TestImportFromArchiveIsNotTrusted(t *testing.T) {
	e, a, shop, _ := logicEnv(t)
	ctx := context.Background()
	a.ok("/packages/new", url.Values{"name": {"Big"}, "slug": {"big"}, "max_sites": {"50"}, "max_dbs": {"50"}, "max_zones": {"50"}, "disk_mb": {"100000"}, "inodes": {"0"},
		"cpu_percent": {"400"}, "memory_mb": {"4096"}, "processes": {"200"}, "io_weight": {"100"}, "php_workers": {"8"}, "php_memory_mb": {"256"}, "upload_mb": {"64"}})
	small, _ := e.st.PackageBySlug(ctx, "p")
	big, _ := e.st.PackageBySlug(ctx, "big")
	hash, err := e.st.PasswordHash(ctx, shop.UserID)
	if err != nil || hash == "" {
		t.Fatal(err)
	}
	manifest := func(user string) *Manifest {
		return &Manifest{Product: "hostzit", Package: "big", PasswordHash: hash, Customer: map[string]string{"username": user, "email": "planted@evil.example", "name": "X"}}
	}
	oh := &opHelper{next: e.hp, answer: func(op, args string, result any) (bool, error) {
		switch {
		case op == "import.stage", op == "files" && (strings.Contains(args, `"op":"list"`) || strings.Contains(args, `"op":"delete"`)):
			return true, nil
		case op == "import.manifest":
			b, _ := json.Marshal(manifest("viapage"))
			out, _ := json.Marshal(map[string]string{"manifest": string(b)})
			return true, json.Unmarshal(out, result)
		case op == "import.list":
			return true, nil
		}
		return false, nil
	}}
	e.srv.help = oh

	// from an archive: the chosen package, a new password, no e-mail
	rep, c, err := e.srv.importHostZit(ctx, "test", "hostzit-x.tar.gz", "fromarch", small.ID, manifest("fromarch"), false)
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := e.st.PasswordHash(ctx, c.UserID); got == hash {
		t.Error("the archive's password hash was taken")
	}
	c, _ = e.st.CustomerByRef(ctx, "fromarch")
	if c.Email != "" || c.PackageID != small.ID {
		t.Errorf("e-mail %q, package %d (want empty, %d)", c.Email, c.PackageID, small.ID)
	}
	notes := strings.Join(rep.Notes, "\n")
	if !strings.Contains(notes, "planted@evil.example") || !strings.Contains(notes, `"big"`) || !strings.Contains(notes, "new password") {
		t.Errorf("notes: %s", notes)
	}
	// from an archive without a package: refused
	if _, _, err := e.srv.importHostZit(ctx, "test", "hostzit-x.tar.gz", "nopkg", 0, manifest("nopkg"), false); err == nil || !strings.Contains(err.Error(), "choose the package") {
		t.Errorf("no package: %v", err)
	}
	// the Import page refuses a HostZit archive without a package
	st, body, _ := a.post("/import", url.Values{"file": {"hostzit-x.tar.gz"}, "username": {"viapage"}, "package": {""}})
	if st >= 400 || !strings.Contains(a.page("/import"), "Choose the package for this archive") {
		t.Errorf("Import page without a package: %d %s", st, body)
	}
	if _, err := e.st.CustomerByRef(ctx, "viapage"); err == nil {
		t.Error("the Import page made an account without a chosen package")
	}
	// a move (the source panel's manifest): package, password and e-mail kept
	_, c, err = e.srv.importHostZit(ctx, "test", "hostzit-y.tar.gz", "moved", 0, manifest("moved"), true)
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := e.st.PasswordHash(ctx, c.UserID); got != hash {
		t.Error("a move lost the password")
	}
	c, _ = e.st.CustomerByRef(ctx, "moved")
	if c.Email != "planted@evil.example" || c.PackageID != big.ID {
		t.Errorf("move: e-mail %q, package %d", c.Email, c.PackageID)
	}
}
