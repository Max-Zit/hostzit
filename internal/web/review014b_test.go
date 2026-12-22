package web

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/max-zit/hostzit/internal/store"
)

var pkgForm = url.Values{"name": {"P"}, "slug": {"p"}, "max_sites": {"5"}, "max_dbs": {"5"}, "max_zones": {"5"}, "disk_mb": {"1000"}, "inodes": {"0"},
	"cpu_percent": {"100"}, "memory_mb": {"512"}, "processes": {"50"}, "io_weight": {"100"}, "php_workers": {"2"}, "php_memory_mb": {"128"}, "upload_mb": {"8"}}

// A package save applies its customers one after the other in one job;
// each is read again first, so a customer suspended or moved meanwhile is
// not applied with the old copy.
func TestPackageApplyOneJobFresh(t *testing.T) {
	e, a, shop, sc := logicEnv(t)
	ctx := context.Background()
	a.ok("/customers/new", url.Values{"username": {"blog"}, "package": {"1"}, "domain": {"blog.example.com"}, "password": {"blog password 123"}})
	e.srv.Wait()
	sc.mu.Lock()
	sc.calls = nil
	sc.mu.Unlock()
	a.ok("/packages/1", pkgForm)
	e.srv.Wait()
	jobs, _ := e.st.Jobs(ctx, 50)
	n := 0
	for _, j := range jobs {
		if j.Kind == "package.apply" {
			n++
			if j.Error != "" {
				t.Errorf("job failed: %s", j.Error)
			}
		}
	}
	if n != 1 {
		t.Fatalf("%d package.apply jobs, want one", n)
	}
	if sc.called("account.apply") != 2 {
		t.Fatalf("both customers expected: %v", sc.calls)
	}

	// shop moves to another package after the list was read: the change
	// of package 1 does not touch it
	a.ok("/packages/new", url.Values{"name": {"Q"}, "slug": {"q"}, "max_sites": {"5"}, "max_dbs": {"5"}, "max_zones": {"5"}, "disk_mb": {"1000"}, "inodes": {"0"},
		"cpu_percent": {"100"}, "memory_mb": {"512"}, "processes": {"50"}, "io_weight": {"100"}, "php_workers": {"2"}, "php_memory_mb": {"128"}, "upload_mb": {"16"}})
	q, err := e.st.PackageBySlug(ctx, "q")
	if err != nil {
		t.Fatal(err)
	}
	c, _ := e.st.CustomerByID(ctx, shop.ID)
	c.PackageID = q.ID
	if err := e.st.UpdateCustomer(ctx, c); err != nil {
		t.Fatal(err)
	}
	sc.mu.Lock()
	sc.calls = nil
	sc.mu.Unlock()
	if _, applied, _, err := e.srv.applyPackageChange(ctx, "admin", shop.ID, 1); applied || err != nil {
		t.Fatalf("customer on another package applied: %v %v", applied, err)
	}
	// suspended meanwhile: applied as suspended (the fresh copy)
	_ = e.st.SetCustomerStatus(ctx, shop.ID, store.StatusSuspended, "billing", nil)
	if _, applied, _, err := e.srv.applyPackageChange(ctx, "admin", shop.ID, q.ID); !applied || err != nil {
		t.Fatalf("not applied: %v %v", applied, err)
	}
	if !sc.has("account.apply", `"suspended":true`) {
		t.Fatalf("suspension undone: %v", sc.calls)
	}
	// terminated: skipped
	_ = e.st.SetCustomerStatus(ctx, shop.ID, store.StatusTerminated, "x", nil)
	if _, applied, _, _ := e.srv.applyPackageChange(ctx, "admin", shop.ID, q.ID); applied {
		t.Fatal("terminated customer applied")
	}
}

// A package change whose websites could not all be set up again is saved,
// audited and answered 200 with warnings (API) or a message (panel); only a
// failed account apply is an error.
func TestPackageChangeSiteFailureIsWarning(t *testing.T) {
	e, a, shop, sc := logicEnv(t)
	ctx := context.Background()
	a.ok("/packages/new", url.Values{"name": {"Q"}, "slug": {"q"}, "max_sites": {"5"}, "max_dbs": {"5"}, "max_zones": {"5"}, "disk_mb": {"1000"}, "inodes": {"0"},
		"cpu_percent": {"100"}, "memory_mb": {"512"}, "processes": {"50"}, "io_weight": {"100"}, "php_workers": {"2"}, "php_memory_mb": {"128"}, "upload_mb": {"16"}})
	sc.mu.Lock()
	sc.fail = func(op, args string) error {
		if op == "site.apply" {
			return errors.New("nginx -t failed")
		}
		return nil
	}
	sc.mu.Unlock()
	tok := e.makeToken(a, "billing", "customers:write")
	st, out, _ := e.apiCall(tok, http.MethodPut, "/api/v1/customers/shop/package", map[string]string{"package": "q"})
	if st != http.StatusOK || out["package"] != "q" || fmt.Sprint(out["warnings"]) != "[website not set up again: shop.example.com: nginx -t failed]" {
		t.Fatalf("API: %d %s", st, out["_body"])
	}
	if l, _ := e.st.AuditEntries(ctx, store.AuditFilter{Query: "customer.package"}); len(l) == 0 {
		t.Fatal("no audit entry")
	}
	// panel: saved, message names the website
	q2 := url.Values{"display_name": {""}, "email": {""}, "package": {"1"}, "php": {""}}
	_, _, loc := a.post("/customers/"+itoa(shop.ID), q2)
	_, body, _ := a.get(loc)
	if c, _ := e.st.CustomerByID(ctx, shop.ID); c.PackageID != 1 {
		t.Fatal("panel change not saved")
	}
	if !strings.Contains(body, "Saved, but these websites could not be set up again") || !strings.Contains(body, "shop.example.com") {
		t.Fatalf("panel message: %s", firstLine(body))
	}
	// the account itself fails: 502
	sc.mu.Lock()
	sc.fail = func(op, args string) error {
		if op == "account.apply" {
			return errors.New("useradd failed")
		}
		return nil
	}
	sc.mu.Unlock()
	if st, out, _ := e.apiCall(tok, http.MethodPut, "/api/v1/customers/shop/package", map[string]string{"package": "q"}); st != http.StatusBadGateway {
		t.Fatalf("account failure: %d %s", st, out["_body"])
	}
}

// W6: a staging copy that fails after its folder and database were made
// removes the folder it made (not one that was there before) and drops the
// staging database and user it created.
func TestStagingFailureCleansUp(t *testing.T) {
	e, _, c, sc := logicEnv(t)
	ctx := context.Background()
	sites, _ := e.st.Sites(ctx, c.ID)
	live := wpOn(t, e, sites[0].ID, "sites/shop.example.com/public", nil)
	sc.fail = func(op, args string) error {
		if op == "wp" && strings.Contains(args, "config") {
			return errors.New("wp-config.php not writable")
		}
		return nil
	}
	if _, err := e.srv.createStaging(ctx, "test", c, live); err == nil {
		t.Fatal("no error")
	}
	if !sc.has("site.delete", `"remove_files":"sites/staging.shop.example.com"`) {
		t.Fatalf("new folder not removed: %v", sc.calls)
	}
	if !sc.has("db.drop", "shop_stg") || !sc.has("db.user.drop", "shop_stg") {
		t.Fatalf("staging database not dropped: %v", sc.calls)
	}
	if dbs, _ := e.st.Databases(ctx, c.ID); len(dbs) != 0 {
		t.Fatalf("database rows left: %+v", dbs)
	}
	// the folder was there before: it stays
	if _, err := e.srv.worker2(ctx, "test", c, "mkdir", "sites/staging.shop.example.com"); err != nil {
		t.Fatal(err)
	}
	sc.mu.Lock()
	sc.calls = nil
	sc.mu.Unlock()
	if _, err := e.srv.createStaging(ctx, "test", c, live); err == nil {
		t.Fatal("no error")
	}
	if sc.called("site.delete") == 0 || sc.has("site.delete", "remove_files") {
		t.Fatalf("an older folder was removed (or the site kept): %d", sc.called("site.delete"))
	}
}

// W7: an expiring certificate is a failed renewal (event) only when HostZit
// renews it itself; an uploaded one gives no event.
func TestExpiringUploadedCertNoEvent(t *testing.T) {
	e, _, c := apiFixture(t)
	ctx := context.Background()
	sites, _ := e.st.Sites(ctx, c.ID)
	x := sites[0]
	x.AutoTLS = false
	if err := e.st.SaveSite(ctx, x); err != nil {
		t.Fatal(err)
	}
	soon := time.Now().Add(5 * 24 * time.Hour)
	if err := e.st.SetCert(ctx, x.ID, "ok", "", &soon, nil); err != nil {
		t.Fatal(err)
	}
	e.srv.checkNotices(ctx)
	if l, _ := e.st.Events(ctx, 0, 50); len(l) != 0 {
		t.Fatalf("event for an uploaded certificate: %+v", l[0])
	}
	x, _ = e.st.SiteByID(ctx, x.ID)
	x.AutoTLS = true
	if err := e.st.SaveSite(ctx, x); err != nil {
		t.Fatal(err)
	}
	e.srv.checkNotices(ctx)
	if l, _ := e.st.Events(ctx, 0, 50); len(l) != 1 || l[0].Kind != "cert.renew_failed" {
		t.Fatalf("events: %+v", l)
	}
}

// overNewLimits does not ask on a dedicated server (no package limits there).
func TestPackageLowerDedicatedNoQuestion(t *testing.T) {
	e, a, c, _ := logicEnv(t)
	ctx := context.Background()
	hs := e.srv.hostingSettings(ctx)
	hs.Mode = "dedicated"
	if err := e.st.SetSetting(ctx, settingHosting, hs); err != nil {
		t.Fatal(err)
	}
	if err := e.st.AddUsage(ctx, c.ID, store.UsageSample{At: time.Now(), DiskKB: 600 * 1024}); err != nil {
		t.Fatal(err)
	}
	f := url.Values{}
	for k, v := range pkgForm {
		f[k] = v
	}
	f.Set("disk_mb", "500")
	if st, body, _ := a.post("/packages/1", f); st != http.StatusSeeOther {
		t.Fatalf("asked on a dedicated server: %d %s", st, firstLine(body))
	}
	e.srv.Wait()
}
