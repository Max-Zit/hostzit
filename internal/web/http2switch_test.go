package web

import (
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/max-zit/hostzit/internal/store"
)

func TestHTTP2Switch(t *testing.T) {
	e := newEnv(t)
	a := e.setupAdmin()
	form := url.Values{"mode": {"shared"}, "server_name": {"host1.hostzit.test"}, "ipv4": {"192.0.2.10"}, "nameservers": {"ns1.hostzit.test\nns2.hostzit.test"},
		"default_php": {"8.4"}, "grace_days": {"14"}, "spf": {"v=spf1 a mx ~all"}, "http2": {"on"}}
	a.ok("/settings/hosting", form)
	if e.srv.hostingSettings(t.Context()).NoHTTP2 || !strings.Contains(a.page("/settings/hosting"), `name="http2" checked`) {
		t.Fatal("HTTP/2 not on by default")
	}
	form.Del("http2")
	a.ok("/settings/hosting", form)
	if !e.srv.hostingSettings(t.Context()).NoHTTP2 || strings.Contains(a.page("/settings/hosting"), `name="http2" checked`) {
		t.Fatal("HTTP/2 not switched off")
	}
	if !strings.Contains(a.page("/audit"), "HTTP/2 on the websites: off") {
		t.Error("switch not in the audit log")
	}
}

// The background rewrite after a server-wide switch loads every site again
// right before writing it: a customer's save meanwhile wins, and a site
// deleted meanwhile is not written back.
func TestReapplySitesReloads(t *testing.T) {
	e := newEnv(t)
	a := e.setupAdmin()
	ctx := t.Context()
	a.ok("/settings/hosting", url.Values{"mode": {"shared"}, "ipv4": {"192.0.2.10"}, "nameservers": {"ns1.hostzit.test"}, "default_php": {"8.4"}, "grace_days": {"14"}})
	a.ok("/packages/new", url.Values{"name": {"P"}, "slug": {"p"}, "max_sites": {"5"}, "max_dbs": {"1"}, "max_zones": {"5"}, "disk_mb": {"100"}, "inodes": {"0"},
		"cpu_percent": {"100"}, "memory_mb": {"512"}, "processes": {"50"}, "io_weight": {"100"}, "php_workers": {"2"}, "php_memory_mb": {"128"}, "upload_mb": {"16"}})
	a.ok("/customers/new", url.Values{"username": {"one"}, "package": {"1"}, "domain": {"keep.example.org"}, "password": {"one password 1234"}})
	a.ok("/customers/new", url.Values{"username": {"two"}, "package": {"1"}, "domain": {"gone.example.org"}, "password": {"two password 1234"}})
	keep, err := e.st.SiteForName(ctx, "keep.example.org")
	if err != nil {
		t.Fatal(err)
	}
	gone, err := e.st.SiteForName(ctx, "gone.example.org")
	if err != nil {
		t.Fatal(err)
	}
	seen := map[int64][]int{}
	err = e.srv.reapplySites(ctx, "test", func(x *store.Site) bool {
		seen[x.ID] = append(seen[x.ID], x.CacheMinutes)
		if len(seen[x.ID]) == 1 {
			// the list is read; now the customer saves, or deletes the site
			switch x.ID {
			case keep.ID:
				y, _ := e.st.SiteByID(ctx, x.ID)
				y.CacheMinutes = 42
				if err := e.st.SaveSite(ctx, y); err != nil {
					t.Fatal(err)
				}
			case gone.ID:
				if err := e.st.DeleteSite(ctx, x.ID); err != nil {
					t.Fatal(err)
				}
			}
		}
		return true
	})
	if err != nil {
		t.Fatal(err)
	}
	if l := seen[keep.ID]; len(l) != 2 || l[1] != 42 {
		t.Fatalf("not loaded again before writing: %v", l)
	}
	if l := seen[gone.ID]; len(l) != 1 {
		t.Fatalf("deleted site written back: %v", l)
	}
}

// A customer's save (applySite) and site delete wait for the account's
// lock that a background rewrite holds, and the rewrite itself, which holds
// it, does not lock again.
func TestApplySiteTakesAccountLock(t *testing.T) {
	e := newEnv(t)
	a := e.setupAdmin()
	ctx := t.Context()
	a.ok("/settings/hosting", url.Values{"mode": {"shared"}, "ipv4": {"192.0.2.10"}, "nameservers": {"ns1.hostzit.test"}, "default_php": {"8.4"}, "grace_days": {"14"}})
	a.ok("/packages/new", url.Values{"name": {"P"}, "slug": {"p"}, "max_sites": {"5"}, "max_dbs": {"1"}, "max_zones": {"5"}, "disk_mb": {"100"}, "inodes": {"0"},
		"cpu_percent": {"100"}, "memory_mb": {"512"}, "processes": {"50"}, "io_weight": {"100"}, "php_workers": {"2"}, "php_memory_mb": {"128"}, "upload_mb": {"16"}})
	a.ok("/customers/new", url.Values{"username": {"one"}, "package": {"1"}, "domain": {"keep.example.org"}, "password": {"one password 1234"}})
	x, err := e.st.SiteForName(ctx, "keep.example.org")
	if err != nil {
		t.Fatal(err)
	}
	unlock := e.srv.lockCustomer(x.CustomerID)
	done := make(chan error, 2)
	go func() { done <- e.srv.applySite(ctx, "test", x, false) }()
	go func() { done <- e.srv.deleteSite(ctx, "test", x, map[string]any{"account": "one", "id": x.ID}) }()
	select {
	case <-done:
		t.Fatal("a site was applied or deleted while the account was locked")
	case <-time.After(300 * time.Millisecond):
	}
	unlock()
	for range 2 {
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Fatal("still waiting after the lock was released")
		}
	}
	// the rewrite holds the lock while it applies: no second lock
	a.ok("/customers/new", url.Values{"username": {"two"}, "package": {"1"}, "domain": {"two.example.org"}, "password": {"two password 1234"}})
	ch := make(chan error, 1)
	go func() { ch <- e.srv.reapplySites(ctx, "test", func(*store.Site) bool { return true }) }()
	select {
	case err := <-ch:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the background rewrite locked itself out")
	}
}
