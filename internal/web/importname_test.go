package web

import (
	"context"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/max-zit/hostzit/internal/hosting"
	"github.com/max-zit/hostzit/internal/store"
)

// Names out of an import archive (HostZit or cPanel) pass the same checks
// as a customer's new website: another account's names, the server's and
// the panel's names and the provider's own domain are refused and noted.
func TestImportNames(t *testing.T) {
	e := newEnv(t)
	a := e.setupAdmin()
	ctx := context.Background()
	a.ok("/settings/hosting", url.Values{"mode": {"shared"}, "server_name": {"host1.hostzit.test"}, "ipv4": {"192.0.2.10"}, "nameservers": {"ns1.hostzit.test\nns2.hostzit.test"},
		"default_php": {"8.4"}, "grace_days": {"14"}, "spf": {"v=spf1 a mx ~all"}, "panel_url": {"https://cp.panel-example.net:8443"}})
	a.ok("/packages/new", url.Values{"name": {"P"}, "slug": {"p"}, "max_sites": {"9"}, "max_dbs": {"1"}, "max_zones": {"9"}, "disk_mb": {"100"}, "inodes": {"0"},
		"cpu_percent": {"100"}, "memory_mb": {"512"}, "processes": {"50"}, "io_weight": {"100"}, "php_workers": {"2"}, "php_memory_mb": {"128"}, "upload_mb": {"16"}})
	a.ok("/customers/new", url.Values{"username": {"alpha"}, "package": {"1"}, "domain": {"alpha.example.com"}, "dns": {"on"}, "password": {"alpha password 123"}})
	a.ok("/customers/new", url.Values{"username": {"beta"}, "package": {"1"}, "password": {"beta password 123"}})
	beta, err := e.st.CustomerByRef(ctx, "beta")
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{
		"shop.alpha.example.com", // below another customer's zone
		"alpha.example.com",
		"host1.hostzit.test", // the server's own names
		"x.host1.hostzit.test",
		"cp.panel-example.net", // the panel's host and names below it
		"www.cp.panel-example.net",
		"other.hostzit.test", // under the provider's domain
		"bad name.example.org", "",
	} {
		if _, err := e.srv.importName(ctx, beta, bad); err == nil {
			t.Errorf("import name %q accepted", bad)
		}
	}
	if n, err := e.srv.importName(ctx, beta, "Shop.Example.ORG."); err != nil || n != "shop.example.org" {
		t.Fatalf("normal name: %q %v", n, err)
	}
	// the panel's own domain next to the panel host stays free
	if _, err := e.srv.importName(ctx, beta, "panel-example.net"); err != nil {
		t.Fatalf("parent of the panel host refused: %v", err)
	}
	rep := &ImportReport{}
	got := e.srv.importAliases(ctx, beta, "shop.example.org", []string{"WWW.shop.example.org", "blog.alpha.example.com", "cp.panel-example.net", "shop.example.org", "www.shop.example.org"}, rep)
	if !slices.Equal(got, []string{"www.shop.example.org"}) {
		t.Fatalf("aliases: %q", got)
	}
	if len(rep.Notes) != 2 || !strings.Contains(rep.Notes[0], "blog.alpha.example.com") || !strings.Contains(rep.Notes[1], "cp.panel-example.net") {
		t.Fatalf("notes: %q", rep.Notes)
	}
	// the customer's normal path refuses the panel host too (C1)
	b := e.client(e.panel.URL)
	b.ok("/login", url.Values{"username": {"beta"}, "password": {"beta password 123"}})
	if st, body, _ := b.post("/sites/new", url.Values{"domain": {"cp.panel-example.net"}}); st != http.StatusBadRequest || !strings.Contains(body, "names of the server itself") {
		t.Fatalf("panel host as a website: %d\n%s", st, firstLine(body))
	}
}

// DNS zones out of an import archive pass the same name checks: a zone at
// or below another account's zone, a name of the server or the provider's
// domain is refused and noted; a free one is created.
func TestImportZoneNames(t *testing.T) {
	e := newEnv(t)
	a := e.setupAdmin()
	ctx := context.Background()
	a.ok("/settings/hosting", url.Values{"mode": {"shared"}, "server_name": {"host1.hostzit.test"}, "ipv4": {"192.0.2.10"}, "nameservers": {"ns1.hostzit.test\nns2.hostzit.test"},
		"default_php": {"8.4"}, "grace_days": {"14"}, "spf": {"v=spf1 a mx ~all"}})
	a.ok("/packages/new", url.Values{"name": {"P"}, "slug": {"p"}, "max_sites": {"9"}, "max_dbs": {"1"}, "max_zones": {"9"}, "disk_mb": {"100"}, "inodes": {"0"},
		"cpu_percent": {"100"}, "memory_mb": {"512"}, "processes": {"50"}, "io_weight": {"100"}, "php_workers": {"2"}, "php_memory_mb": {"128"}, "upload_mb": {"16"}})
	a.ok("/customers/new", url.Values{"username": {"alpha"}, "package": {"1"}, "domain": {"alpha.example.com"}, "dns": {"on"}, "password": {"alpha password 123"}})
	a.ok("/customers/new", url.Values{"username": {"beta"}, "package": {"1"}, "password": {"beta password 123"}})
	e.srv.Wait()
	beta, err := e.st.CustomerByRef(ctx, "beta")
	if err != nil {
		t.Fatal(err)
	}
	rep := &ImportReport{}
	recs := func(string) []hosting.Record { return nil }
	for _, z := range []string{"alpha.example.com", "shop.alpha.example.com", "host1.hostzit.test", "other.hostzit.test", "Beta.Example.ORG."} {
		e.srv.importZone(ctx, "test", beta, z, recs, rep)
	}
	if rep.Zones != 1 || len(rep.Notes) != 4 {
		t.Fatalf("zones %d, notes %q", rep.Zones, rep.Notes)
	}
	for i, n := range rep.Notes {
		if !strings.Contains(n, "the zone was not imported") {
			t.Errorf("note %d: %q", i, n)
		}
	}
	zones, _ := e.st.Zones(ctx, beta.ID)
	if len(zones) != 1 || zones[0].Name != "beta.example.org" {
		t.Fatalf("zones of beta: %+v", zones)
	}
	if z, err := e.st.ZoneFor(ctx, "alpha.example.com"); err != nil || z.CustomerID == beta.ID {
		t.Fatalf("alpha's zone taken: %+v %v", z, err)
	}
}

// A move or an import keeps the account's name with the rules of existing
// accounts: a name a new account may not take (git, redis) is accepted
// there; reserved names stay refused everywhere.
func TestImportKeepsExistingNames(t *testing.T) {
	e := newEnv(t)
	a := e.setupAdmin()
	ctx := context.Background()
	a.ok("/packages/new", url.Values{"name": {"P"}, "slug": {"p"}, "max_sites": {"9"}, "max_dbs": {"1"}, "max_zones": {"9"}, "disk_mb": {"100"}, "inodes": {"0"},
		"cpu_percent": {"100"}, "memory_mb": {"512"}, "processes": {"50"}, "io_weight": {"100"}, "php_workers": {"2"}, "php_memory_mb": {"128"}, "upload_mb": {"16"}})
	if _, err := e.st.CreateCustomer(ctx, store.NewCustomer{Username: "git", PackageID: 1, Password: "a long password 123"}); err == nil {
		t.Fatal("new account git accepted")
	}
	if _, err := e.st.CreateCustomer(ctx, store.NewCustomer{Username: "git", PackageID: 1, Password: "a long password 123", Existing: true}); err != nil {
		t.Fatalf("moved account git refused: %v", err)
	}
	if _, err := e.st.CreateCustomer(ctx, store.NewCustomer{Username: "hzq", PackageID: 1, Password: "a long password 123", Existing: true}); err == nil {
		t.Fatal("reserved name accepted for a move")
	}
}
