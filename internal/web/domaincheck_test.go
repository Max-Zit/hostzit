package web

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"github.com/max-zit/hostzit/internal/store"
)

type fakeResolver struct {
	txt map[string][]string
	ip  map[string][]net.IPAddr
	ns  map[string][]*net.NS
}

var errNoRecord = errors.New("no such host")

func (f *fakeResolver) LookupTXT(_ context.Context, n string) ([]string, error) {
	if v, ok := f.txt[n]; ok {
		return v, nil
	}
	return nil, errNoRecord
}

func (f *fakeResolver) LookupIPAddr(_ context.Context, n string) ([]net.IPAddr, error) {
	if v, ok := f.ip[n]; ok {
		return v, nil
	}
	return nil, errNoRecord
}

func (f *fakeResolver) LookupNS(_ context.Context, n string) ([]*net.NS, error) {
	if v, ok := f.ns[n]; ok {
		return v, nil
	}
	return nil, errNoRecord
}

func TestDomainOwnershipCheck(t *testing.T) {
	fr := &fakeResolver{txt: map[string][]string{}, ip: map[string][]net.IPAddr{}, ns: map[string][]*net.NS{}}
	old := domainResolver
	domainResolver = fr
	t.Cleanup(func() { domainResolver = old })

	e := newEnv(t)
	a := e.setupAdmin()
	ctx := context.Background()
	a.ok("/settings/hosting", url.Values{"mode": {"shared"}, "server_name": {"host1.hostzit.test"}, "ipv4": {"192.0.2.10"}, "nameservers": {"ns1.hostzit.test\nns2.hostzit.test"},
		"default_php": {"8.4"}, "grace_days": {"14"}, "spf": {"v=spf1 a mx ~all"}})
	a.ok("/packages/new", url.Values{"name": {"P"}, "slug": {"p"}, "max_sites": {"9"}, "max_dbs": {"1"}, "max_zones": {"9"}, "disk_mb": {"100"}, "inodes": {"0"},
		"cpu_percent": {"100"}, "memory_mb": {"512"}, "processes": {"50"}, "io_weight": {"100"}, "php_workers": {"2"}, "php_memory_mb": {"128"}, "upload_mb": {"16"}})
	// the administrator adds any domain, also with the check on
	x := DefaultSecurity
	x.DomainCheck = true
	if err := e.st.SetSetting(ctx, settingSecurity, x); err != nil {
		t.Fatal(err)
	}
	a.ok("/customers/new", url.Values{"username": {"shop"}, "package": {"1"}, "domain": {"shop.example.com"}, "dns": {"on"}, "password": {"shop password 123"}})
	c := e.client(e.panel.URL)
	c.ok("/login", url.Values{"username": {"shop"}, "password": {"shop password 123"}})

	addSite := func(dom string) (int, string) {
		st, body, _ := c.post("/sites/new", url.Values{"domain": {dom}})
		return st, body
	}
	// unknown domain: refused, the page tells how to prove it
	st, body := addSite("www.google.com")
	if st != http.StatusBadRequest || !strings.Contains(body, "_hostzit-verify.www.google.com") || !strings.Contains(body, "hostzit-verify=") || !strings.Contains(body, "192.0.2.10") {
		t.Fatalf("unproven domain: %d\n%s", st, body)
	}
	cust, err := e.st.CustomerByRef(ctx, "shop")
	if err != nil {
		t.Fatal(err)
	}
	tok, err := e.srv.domainToken(ctx, cust, "proven.example.org")
	if err != nil {
		t.Fatal(err)
	}
	// the token is the same every time and differs per domain
	if t2, _ := e.srv.domainToken(ctx, cust, "proven.example.org"); t2 != tok {
		t.Fatal("token changes")
	}
	if t3, _ := e.srv.domainToken(ctx, cust, "other.example.org"); t3 == tok {
		t.Fatal("same token for two domains")
	}
	// a wrong token does not help
	fr.txt["_hostzit-verify.proven.example.org"] = []string{"hostzit-verify=0000"}
	if st, _ := addSite("proven.example.org"); st != http.StatusBadRequest {
		t.Fatalf("wrong token accepted: %d", st)
	}
	fr.txt["_hostzit-verify.proven.example.org"] = []string{"v=spf1 -all", tok}
	if st, body := addSite("proven.example.org"); st != http.StatusSeeOther {
		t.Fatalf("TXT proof: %d\n%s", st, body)
	}
	// pointing at the server proves it too
	fr.ip["pointed.example.net"] = []net.IPAddr{{IP: net.ParseIP("192.0.2.10")}}
	if st, _ := addSite("pointed.example.net"); st != http.StatusSeeOther {
		t.Fatalf("A record proof: %d", st)
	}
	fr.ip["elsewhere.example.net"] = []net.IPAddr{{IP: net.ParseIP("198.51.100.7")}}
	if st, _ := addSite("elsewhere.example.net"); st != http.StatusBadRequest {
		t.Fatalf("A record of another server accepted: %d", st)
	}
	// so do this server's name servers (all of them)
	fr.ns["delegated.example.net"] = []*net.NS{{Host: "NS1.hostzit.test."}, {Host: "ns2.hostzit.test."}}
	if st, _ := addSite("delegated.example.net"); st != http.StatusSeeOther {
		t.Fatalf("NS proof: %d", st)
	}
	fr.ns["half.example.net"] = []*net.NS{{Host: "ns1.hostzit.test."}, {Host: "ns.other.example."}}
	if st, _ := addSite("half.example.net"); st != http.StatusBadRequest {
		t.Fatalf("partly delegated accepted: %d", st)
	}
	// names below the customer's own zone need no proof
	if st, _ := addSite("blog.shop.example.com"); st != http.StatusSeeOther {
		t.Fatalf("subdomain of own zone: %d", st)
	}
	// DNS zones are checked the same way
	// the long message with the TXT token is shown on the page itself (it
	// does not fit the flash cookie)
	if st, body, _ := c.post("/dns", url.Values{"zone": {"stranger.example"}}); st != http.StatusBadRequest || !strings.Contains(body, "_hostzit-verify.stranger.example") || !strings.Contains(body, "hostzit-verify=") {
		t.Fatalf("zone without proof: %d\n%s", st, body)
	}
	if z, err := e.st.ZoneByName(ctx, "stranger.example"); err == nil {
		t.Fatalf("zone created without proof: %v", z)
	}
	// the server's own domain (hostzit.test, from host1.hostzit.test and
	// ns1.hostzit.test) stays the administrator's, even when a forgotten
	// record points here and the proof would pass
	fr.ip["old.hostzit.test"] = []net.IPAddr{{IP: net.ParseIP("192.0.2.10")}}
	for _, dom := range []string{"old.hostzit.test", "hostzit.test"} {
		if st, body := addSite(dom); st != http.StatusBadRequest || !strings.Contains(body, "own domain can only be added by an administrator") {
			t.Fatalf("%s: %d\n%s", dom, st, body)
		}
	}
	// off: everything else goes, as before
	x.DomainCheck = false
	_ = e.st.SetSetting(ctx, settingSecurity, x)
	if st, _ := addSite("anything.example.io"); st != http.StatusSeeOther {
		t.Fatalf("check off: %d", st)
	}
	if st, _ := addSite("old.hostzit.test"); st != http.StatusBadRequest {
		t.Fatalf("server's own domain with the check off: %d", st)
	}
	// an administrator working in the customer's panel adds such names
	x.DomainCheck = true
	_ = e.st.SetSetting(ctx, settingSecurity, x)
	st, _, sso := a.post("/customers/"+strconv.FormatInt(cust.ID, 10)+"/login", url.Values{})
	if st != http.StatusSeeOther || !strings.Contains(sso, "/sso/") {
		t.Fatalf("open the customer panel: %d %s", st, sso)
	}
	d := e.client(e.panel.URL)
	if st, body, _ := d.get(mustURL(sso).Path); st != http.StatusOK || !strings.Contains(body, `http-equiv="refresh"`) {
		t.Fatal("sso link refused")
	}
	for _, dom := range []string{"old.hostzit.test", "unproven.example.org"} {
		if st, body, _ := d.post("/sites/new", url.Values{"domain": {dom}}); st != http.StatusSeeOther {
			t.Fatalf("administrator in the panel, %s: %d\n%s", dom, st, body)
		}
	}
	// but not a name of the server itself
	if st, _, _ := d.post("/sites/new", url.Values{"domain": {"www.host1.hostzit.test"}}); st != http.StatusBadRequest {
		t.Fatalf("administrator added a name of the server: %d", st)
	}
}

// A server that never saved its security settings checks domains, like
// cPanel; one that saved the check off keeps it off.
func TestDomainCheckOnByDefault(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	if !e.srv.security(ctx).DomainCheck {
		t.Fatal("the check is off on a new server")
	}
	x := DefaultSecurity
	x.DomainCheck = false
	if err := e.st.SetSetting(ctx, settingSecurity, x); err != nil {
		t.Fatal(err)
	}
	if e.srv.security(ctx).DomainCheck {
		t.Fatal("a saved \"off\" was not kept")
	}
}

// A customer cannot take a domain another customer already serves as a
// website: its A record points at this shared server, so that alone must
// not count as proof, and a zone over it is refused also without the check.
func TestZoneOverAnotherCustomersSite(t *testing.T) {
	fr := &fakeResolver{txt: map[string][]string{}, ip: map[string][]net.IPAddr{}, ns: map[string][]*net.NS{}}
	old := domainResolver
	domainResolver = fr
	t.Cleanup(func() { domainResolver = old })

	e := newEnv(t)
	a := e.setupAdmin()
	ctx := context.Background()
	a.ok("/settings/hosting", url.Values{"mode": {"shared"}, "server_name": {"host1.hostzit.test"}, "ipv4": {"192.0.2.10"}, "nameservers": {"ns1.hostzit.test\nns2.hostzit.test"},
		"default_php": {"8.4"}, "grace_days": {"14"}, "spf": {"v=spf1 a mx ~all"}})
	a.ok("/packages/new", url.Values{"name": {"P"}, "slug": {"p"}, "max_sites": {"9"}, "max_dbs": {"1"}, "max_zones": {"9"}, "disk_mb": {"100"}, "inodes": {"0"},
		"cpu_percent": {"100"}, "memory_mb": {"512"}, "processes": {"50"}, "io_weight": {"100"}, "php_workers": {"2"}, "php_memory_mb": {"128"}, "upload_mb": {"16"}})
	x := DefaultSecurity
	x.DomainCheck = true
	if err := e.st.SetSetting(ctx, settingSecurity, x); err != nil {
		t.Fatal(err)
	}
	// customer A serves shop.example.com, its DNS is elsewhere
	a.ok("/customers/new", url.Values{"username": {"alpha"}, "package": {"1"}, "domain": {"shop.example.com"}, "password": {"alpha password 123"}})
	a.ok("/customers/new", url.Values{"username": {"beta"}, "package": {"1"}, "password": {"beta password 123"}})
	for _, n := range []string{"example.com", "shop.example.com", "www.shop.example.com", "blog.shop.example.com"} {
		fr.ip[n] = []net.IPAddr{{IP: net.ParseIP("192.0.2.10")}}
	}
	b := e.client(e.panel.URL)
	b.ok("/login", url.Values{"username": {"beta"}, "password": {"beta password 123"}})
	for _, dom := range []string{"example.com", "shop.example.com"} {
		if st, body, _ := b.post("/dns", url.Values{"zone": {dom}}); st != http.StatusBadRequest || !strings.Contains(body, "belongs to another account") {
			t.Fatalf("zone %s over another customer's site: %d\n%s", dom, st, body)
		}
		if _, err := e.st.ZoneByName(ctx, dom); err == nil {
			t.Fatalf("zone %s created over another customer's site", dom)
		}
	}
	if st, body, _ := b.post("/sites/new", url.Values{"domain": {"example.com"}}); st != http.StatusBadRequest || !strings.Contains(body, "belongs to another account") {
		t.Fatalf("site over another customer's site: %d\n%s", st, body)
	}
	// below it, "points here" is no proof; the TXT record still is
	if st, body, _ := b.post("/sites/new", url.Values{"domain": {"blog.shop.example.com"}}); st != http.StatusBadRequest || !strings.Contains(body, "_hostzit-verify.blog.shop.example.com") {
		t.Fatalf("A record below another customer's site accepted: %d\n%s", st, body)
	}
	beta, err := e.st.CustomerByRef(ctx, "beta")
	if err != nil {
		t.Fatal(err)
	}
	tok, _ := e.srv.domainToken(ctx, beta, "blog.shop.example.com")
	fr.txt["_hostzit-verify.blog.shop.example.com"] = []string{tok}
	if st, body, _ := b.post("/sites/new", url.Values{"domain": {"blog.shop.example.com"}}); st != http.StatusSeeOther {
		t.Fatalf("TXT proof below another customer's site: %d\n%s", st, body)
	}
	// the store refuses it too (imports, transfers), the owner may
	if _, err := e.st.CreateZone(ctx, beta.ID, "example.com", nil); err == nil {
		t.Fatal("store made a zone over another customer's site")
	}
	alpha, err := e.st.CustomerByRef(ctx, "alpha")
	if err != nil {
		t.Fatal(err)
	}
	if n, err := e.st.OtherSiteName(ctx, alpha.ID, "example.com", false); err != nil || n != "blog.shop.example.com" {
		t.Fatalf("other site name: %q %v", n, err)
	}
	if n, _ := e.st.OtherSiteName(ctx, alpha.ID, "www.shop.example.com", true); n != "" {
		t.Fatalf("own site reported as another's: %q", n)
	}
	if _, err := e.st.CreateZone(ctx, alpha.ID, "www.shop.example.com", nil); err != nil {
		t.Fatalf("owner's zone: %v", err)
	}
}

// A name the customer already has (website name, alias) is not checked
// again on save, and the customer's own zone is not blocked by another
// account's website inside it: otherwise one later website of another
// customer locks the owner out of saving its own site.
func TestSiteSaveNextToAnotherCustomersSite(t *testing.T) {
	fr := &fakeResolver{txt: map[string][]string{}, ip: map[string][]net.IPAddr{}, ns: map[string][]*net.NS{}}
	old := domainResolver
	domainResolver = fr
	t.Cleanup(func() { domainResolver = old })

	e := newEnv(t)
	a := e.setupAdmin()
	ctx := context.Background()
	a.ok("/settings/hosting", url.Values{"mode": {"shared"}, "server_name": {"host1.hostzit.test"}, "ipv4": {"192.0.2.10"}, "nameservers": {"ns1.hostzit.test\nns2.hostzit.test"},
		"default_php": {"8.4"}, "grace_days": {"14"}, "spf": {"v=spf1 a mx ~all"}})
	a.ok("/packages/new", url.Values{"name": {"P"}, "slug": {"p"}, "max_sites": {"9"}, "max_dbs": {"1"}, "max_zones": {"9"}, "disk_mb": {"100"}, "inodes": {"0"},
		"cpu_percent": {"100"}, "memory_mb": {"512"}, "processes": {"50"}, "io_weight": {"100"}, "php_workers": {"2"}, "php_memory_mb": {"128"}, "upload_mb": {"16"}})
	x := DefaultSecurity
	x.DomainCheck = true
	if err := e.st.SetSetting(ctx, settingSecurity, x); err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"agency.com", "www.agency.com", "new.agency.com", "agency.org"} {
		fr.ip[n] = []net.IPAddr{{IP: net.ParseIP("192.0.2.10")}}
	}
	a.ok("/customers/new", url.Values{"username": {"alpha"}, "package": {"1"}, "domain": {"agency.com"}, "password": {"alpha password 123"}})
	a.ok("/customers/new", url.Values{"username": {"beta"}, "package": {"1"}, "password": {"beta password 123"}})
	alpha, err := e.st.CustomerByRef(ctx, "alpha")
	if err != nil {
		t.Fatal(err)
	}
	beta, err := e.st.CustomerByRef(ctx, "beta")
	if err != nil {
		t.Fatal(err)
	}
	c := e.client(e.panel.URL)
	c.ok("/login", url.Values{"username": {"alpha"}, "password": {"alpha password 123"}})
	c.ok("/dns", url.Values{"zone": {"agency.com"}})
	sites, _ := e.st.Sites(ctx, alpha.ID)
	if len(sites) != 1 {
		t.Fatalf("sites of alpha: %d", len(sites))
	}
	sid := "/sites/" + itoa(sites[0].ID)
	form := url.Values{"php": {"8.4"}, "doc_root": {"sites/agency.com/public"}, "upload_mb": {"16"}, "aliases": {"agency.org"}}
	c.ok(sid, form)
	// a website of beta inside alpha's zone and below alpha's alias (from
	// before the zone, an import, a transfer)
	if err := e.st.SaveSite(ctx, &store.Site{CustomerID: beta.ID, Account: "beta", Domain: "client.agency.com", PHPVersion: "8.4", DocRoot: "sites/client.agency.com/public", UploadMB: 16}); err != nil {
		t.Fatal(err)
	}
	if err := e.st.SaveSite(ctx, &store.Site{CustomerID: beta.ID, Account: "beta", Domain: "shop.agency.org", PHPVersion: "8.4", DocRoot: "sites/shop.agency.org/public", UploadMB: 16}); err != nil {
		t.Fatal(err)
	}
	// alpha saves its website with the alias it had
	c.ok(sid, form)
	// a new alias and a new website in alpha's own zone
	form.Set("aliases", "agency.org new.agency.com")
	c.ok(sid, form)
	c.ok("/sites/new", url.Values{"domain": {"www2.agency.com"}})
	// a new name at or above beta's website outside alpha's zone is still refused
	form.Set("aliases", "agency.org new.agency.com shop.agency.org")
	if st, body, _ := c.post(sid, form); st != http.StatusBadRequest || !strings.Contains(body, "another account") {
		t.Fatalf("alias over another customer's site: %d\n%s", st, body)
	}
}
