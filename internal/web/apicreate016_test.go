package web

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/max-zit/hostzit/internal/store"
)

// apiTokenCall makes an admin token with the given scopes and returns a
// function that calls the API with it.
func apiTokenCall(t *testing.T, e *env, a *client, scopes ...string) func(method, path string, in any, hdr ...string) (int, map[string]any) {
	t.Helper()
	form := url.Values{"name": {"portal"}, "days": {"30"}}
	for _, s := range scopes {
		form.Set("scope_"+s, "1")
	}
	body := a.ok("/account/tokens", form)
	tok := regexp.MustCompile(`hzt_[A-Za-z0-9_-]+`).FindString(body)
	if tok == "" {
		t.Fatal("no token shown")
	}
	return func(method, path string, in any, hdr ...string) (int, map[string]any) {
		var rd io.Reader
		if in != nil {
			if b, ok := in.([]byte); ok {
				rd = bytes.NewReader(b)
			} else {
				b, _ := json.Marshal(in)
				rd = bytes.NewReader(b)
			}
		}
		req, _ := http.NewRequest(method, e.admin.URL+path, rd)
		req.Header.Set("Authorization", "Bearer "+tok)
		for i := 0; i+1 < len(hdr); i += 2 {
			req.Header.Set(hdr[i], hdr[i+1])
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var out map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&out)
		return resp.StatusCode, out
	}
}

func setupHostingForAPI(a *client) {
	a.ok("/settings/hosting", url.Values{"mode": {"shared"}, "server_name": {"host1.hostzit.test"}, "ipv4": {"192.0.2.10"}, "nameservers": {"ns1.hostzit.test"}, "default_php": {"8.4"}, "grace_days": {"0"}})
	a.ok("/packages/new", url.Values{"name": {"Pro"}, "slug": {"pro"}, "max_sites": {"5"}, "max_dbs": {"5"}, "max_zones": {"5"}, "disk_mb": {"5000"}, "inodes": {"0"},
		"cpu_percent": {"200"}, "memory_mb": {"2048"}, "processes": {"100"}, "io_weight": {"100"}, "php_workers": {"8"}, "php_memory_mb": {"256"}, "upload_mb": {"128"}, "mail_per_hour": {"100"}})
}

// D7: customer creation over the API is held to the same name rules as a
// customer adding a website: no name under the server's own domain, and
// the ownership proof when the check is on. The job checks the name again,
// and the WordPress staging name may not lie in another account's zone.
func TestAPICustomerCreateNameRules(t *testing.T) {
	fr := &fakeResolver{ip: map[string][]net.IPAddr{"proven.example.org": {{IP: net.ParseIP("192.0.2.10")}}}}
	oldRes := domainResolver
	domainResolver = fr
	t.Cleanup(func() { domainResolver = oldRes })

	e := newEnv(t)
	a := e.setupAdmin()
	setupHostingForAPI(a)
	call := apiTokenCall(t, e, a, "customers:read", "customers:write")
	mk := func(user, dom string) (int, map[string]any) {
		return call("POST", "/api/v1/customers", map[string]any{"username": user, "package": "pro", "domain": dom, "email": "a@example.org", "password": "long password 1234"})
	}
	if st, out := mk("prov1", "shop.hostzit.test"); st != http.StatusBadRequest || !strings.Contains(toJSON(out), "server's own domain") {
		t.Errorf("name under the server's own domain: %d %v", st, out)
	}
	if st, out := mk("unpr1", "unproven.example.net"); st != http.StatusBadRequest || !strings.Contains(toJSON(out), "domain_unverified") || !strings.Contains(toJSON(out), "_hostzit-verify.unproven.example.net") {
		t.Errorf("unproven domain: %d %v", st, out)
	}
	if st, out := mk("good1", "proven.example.org"); st != http.StatusAccepted {
		t.Errorf("proven domain refused: %d %v", st, out)
	}
	// with the check off an unproven domain is fine, the server's own still not
	ctx := context.Background()
	x := DefaultSecurity
	x.DomainCheck = false
	if err := e.st.SetSetting(ctx, settingSecurity, x); err != nil {
		t.Fatal(err)
	}
	if st, out := mk("unpr2", "unproven2.example.net"); st != http.StatusAccepted {
		t.Errorf("check off: %d %v", st, out)
	}
	if st, _ := mk("prov2", "x.hostzit.test"); st != http.StatusBadRequest {
		t.Errorf("check off, server's own domain: %d", st)
	}

	// the job checks again: a zone of another account made after the request
	p, err := e.st.PackageBySlug(ctx, "pro")
	if err != nil {
		t.Fatal(err)
	}
	owner, err := e.srv.createAccount(ctx, "admin", NewAccount{NewCustomer: store.NewCustomer{Username: "zoneown", PackageID: p.ID, Password: "long password 1234"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.st.CreateZone(ctx, owner.ID, "taken.example.org", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := e.srv.createAccount(ctx, "admin", NewAccount{NewCustomer: store.NewCustomer{Username: "late1", PackageID: p.ID, Password: "long password 1234"}, Domain: "www.taken.example.org"}); err == nil || !strings.Contains(err.Error(), "another account") {
		t.Errorf("createAccount below another account's zone: %v", err)
	}
	if _, err := e.st.CustomerByRef(ctx, "late1"); err == nil {
		t.Error("the account was made although its name is taken")
	}

	// WordPress staging: staging.<site> inside another account's zone
	blog, err := e.srv.createAccount(ctx, "admin", NewAccount{NewCustomer: store.NewCustomer{Username: "blogger", PackageID: p.ID, Password: "long password 1234"}, Domain: "blog.example.org"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.st.CreateZone(ctx, owner.ID, "staging.blog.example.org", nil); err != nil {
		t.Fatal(err)
	}
	site, err := e.st.SiteForName(ctx, "blog.example.org")
	if err != nil {
		t.Fatal(err)
	}
	live := &store.WPInstall{SiteID: site.ID, Path: "sites/blog.example.org/public", DBName: "blogger_wp", AdminUser: "admin", Version: "6.7"}
	if err := e.st.AddWPInstall(ctx, live); err != nil {
		t.Fatal(err)
	}
	if _, err := e.srv.createStaging(ctx, "admin", blog, live); err == nil || !strings.Contains(err.Error(), "staging name") {
		t.Errorf("staging inside another account's zone: %v", err)
	}
}
