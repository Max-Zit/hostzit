package web

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/max-zit/hostzit/internal/auth"
	"github.com/max-zit/hostzit/internal/backup"
	"github.com/max-zit/hostzit/internal/store"
	"github.com/max-zit/hostzit/internal/testdb"
)

// The API additions for monitoring (FullZit): token step-up, the read
// scope, instance id, status summary, sites, certificates and trusted API
// clients.

var tokenRE = regexp.MustCompile(`hzt_[A-Za-z0-9_-]+`)

// makeToken creates a token on the account page (fresh sign-in) and
// returns it.
func (e *env) makeToken(a *client, name string, scopes ...string) string {
	e.t.Helper()
	f := url.Values{"name": {name}, "days": {"30"}}
	for _, sc := range scopes {
		f.Set("scope_"+sc, "1")
	}
	tok := tokenRE.FindString(a.ok("/account/tokens", f))
	if tok == "" {
		e.t.Fatal("no token shown")
	}
	return tok
}

// apiCall calls the API of the admin listener with a token.
func (e *env) apiCall(tok, method, path string, in any) (int, map[string]any, http.Header) {
	e.t.Helper()
	var rd io.Reader
	if in != nil {
		b, _ := json.Marshal(in)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, e.admin.URL+path, rd)
	if tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	var out map[string]any
	_ = json.Unmarshal(b, &out)
	if out == nil {
		out = map[string]any{"_raw": string(b)}
	}
	out["_body"] = string(b)
	return resp.StatusCode, out, resp.Header
}

func (e *env) userID(name string) int64 {
	e.t.Helper()
	users, err := e.st.Users(context.Background())
	if err != nil {
		e.t.Fatal(err)
	}
	for _, u := range users {
		if u.Username == name {
			return u.ID
		}
	}
	e.t.Fatalf("no user %s", name)
	return 0
}

func TestAPITokenStepUp(t *testing.T) {
	e := newEnv(t)
	a := e.setupAdmin()
	// a fresh sign-in confirms a user without an authenticator app
	e.makeToken(a, "fresh", "read")
	if !strings.Contains(a.page("/audit"), "confirmed by recent sign-in") {
		t.Fatal("how the token was confirmed is not in the audit log")
	}
	// eleven minutes later it no longer does
	later := time.Now().Add(11 * time.Minute)
	e.srv.SetClock(func() time.Time { return later })
	form := url.Values{"name": {"late"}, "days": {"30"}, "scope_read": {"1"}}
	st, body, _ := a.post("/account/tokens", form)
	if st != http.StatusUnauthorized || tokenRE.MatchString(body) || !strings.Contains(body, "needs your password") {
		t.Fatalf("stale session made a token: %d", st)
	}
	form.Set("stepup_password", "wrong password 123")
	if st, body, _ := a.post("/account/tokens", form); st != http.StatusUnauthorized || tokenRE.MatchString(body) {
		t.Fatalf("wrong password made a token: %d", st)
	}
	if !strings.Contains(a.page("/audit"), "new API token refused: wrong password") {
		t.Fatal("refused step-up not audited")
	}
	form.Set("stepup_password", "correct horse battery")
	if body := a.ok("/account/tokens", form); !tokenRE.MatchString(body) {
		t.Fatal("password did not confirm")
	}
	if !strings.Contains(a.page("/audit"), "confirmed by password") {
		t.Fatal("password confirmation not audited")
	}

	// with two-factor sign-in on, only a current code of the app counts
	ctx := context.Background()
	uid := e.userID("root1")
	secret := auth.NewTOTPSecret()
	if err := e.st.SetPendingTOTP(ctx, uid, secret); err != nil {
		t.Fatal(err)
	}
	if err := e.st.EnableTOTP(ctx, uid, 1, []string{}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(a.page("/account"), `name="stepup_code"`) {
		t.Fatal("the token form does not ask for the code")
	}
	form = url.Values{"name": {"totp"}, "days": {"30"}, "scope_read": {"1"}, "stepup_password": {"correct horse battery"}}
	if st, body, _ := a.post("/account/tokens", form); st != http.StatusUnauthorized || tokenRE.MatchString(body) {
		t.Fatalf("password instead of the code made a token: %d", st)
	}
	form.Set("stepup_code", "000000")
	if good, _ := auth.TOTPCode(secret, later.Unix()/30); good == "000000" {
		form.Set("stepup_code", "111111")
	}
	if st, body, _ := a.post("/account/tokens", form); st != http.StatusUnauthorized || tokenRE.MatchString(body) {
		t.Fatalf("wrong code made a token: %d", st)
	}
	if !strings.Contains(a.page("/audit"), "new API token refused: wrong authenticator code") {
		t.Fatal("wrong code not audited")
	}
	code, _ := auth.TOTPCode(secret, later.Unix()/30)
	form.Set("stepup_code", code)
	if body := a.ok("/account/tokens", form); !tokenRE.MatchString(body) {
		t.Fatal("a current code did not confirm")
	}
	// the same code again is a replay
	form.Set("name", "replay")
	if st, body, _ := a.post("/account/tokens", form); st != http.StatusUnauthorized || tokenRE.MatchString(body) {
		t.Fatalf("a used code made a second token: %d", st)
	}
}

// apiFixture: an administrator, a package, a customer with a website.
func apiFixture(t *testing.T) (*env, *client, *store.Customer) {
	e := newEnv(t)
	a := e.setupAdmin()
	a.ok("/settings/hosting", url.Values{"mode": {"shared"}, "ipv4": {"192.0.2.10"}, "nameservers": {"ns1.hostzit.test"}, "default_php": {"8.4"}, "grace_days": {"0"},
		"panel_url": {"https://panel.hostzit.test:8443"}, "acme": {"letsencrypt"}})
	a.ok("/packages/new", url.Values{"name": {"Pro"}, "slug": {"pro"}, "max_sites": {"5"}, "max_dbs": {"5"}, "max_zones": {"5"}, "disk_mb": {"5000"}, "inodes": {"0"},
		"cpu_percent": {"200"}, "memory_mb": {"2048"}, "processes": {"100"}, "io_weight": {"100"}, "php_workers": {"8"}, "php_memory_mb": {"256"}, "upload_mb": {"128"}, "mail_per_hour": {"100"}})
	a.ok("/customers/new", url.Values{"username": {"acmeco"}, "package": {"1"}, "domain": {"acme.example.org"}, "dns": {"on"}, "password": {"acme password 1234"}, "email": {"a@acme.example.org"}})
	c, err := e.st.CustomerByRef(context.Background(), "acmeco")
	if err != nil {
		t.Fatal(err)
	}
	return e, a, c
}

func TestAPIReadScope(t *testing.T) {
	e, a, c := apiFixture(t)
	read := e.makeToken(a, "monitor", "read")
	for _, p := range []string{"/api/v1/zit/info", "/api/v1/server/status", "/api/v1/packages", "/api/v1/customers", "/api/v1/customers/acmeco",
		"/api/v1/customers/" + c.UUID + "/usage", "/api/v1/customers/acmeco/backups", "/api/v1/customers/acmeco/sites", "/api/v1/certificates"} {
		if st, out, _ := e.apiCall(read, "GET", p, nil); st != http.StatusOK {
			t.Errorf("read token: GET %s answered %d %v", p, st, out["_body"])
		}
	}
	if st, _, _ := e.apiCall(read, "GET", "/api/v1/jobs/nothere", nil); st == http.StatusForbidden {
		t.Error("read token may not read jobs")
	}
	writes := [][2]string{{"POST", "/api/v1/customers"}, {"PATCH", "/api/v1/customers/acmeco"}, {"PUT", "/api/v1/customers/acmeco/package"},
		{"POST", "/api/v1/customers/acmeco/suspend"}, {"POST", "/api/v1/customers/acmeco/unsuspend"}, {"POST", "/api/v1/customers/acmeco/terminate"},
		{"POST", "/api/v1/customers/acmeco/sso"}, {"POST", "/api/v1/customers/acmeco/export"}, {"PUT", "/api/v1/transfers/x.tar.gz"},
		{"POST", "/api/v1/transfers/x.tar.gz/import"}, {"PUT", "/api/v1/dns/zones/acme.example.org/owned/emailzit"},
		{"DELETE", "/api/v1/dns/zones/acme.example.org/owned/emailzit"}, {"DELETE", "/api/v1/link/emailzit"},
		// the DNS of the EmailZit link is not part of read
		{"GET", "/api/v1/domains/acme.example.org"}, {"GET", "/api/v1/dns/zones/acme.example.org/owned/emailzit"}}
	for _, m := range writes {
		if st, _, _ := e.apiCall(read, m[0], m[1], map[string]any{}); st != http.StatusForbidden {
			t.Errorf("read token: %s %s answered %d, want 403", m[0], m[1], st)
		}
	}
	if _, cu, _ := e.apiCall(read, "GET", "/api/v1/customers/acmeco", nil); cu["status"] != "active" {
		t.Fatal("a refused write changed the customer", cu)
	}
	// the old scopes work as before: customers:read does not read usage
	old := e.makeToken(a, "old", "customers:read")
	if st, _, _ := e.apiCall(old, "GET", "/api/v1/customers/acmeco/usage", nil); st != http.StatusForbidden {
		t.Errorf("customers:read reads usage: %d", st)
	}
	if st, _, _ := e.apiCall(old, "GET", "/api/v1/customers/acmeco/sites", nil); st != http.StatusOK {
		t.Errorf("customers:read cannot list sites: %d", st)
	}
	if st, _, _ := e.apiCall(old, "POST", "/api/v1/customers/acmeco/suspend", nil); st != http.StatusForbidden {
		t.Errorf("customers:read suspends: %d", st)
	}
}

func TestAPIInfoInstance(t *testing.T) {
	e := newEnv(t)
	a := e.setupAdmin()
	st, plain, _ := e.apiCall("", "GET", "/api/v1/zit/info", nil)
	if st != http.StatusOK || plain["product"] != "hostzit" || plain["api_version"] == nil || !strings.Contains(plain["_body"].(string), `"read_scope"`) {
		t.Fatal(st, plain)
	}
	if _, ok := plain["instance_id"]; ok {
		t.Fatal("instance id without a token")
	}
	tok := e.makeToken(a, "monitor", "read", "usage:read")
	_, one, _ := e.apiCall(tok, "GET", "/api/v1/zit/info", nil)
	_, two, _ := e.apiCall(tok, "GET", "/api/v1/zit/info", nil)
	id, _ := one["instance_id"].(string)
	if !regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`).MatchString(id) || two["instance_id"] != id {
		t.Fatalf("instance id %v / %v", one["instance_id"], two["instance_id"])
	}
	tk, _ := one["token"].(map[string]any)
	if tk["name"] != "monitor" || toJSON(tk["scopes"]) != `["usage:read","read"]` || tk["expires_at"] == nil {
		t.Fatal("token info", one["token"])
	}
	if st, _, h := e.apiCall("hzt_wrong", "GET", "/api/v1/zit/info", nil); st != http.StatusUnauthorized || !strings.Contains(h.Get("WWW-Authenticate"), `error="invalid_token"`) {
		t.Fatalf("wrong token at /zit/info: %d %q", st, h.Get("WWW-Authenticate"))
	}

	// the panel backup carries it to a restored server
	_ = os.WriteFile(filepath.Join(e.srv.DataDir, "secret.key"), bytes.Repeat([]byte{7}, 32), 0o600)
	a.ok("/settings/backup", url.Values{"passphrase": {"backup passphrase 1"}, "passphrase2": {"backup passphrase 1"}})
	ents, _ := os.ReadDir(filepath.Join(e.srv.DataDir, "backups"))
	if len(ents) != 1 {
		t.Fatal("no panel backup")
	}
	f, err := os.Open(filepath.Join(e.srv.DataDir, "backups", ents[0].Name()))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	url2 := testdb.URL(t)
	if _, err := backup.Restore(context.Background(), f, "backup passphrase 1", t.TempDir(), func(ctx context.Context, r io.Reader) error { return store.RestoreDump(ctx, url2, r) }); err != nil {
		t.Fatal(err)
	}
	st2, err := store.Open(context.Background(), url2)
	if err != nil {
		t.Fatal(err)
	}
	defer st2.Close()
	if got, err := st2.InstanceID(context.Background()); err != nil || got != id {
		t.Fatalf("restored instance id %q, want %q (%v)", got, id, err)
	}
	// a new installation gets another one
	st3, err := store.Open(context.Background(), testdb.URL(t))
	if err != nil {
		t.Fatal(err)
	}
	defer st3.Close()
	if got, _ := st3.InstanceID(context.Background()); got == "" || got == id {
		t.Fatalf("new installation: %q", got)
	}
}

func TestAPIStatusSummary(t *testing.T) {
	e, a, c := apiFixture(t)
	ctx := context.Background()
	e.srv.Version = "1.0.0"
	e.srv.releaseCheck = func(context.Context, UpdateSettings, string) (map[string]any, error) {
		t.Error("the API checked for a release")
		return nil, nil
	}
	tok := e.makeToken(a, "monitor", "read")
	_, out, _ := e.apiCall(tok, "GET", "/api/v1/server/status", nil)
	up, _ := out["update"].(map[string]any)
	if up["available"] != false || up["channel"] != "official" || up["checked_at"] != nil || out["customers"] == nil || out["version"] != "1.0.0" {
		t.Fatal("before a check", out["_body"])
	}
	pb, _ := out["panel_backup"].(map[string]any)
	if pb["status"] != "off" || pb["enabled"] != false {
		t.Fatal("panel backup", pb)
	}
	checked := time.Now().Add(-time.Hour).UTC().Truncate(time.Second)
	if err := e.st.SetSetting(ctx, settingUpdateCheck, updateCheck{Time: checked, Channel: "official", Version: "1.2.0"}); err != nil {
		t.Fatal(err)
	}
	sites, _ := e.st.Sites(ctx, c.ID)
	soon := time.Now().Add(10 * 24 * time.Hour).UTC().Truncate(time.Second)
	if err := e.st.SetCert(ctx, sites[0].ID, "ok", "", &soon, []string{"acme.example.org"}); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(e.srv.DataDir, "secret.key"), bytes.Repeat([]byte{7}, 32), 0o600)
	a.ok("/settings/backup", url.Values{"passphrase": {"backup passphrase 1"}, "passphrase2": {"backup passphrase 1"}})
	_, out, _ = e.apiCall(tok, "GET", "/api/v1/server/status", nil)
	up, _ = out["update"].(map[string]any)
	if up["available"] != true || up["latest"] != "1.2.0" || up["checked_at"] != checked.Format(time.RFC3339) {
		t.Fatal("update", up)
	}
	certs, _ := out["certificates"].(map[string]any)
	if certs["earliest_not_after"] != soon.Format(time.RFC3339) || certs["expiring_30d"] != float64(1) {
		t.Fatal("certificates", certs)
	}
	pb, _ = out["panel_backup"].(map[string]any)
	if pb["status"] != "ok" || pb["last_ok_at"] == nil || pb["enabled"] != true {
		t.Fatal("panel backup", pb)
	}
}

func TestAPISitesAndCertificates(t *testing.T) {
	e, a, c := apiFixture(t)
	ctx := context.Background()
	cl := e.client(e.panel.URL)
	cl.ok("/login", url.Values{"username": {"acmeco"}, "password": {"acme password 1234"}})
	cl.ok("/sites/new", url.Values{"domain": {"blog.acme.example.org"}})
	cl.ok("/sites/new", url.Values{"domain": {"shop.acme.example.org"}})
	sites, err := e.st.Sites(ctx, c.ID)
	if err != nil || len(sites) != 3 {
		t.Fatal(len(sites), err)
	}
	ids := map[string]int64{}
	for _, x := range sites {
		ids[x.Domain] = x.ID
	}
	in10 := time.Now().Add(10 * 24 * time.Hour).UTC().Truncate(time.Second)
	in20 := time.Now().Add(20 * 24 * time.Hour).UTC().Truncate(time.Second)
	in60 := time.Now().Add(60 * 24 * time.Hour).UTC().Truncate(time.Second)
	_ = e.st.SetCert(ctx, ids["acme.example.org"], "ok", "", &in60, []string{"acme.example.org", "www.acme.example.org"})
	_ = e.st.SetCert(ctx, ids["blog.acme.example.org"], "ok", "", &in10, []string{"blog.acme.example.org"})
	_ = e.st.SetCertNote(ctx, ids["blog.acme.example.org"], "rate limited")
	_ = e.st.SetCert(ctx, ids["shop.acme.example.org"], "uploaded", "", &in20, []string{"shop.acme.example.org"})
	wp := &store.WPInstall{SiteID: ids["acme.example.org"], Path: "sites/acme.example.org/public", DBName: "acmeco_wp", AdminUser: "admin", Version: "6.8.1"}
	if err := e.st.AddWPInstall(ctx, wp); err != nil {
		t.Fatal(err)
	}
	_ = e.st.SetWPCheck(ctx, wp.ID, "6.8.1", store.WPUpdates{Core: "6.8.2", Plugins: []store.WPUpdate{{Name: "akismet", Version: "5.0", New: "5.1"}}}, "")

	tok := e.makeToken(a, "monitor", "read")
	st, out, _ := e.apiCall(tok, "GET", "/api/v1/customers/acmeco/sites", nil)
	body := out["_body"].(string)
	if st != http.StatusOK || strings.Contains(body, "doc_root") || strings.Contains(body, "document_root") || strings.Contains(body, "/home") || strings.Contains(body, "public") {
		t.Fatal("sites with paths:", st, body)
	}
	items, _ := out["items"].([]any)
	if len(items) != 3 {
		t.Fatal(body)
	}
	byDomain := map[string]map[string]any{}
	for _, it := range items {
		m := it.(map[string]any)
		byDomain[m["domain"].(string)] = m
	}
	main := byDomain["acme.example.org"]
	if main["php_version"] != "8.4" || main["suspended"] != false || !strings.Contains(toJSON(main["names"]), "www.acme.example.org") {
		t.Fatal("main site", toJSON(main))
	}
	app, _ := main["app"].(map[string]any)
	if app["kind"] != "wordpress" || app["version"] != "6.8.1" || app["updates_pending"] != float64(2) || app["core_update"] != "6.8.2" {
		t.Fatal("WordPress", toJSON(app))
	}
	cert, _ := main["cert"].(map[string]any)
	if cert["issuer"] != "Let's Encrypt" || cert["auto_renew"] != true || cert["not_after"] != in60.Format(time.RFC3339) {
		t.Fatal("cert", toJSON(cert))
	}
	blog := byDomain["blog.acme.example.org"]
	if blog["subdomain_of"] != "acme.example.org" || blog["cert"].(map[string]any)["last_renew_error"] != "rate limited" {
		t.Fatal("subdomain", toJSON(blog))
	}
	if shop := byDomain["shop.acme.example.org"]["cert"].(map[string]any); shop["auto_renew"] != false || shop["status"] != "uploaded" {
		t.Fatal("uploaded", toJSON(shop))
	}
	// pages
	_, p1, _ := e.apiCall(tok, "GET", "/api/v1/customers/acmeco/sites?limit=2", nil)
	cur, _ := p1["next_cursor"].(string)
	if len(p1["items"].([]any)) != 2 || cur == "" {
		t.Fatal("first page", p1["_body"])
	}
	_, p2, _ := e.apiCall(tok, "GET", "/api/v1/customers/acmeco/sites?limit=2&cursor="+cur, nil)
	if len(p2["items"].([]any)) != 1 || p2["next_cursor"] != nil {
		t.Fatal("second page", p2["_body"])
	}
	if st, _, _ := e.apiCall(tok, "GET", "/api/v1/customers/nobody/sites", nil); st != http.StatusNotFound {
		t.Fatal("unknown customer", st)
	}
	// certificates of the server, soonest first
	domains := func(out map[string]any) []string {
		var l []string
		for _, it := range out["items"].([]any) {
			l = append(l, it.(map[string]any)["domain"].(string))
		}
		return l
	}
	_, c30, _ := e.apiCall(tok, "GET", "/api/v1/certificates", nil)
	if got := strings.Join(domains(c30), " "); got != "blog.acme.example.org shop.acme.example.org" || c30["expiring_within_days"] != float64(30) {
		t.Fatal("30 days:", got, c30["_body"])
	}
	first := c30["items"].([]any)[0].(map[string]any)
	if cu := first["customer"].(map[string]any); cu["id"] != c.UUID || cu["username"] != "acmeco" || first["last_renew_error"] != "rate limited" || first["site_id"] != float64(ids["blog.acme.example.org"]) {
		t.Fatal("certificate item", toJSON(first))
	}
	_, c90, _ := e.apiCall(tok, "GET", "/api/v1/certificates?expiring_within_days=90&limit=2", nil)
	cur, _ = c90["next_cursor"].(string)
	if got := strings.Join(domains(c90), " "); got != "blog.acme.example.org shop.acme.example.org" || cur == "" {
		t.Fatal("90 days page 1:", got, cur)
	}
	_, c90b, _ := e.apiCall(tok, "GET", "/api/v1/certificates?expiring_within_days=90&limit=2&cursor="+url.QueryEscape(cur), nil)
	if got := strings.Join(domains(c90b), " "); got != "acme.example.org" || c90b["next_cursor"] != nil {
		t.Fatal("90 days page 2:", got, c90b["_body"])
	}
	for _, q := range []string{"expiring_within_days=0", "expiring_within_days=366", "expiring_within_days=x", "cursor=nonsense"} {
		if st, _, _ := e.apiCall(tok, "GET", "/api/v1/certificates?"+q, nil); st != http.StatusBadRequest {
			t.Errorf("%s: %d", q, st)
		}
	}
}

// testAddrServer serves the admin handler with the client address taken
// from X-Test-Addr (the test clients all come from 127.0.0.1, which is
// never blocked).
func testAddrServer(t *testing.T, h http.Handler) *httptest.Server {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if a := r.Header.Get("X-Test-Addr"); a != "" {
			r.RemoteAddr = a
		}
		h.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestTrustedAPIClients(t *testing.T) {
	e := newEnv(t)
	a := e.setupAdmin()
	ctx := context.Background()
	// only single addresses
	if _, _, loc := a.post("/settings/security/api-clients", url.Values{"addresses": {"198.51.100.0/24"}}); loc != "/settings/security" {
		t.Fatal(loc)
	} else if !strings.Contains(a.page(loc), "networks are not allowed") {
		t.Fatal("a network was taken")
	}
	a.ok("/settings/security/api-clients", url.Values{"addresses": {"10.9.9.5\nfd00::5/128\n10.9.9.6/32"}})
	if got := e.srv.apiClients(ctx).Addresses; strings.Join(got, " ") != "10.9.9.5 fd00::5 10.9.9.6" {
		t.Fatal(got)
	}
	if p := a.page("/audit"); !strings.Contains(p, "trusted API clients: none → 10.9.9.5 fd00::5 10.9.9.6") {
		t.Fatal("setting change not audited")
	}
	if !strings.Contains(a.page("/settings/security"), "fd00::5") {
		t.Fatal("list not shown")
	}
	tok := e.makeToken(a, "expiring", "read")
	srv := testAddrServer(t, e.srv.AdminHandler())
	call := func(addr, tok string) (int, http.Header) {
		req, _ := http.NewRequest("GET", srv.URL+"/api/v1/customers", nil)
		req.Header.Set("X-Test-Addr", addr)
		if tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode, resp.Header
	}
	// no token: 401 with a Bearer challenge
	if st, h := call("10.9.9.77:1000", ""); st != http.StatusUnauthorized || !strings.HasPrefix(h.Get("WWW-Authenticate"), "Bearer") {
		t.Fatal(st, h)
	}
	// an untrusted address is blocked after the failed attempts
	max := DefaultSecurity.MaxAttempts
	for i := range max {
		st, h := call("10.9.9.7:1000", "hzt_wrong")
		if st != http.StatusUnauthorized || !strings.Contains(h.Get("WWW-Authenticate"), `error="invalid_token"`) {
			t.Fatalf("attempt %d: %d %q", i, st, h.Get("WWW-Authenticate"))
		}
	}
	if st, _ := call("10.9.9.7:1000", tok); st != http.StatusTooManyRequests {
		t.Fatalf("untrusted address not blocked: %d", st)
	}
	// a trusted one is not, however many wrong tokens it sends in a minute
	at := time.Now()
	e.srv.apiClientLimit.now = func() time.Time { return at }
	for i := range apiClientFailLimit {
		if st, _ := call("10.9.9.5:1000", "hzt_wrong"); st != http.StatusUnauthorized {
			t.Fatalf("trusted attempt %d: %d", i, st)
		}
	}
	if until, _ := e.st.BlockedUntil(ctx, "10.9.9.5"); !until.IsZero() {
		t.Fatal("trusted client blocked")
	}
	// but it is held back by its own limit
	if st, h := call("10.9.9.5:1000", tok); st != http.StatusTooManyRequests || h.Get("Retry-After") == "" {
		t.Fatalf("no limit for the trusted client: %d", st)
	}
	at = at.Add(61 * time.Second)
	if st, _ := call("10.9.9.5:1000", tok); st != http.StatusOK {
		t.Fatalf("trusted client after the minute: %d", st)
	}
	if st, _ := call("[fd00::5]:1000", "hzt_wrong"); st != http.StatusUnauthorized {
		t.Fatalf("trusted IPv6: %d", st)
	}
	// an expired token is told apart
	e.st.SetClock(func() time.Time { return time.Now().Add(31 * 24 * time.Hour) })
	if st, h := call("10.9.9.6:1000", tok); st != http.StatusUnauthorized || !strings.Contains(h.Get("WWW-Authenticate"), `error="expired_token"`) {
		t.Fatalf("expired token: %d %q", st, h.Get("WWW-Authenticate"))
	}
	e.st.SetClock(time.Now)
	if until, _ := e.st.BlockedUntil(ctx, "10.9.9.6"); !until.IsZero() {
		t.Fatal("trusted client blocked by an expired token")
	}
	// signing in to the panel from a trusted address stays guarded
	for range max {
		req, _ := http.NewRequest("POST", srv.URL+"/login", strings.NewReader(url.Values{"username": {"root1"}, "password": {"wrong password 123"}}.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Origin", srv.URL)
		req.Header.Set("X-Test-Addr", "10.9.9.5:1000")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
	}
	if until, _ := e.st.BlockedUntil(ctx, "10.9.9.5"); until.IsZero() {
		t.Fatal("failed panel sign-ins from a trusted API client were not blocked")
	}
}

func TestCleanAPIClients(t *testing.T) {
	for _, bad := range []string{"10.0.0.0/8", "2001:db8::/64", "nonsense", "fe80::1%eth0"} {
		if _, err := cleanAPIClients([]string{bad}); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
	if got, err := cleanAPIClients([]string{"::ffff:192.0.2.1", "192.0.2.1/32"}); err != nil || strings.Join(got, " ") != "192.0.2.1" {
		t.Fatal(got, err)
	}
	many := make([]string, maxAPIClients+1)
	for i := range many {
		many[i] = "192.0.2.1"
	}
	if _, err := cleanAPIClients(many); err == nil {
		t.Error("too many accepted")
	}
}
