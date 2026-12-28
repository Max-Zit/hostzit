package web

import (
	"context"
	"html"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/max-zit/hostzit/internal/auth"
)

// ---- a browser that keeps SameSite rules (as far as a test can)

// strictBrowser follows navigations like a browser and sends a cookie
// only when SameSite allows it: Strict cookies only on a navigation whose
// whole chain (initiator, every redirect) stayed on one site, Lax cookies
// on every top-level GET. A "site" here is scheme, host and port, so a
// test server on another port of 127.0.0.1 plays a provider on another
// site (for real browsers ports do not make sites; the rule is the same).
// Cookies themselves ignore the port and keep their path.
type strictBrowser struct {
	t       *testing.T
	hc      *http.Client
	cookies []*http.Cookie // all host 127.0.0.1
	// pages lists every URL loaded with whether its strict cookies went
	pages []string
}

func newStrictBrowser(t *testing.T) *strictBrowser {
	return &strictBrowser{t: t, hc: &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
}

func siteOf(u string) string {
	p, err := url.Parse(u)
	if err != nil {
		return ""
	}
	return p.Scheme + "://" + p.Host
}

// load requests one URL of a navigation; crossSite: the chain left or
// began outside the target's site.
func (b *strictBrowser) load(raw string, crossSite bool) (*http.Response, string) {
	b.t.Helper()
	req, _ := http.NewRequest(http.MethodGet, raw, nil)
	for _, c := range b.cookies {
		if !strings.HasPrefix(req.URL.Path, c.Path) {
			continue
		}
		if crossSite && c.SameSite == http.SameSiteStrictMode {
			continue
		}
		req.AddCookie(&http.Cookie{Name: c.Name, Value: c.Value})
	}
	b.pages = append(b.pages, raw+" strict="+strconv.FormatBool(!crossSite))
	resp, err := b.hc.Do(req)
	if err != nil {
		b.t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	for _, c := range resp.Cookies() {
		if c.Path == "" {
			c.Path = "/"
		}
		kept := b.cookies[:0]
		for _, o := range b.cookies {
			if o.Name != c.Name || o.Path != c.Path {
				kept = append(kept, o)
			}
		}
		b.cookies = kept
		if c.MaxAge >= 0 && c.Value != "" {
			b.cookies = append(b.cookies, c)
		}
	}
	return resp, string(body)
}

var metaRefresh = regexp.MustCompile(`<meta http-equiv="refresh" content="0;url=([^"]+)">`)

// navigate opens raw from a page of initiator (a site, "" = typed into
// the address bar, which counts as same-site) and follows redirects and
// meta refreshes. It stops at the first page of another site than stay
// (returning its URL without loading it) or at a page without refresh.
func (b *strictBrowser) navigate(raw, initiator, stay string) (status int, body, final string) {
	b.t.Helper()
	cross := initiator != "" && initiator != siteOf(raw)
	for range 10 {
		if siteOf(raw) != stay {
			return 0, "", raw
		}
		resp, body := b.load(raw, cross)
		switch {
		case resp.StatusCode >= 300 && resp.StatusCode < 400:
			next, err := resp.Request.URL.Parse(resp.Header.Get("Location"))
			if err != nil {
				b.t.Fatal(err)
			}
			if siteOf(next.String()) != siteOf(raw) {
				cross = true // a redirect across sites taints the chain
			}
			raw = next.String()
		case resp.StatusCode == http.StatusOK && metaRefresh.MatchString(body):
			if resp.Header.Get("Cache-Control") != "no-store" || resp.Header.Get("Referrer-Policy") != "no-referrer" {
				b.t.Fatalf("bounce page headers: %v", resp.Header)
			}
			if strings.Contains(body, "<script") {
				b.t.Fatal("bounce page with a script")
			}
			next, err := resp.Request.URL.Parse(html.UnescapeString(metaRefresh.FindStringSubmatch(body)[1]))
			if err != nil {
				b.t.Fatal(err)
			}
			// a navigation the page starts: initiated by this site
			cross = siteOf(next.String()) != siteOf(raw)
			raw = next.String()
		default:
			return resp.StatusCode, body, raw
		}
	}
	b.t.Fatal("too many steps")
	return 0, "", ""
}

// M1: company sign-in with the provider on another site ends signed in,
// through the bounce page; the strict cookie stays strict.
func TestCompanySignInStrictCookieEndToEnd(t *testing.T) {
	e := newEnv(t)
	f := newFakeIdP(t)
	a := e.setupAdmin()
	u, _ := e.st.CheckPassword(t.Context(), "root1", "correct horse battery")
	a.ok("/users/"+itoa(u.ID), url.Values{"display_name": {"Root"}, "email": {"boss@corp.test"}, "role": {"admin"}})
	a.ok("/settings/signin", url.Values{"issuer": {f.srv.URL}, "client_id": {"hostzit"}, "client_secret": {"s"}, "label": {"Corp"}, "trust_mfa": {"on"}})
	admin, idp := siteOf(e.admin.URL), siteOf(f.srv.URL)

	signIn := func(b *strictBrowser, next string) (int, string, string) {
		// the button on the sign-in page; the panel sends the browser to the provider
		_, _, authURL := b.navigate(e.admin.URL+"/login/oidc?next="+url.QueryEscape(next), admin, admin)
		lu, err := url.Parse(authURL)
		if err != nil || siteOf(authURL) != idp {
			t.Fatalf("not sent to the provider: %q", authURL)
		}
		f.mu.Lock()
		f.nonce, f.email = lu.Query().Get("nonce"), "boss@corp.test"
		f.mu.Unlock()
		// the provider sends the browser back: a navigation from its site
		return b.navigate(e.admin.URL+"/login/oidc/callback?state="+url.QueryEscape(lu.Query().Get("state"))+"&code=abc", idp, admin)
	}

	b := newStrictBrowser(t)
	st, body, final := signIn(b, "/customers")
	if st != http.StatusOK || !strings.HasSuffix(final, "/customers") || strings.Contains(final, "/login") || !strings.Contains(body, "/logout") {
		t.Fatalf("company sign-in ended at %d %s\n%s", st, final, strings.Join(b.pages, "\n"))
	}
	// the cookie is still strict
	for _, c := range b.cookies {
		if strings.HasSuffix(c.Name, "hzadmin") && c.SameSite != http.SameSiteStrictMode {
			t.Fatalf("session cookie %s is not strict", c.Name)
		}
	}
	// the jar keeps the rule: the same session is not sent on a link from
	// another site (that is why the callback does not redirect)
	if _, _, fin := b.navigate(e.admin.URL+"/customers", idp, admin); !strings.Contains(fin, "/login") {
		t.Fatalf("strict cookie sent cross-site: %s", fin)
	}
	// an outside next never leaves the panel
	b2 := newStrictBrowser(t)
	if st, _, fin := signIn(b2, "//evil.example/x"); st != http.StatusOK || siteOf(fin) != admin {
		t.Fatalf("outside next: %d %s", st, fin)
	}

	// with the second factor asked by HostZit: the step to the code page
	// goes through the bounce page too (the stage cookie is strict)
	a.ok("/settings/signin", url.Values{"issuer": {f.srv.URL}, "client_id": {"hostzit"}, "label": {"Corp"}})
	e.srv.DevNo2FA = false
	b3 := newStrictBrowser(t)
	st, body, final = signIn(b3, "/customers")
	if st != http.StatusOK || !strings.Contains(final, "/login/enroll") || !strings.Contains(body, `name="code"`) {
		t.Fatalf("second-factor step ended at %d %s\n%s", st, final, strings.Join(b3.pages, "\n"))
	}
}

// M1: the one-time link of a billing system on another site.
func TestSSOLinkStrictCookieEndToEnd(t *testing.T) {
	e := newEnv(t)
	a := e.setupAdmin()
	ctx := context.Background()
	a.ok("/packages/new", url.Values{"name": {"P"}, "slug": {"p"}, "max_sites": {"1"}, "max_dbs": {"1"}, "max_zones": {"1"}, "disk_mb": {"100"}, "inodes": {"0"},
		"cpu_percent": {"0"}, "memory_mb": {"0"}, "processes": {"0"}, "io_weight": {"100"}, "php_workers": {"2"}, "php_memory_mb": {"128"}, "upload_mb": {"8"}, "mail_per_hour": {"0"}})
	a.ok("/customers/new", url.Values{"username": {"shop"}, "package": {"1"}, "password": {"shop password 123"}})
	c, _ := e.st.CustomerByRef(ctx, "shop")
	tok, _, err := e.st.CreateSSOLink(ctx, c.UserID, "api:portal")
	if err != nil {
		t.Fatal(err)
	}
	panel := siteOf(e.panel.URL)
	b := newStrictBrowser(t)
	st, body, final := b.navigate(e.panel.URL+"/sso/"+tok+"?next=/sites", "https://billing.example", panel)
	if st != http.StatusOK || !strings.HasSuffix(final, "/sites") || !strings.Contains(body, "/logout") {
		t.Fatalf("billing link ended at %d %s\n%s", st, final, strings.Join(b.pages, "\n"))
	}
	// a used or wrong link: the sign-in page with the message (the strict
	// flash cookie arrives through the bounce page too), no session
	if _, body, fin := newStrictBrowser(t).navigate(e.panel.URL+"/sso/"+tok, "https://billing.example", panel); !strings.Contains(fin, "/login") || !strings.Contains(body, "invalid or expired") {
		t.Fatalf("used link: %s", fin)
	}
}

// R-V7: no free hashing slot → 503 with Retry-After, nothing counted.
func TestLoginBusy(t *testing.T) {
	e := newEnv(t)
	e.setupAdmin()
	release := auth.TakeSlotsForTesting(auth.MaxConcurrentHashes)
	c := e.client(e.admin.URL)
	req, _ := http.NewRequest(http.MethodPost, e.admin.URL+"/login", strings.NewReader(url.Values{"username": {"root1"}, "password": {"correct horse battery"}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", e.admin.URL)
	resp, err := c.c.Do(req)
	release()
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable || resp.Header.Get("Retry-After") == "" || !strings.Contains(string(body), "busy") {
		t.Fatalf("busy sign-in: %d %q", resp.StatusCode, resp.Header.Get("Retry-After"))
	}
	g := e.srv.guard
	g.mu.Lock()
	n := len(g.users) + len(g.ips) + len(g.ipsBusy) + len(g.usersBusy)
	g.mu.Unlock()
	if n != 0 {
		t.Fatalf("a busy answer was counted: %d entries", n)
	}
	// with a free slot it works
	c.ok("/login", url.Values{"username": {"root1"}, "password": {"correct horse battery"}})
}

// R-V7: attempts being checked count, so a burst cannot pass the limit.
func TestLoginGuardCountsAttemptsInFlight(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	g := e.srv.guard
	max := DefaultSecurity.MaxAttempts
	var dones []func()
	for i := range max {
		done, ok := g.begin(ctx, "198.51.100.7", PanelCustomer, "shop")
		if !ok {
			t.Fatalf("attempt %d refused", i+1)
		}
		dones = append(dones, done)
	}
	if _, ok := g.begin(ctx, "198.51.100.7", PanelCustomer, "other"); ok {
		t.Fatal("an attempt over the limit while the others are checked")
	}
	// another address is not affected; the server itself never
	if done, ok := g.begin(ctx, "198.51.100.8", PanelCustomer, "shop"); !ok {
		t.Fatal("another address refused")
	} else {
		done()
	}
	for range 3 * max {
		if _, ok := g.begin(ctx, "127.0.0.1", PanelCustomer, "shop"); !ok {
			t.Fatal("loopback refused")
		}
	}
	for _, d := range dones {
		d()
		d() // twice is harmless
	}
	if _, ok := g.begin(ctx, "198.51.100.7", PanelCustomer, "shop"); !ok {
		t.Fatal("refused after the attempts ended")
	}
}

// R-S1: per panel, exempt addresses, IPv6 per /64.
func TestLoginGuardPanelsExemptAndIPv6(t *testing.T) {
	e := newEnv(t)
	a := e.setupAdmin()
	ctx := context.Background()
	g := e.srv.guard
	max := DefaultSecurity.MaxAttempts
	for i := range 4 * max {
		g.fail(ctx, "198.51.100."+strconv.Itoa(i%200+1), PanelCustomer, "admin", "test")
	}
	if !g.userThrottled(ctx, "203.0.113.5", PanelCustomer, "Admin") {
		t.Fatal("the customer name is not throttled")
	}
	if g.userThrottled(ctx, "203.0.113.5", PanelAdmin, "admin") {
		t.Fatal("the customer panel's failures throttle the administrator")
	}
	if g.userThrottled(ctx, "127.0.0.1", PanelCustomer, "admin") || g.userThrottled(ctx, "::1", PanelCustomer, "admin") {
		t.Fatal("loopback throttled")
	}
	if err := e.st.SetSetting(ctx, settingBrute, BruteSettings{Allow: []string{"203.0.113.0/24"}}); err != nil {
		t.Fatal(err)
	}
	if g.userThrottled(ctx, "203.0.113.5", PanelCustomer, "admin") {
		t.Fatal("a never-blocked address throttled")
	}
	// failures from a never-blocked address do not count at all
	for range 4 * max {
		g.fail(ctx, "203.0.113.9", PanelAdmin, "root1", "test")
	}
	if g.userThrottled(ctx, "198.51.100.1", PanelAdmin, "root1") {
		t.Fatal("failures of a never-blocked address throttle the user")
	}

	// IPv6: one /64 is one address
	for i := range max {
		g.fail(ctx, "2001:db8:1:2::"+strconv.Itoa(i+1), PanelAdmin, "", "test")
	}
	if g.blocked(ctx, "2001:db8:1:2:ffff::9").IsZero() {
		t.Fatal("the /64 is not blocked")
	}
	if !g.blocked(ctx, "2001:db8:1:3::1").IsZero() {
		t.Fatal("the next /64 is blocked")
	}
	// a block of one address from before still holds
	if _, err := e.st.BlockIP(ctx, "2001:db8:9::5", func(int) time.Duration { return time.Hour }, "old"); err != nil {
		t.Fatal(err)
	}
	if g.blocked(ctx, "2001:db8:9::5").IsZero() || !g.blocked(ctx, "2001:db8:9::6").IsZero() {
		t.Fatal("old single-address block")
	}
	// Unblock takes the network
	if !strings.Contains(a.page("/settings/bruteforce"), "2001:db8:1:2::/64") {
		t.Fatal("the /64 block is not listed")
	}
	a.ok("/settings/bruteforce/unblock", url.Values{"ip": {"2001:db8:1:2::/64"}, "source": {"panels"}})
	if !g.blocked(ctx, "2001:db8:1:2::1").IsZero() {
		t.Fatal("the /64 is still blocked")
	}
	if guardKey("::ffff:192.0.2.1") != "192.0.2.1" || guardKey("192.0.2.1:443") != "192.0.2.1" {
		t.Fatal("guardKey of IPv4")
	}
}

// R-S2: wrong one-time links, company sign-in returns and client logins
// never block the address; they have their own small limit, and the
// addresses of a linked EmailZit never reach the client limit.
func TestTokenFailuresDoNotBlock(t *testing.T) {
	e := newEnv(t)
	a := e.setupAdmin()
	ctx := context.Background()
	panel := testAddrServer(t, e.srv.CustomerHandler())
	admin := testAddrServer(t, e.srv.AdminHandler())
	get := func(base, path, from string) (int, string) {
		req, _ := http.NewRequest(http.MethodGet, base+path, nil)
		req.Header.Set("X-Test-Addr", from+":1234")
		resp, err := (&http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}).Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode, resp.Header.Get("Location")
	}
	const visitor = "198.51.100.20"
	for range tokenFailMax - 1 {
		get(panel.URL, "/sso/forged", visitor)
		get(admin.URL, "/login/oidc/callback?state=x&code=y", visitor)
	}
	if !e.srv.guard.blocked(ctx, visitor).IsZero() {
		t.Fatal("token failures blocked the address")
	}
	// a password sign-in from it still works
	if done, ok := e.srv.guard.begin(ctx, visitor, PanelAdmin, "root1"); !ok {
		t.Fatal("token failures count as sign-in attempts")
	} else {
		done()
	}
	// over the small limit: only that kind of address is refused
	get(panel.URL, "/sso/forged", visitor)
	if !e.srv.tokenFails.limited(tokenSSO + " " + visitor) {
		t.Fatal("the link limit is not reached")
	}
	if e.srv.tokenFails.limited(tokenOIDCClient + " " + visitor) {
		t.Fatal("the kinds share one count")
	}

	// the OpenID provider's client login
	a.ok("/settings/hosting", url.Values{"mode": {"shared"}, "server_name": {"host1.hostzit.test"}, "ipv4": {"192.0.2.10"}, "nameservers": {"ns1.hostzit.test\nns2.hostzit.test"},
		"default_php": {"8.4"}, "grace_days": {"14"}, "spf": {"v=spf1 a mx ~all"}})
	a.ok("/settings/emailzit/sso", url.Values{"redirect_uri": {"https://mail.example.com:8444/sso/oidc/callback"}})
	token := func(from string) int {
		req, _ := http.NewRequest(http.MethodPost, panel.URL+"/oidc/token", strings.NewReader(url.Values{"grant_type": {"authorization_code"}, "code": {"x"}}.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("X-Test-Addr", from+":1234")
		req.SetBasicAuth("emailzit", "wrong")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	const stranger, ez = "198.51.100.30", "198.51.100.40"
	if err := e.srv.saveEmailZitLinks(ctx, []EmailZitLink{{ID: "l1", URL: "https://mail.example.com:8444", Addresses: []string{ez}}}); err != nil {
		t.Fatal(err)
	}
	for range tokenFailMax {
		if st := token(stranger); st != http.StatusUnauthorized {
			t.Fatalf("wrong client secret: %d", st)
		}
		token(ez)
	}
	if st := token(stranger); st != http.StatusTooManyRequests {
		t.Fatalf("client limit: %d", st)
	}
	if st := token(ez); st != http.StatusUnauthorized {
		t.Fatalf("EmailZit's address limited: %d", st)
	}
	for _, ip := range []string{stranger, ez} {
		if !e.srv.guard.blocked(ctx, ip).IsZero() {
			t.Fatalf("%s blocked by client failures", ip)
		}
	}
}

// R-S3: password change, two-factor off and new recovery codes check the
// block first: a blocked address gets no answer about the password.
func TestConfirmationsCheckTheBlockFirst(t *testing.T) {
	e := newEnv(t)
	a := e.setupAdmin()
	ctx := context.Background()
	a.ok("/packages/new", url.Values{"name": {"P"}, "slug": {"p"}, "max_sites": {"1"}, "max_dbs": {"1"}, "max_zones": {"1"}, "disk_mb": {"100"}, "inodes": {"0"},
		"cpu_percent": {"0"}, "memory_mb": {"0"}, "processes": {"0"}, "io_weight": {"100"}, "php_workers": {"2"}, "php_memory_mb": {"128"}, "upload_mb": {"8"}, "mail_per_hour": {"0"}})
	a.ok("/customers/new", url.Values{"username": {"shop"}, "package": {"1"}, "password": {"shop password 123"}})
	// the customer signs in through the address-taking server
	panel := testAddrServer(t, e.srv.CustomerHandler())
	const from = "198.51.100.50"
	c := e.client(panel.URL)
	post := func(path string, form url.Values) (int, string, string) {
		req, _ := http.NewRequest(http.MethodPost, panel.URL+path, strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Origin", panel.URL)
		req.Header.Set("X-Test-Addr", from+":1234")
		resp, err := c.c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b), resp.Header.Get("Location")
	}
	if st, _, _ := post("/login", url.Values{"username": {"shop"}, "password": {"shop password 123"}}); st != http.StatusSeeOther {
		t.Fatalf("customer sign-in: %d", st)
	}
	if _, err := e.st.BlockIP(ctx, from, func(int) time.Duration { return time.Hour }, "test"); err != nil {
		t.Fatal(err)
	}
	// the right password is refused while blocked
	if st, body, _ := post("/account/password", url.Values{"current": {"shop password 123"}, "password": {"another password 1"}, "password2": {"another password 1"}}); st != http.StatusTooManyRequests || !strings.Contains(body, "Too many failed attempts") {
		t.Fatalf("password change while blocked: %d", st)
	}
	if _, err := e.st.CheckPassword(ctx, "shop", "shop password 123"); err != nil {
		t.Fatal("the password changed while blocked")
	}
	if st, _, loc := post("/account/2fa/off", url.Values{"current": {"shop password 123"}, "existing_code": {"123456"}}); st != http.StatusSeeOther || !strings.HasPrefix(loc, "/account") {
		t.Fatalf("2fa off while blocked: %d %s", st, loc)
	}
	if st, body, _ := post("/account/recovery", url.Values{"code": {"123456"}}); st != http.StatusTooManyRequests || !strings.Contains(body, "Too many failed attempts") {
		t.Fatalf("recovery codes while blocked: %d", st)
	}
	// after the block: the password change works
	if _, err := e.st.Unblock(ctx, from); err != nil {
		t.Fatal(err)
	}
	if st, _, loc := post("/account/password", url.Values{"current": {"shop password 123"}, "password": {"another password 1"}, "password2": {"another password 1"}}); st != http.StatusSeeOther || loc != "/account" {
		t.Fatalf("password change: %d %s", st, loc)
	}
}
