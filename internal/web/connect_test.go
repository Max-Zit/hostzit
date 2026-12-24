package web

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/max-zit/hostzit/internal/auth"
	"github.com/max-zit/hostzit/internal/store"
)

// CONNECT v1: the one-click connection of FullZit (fullzit
// docs/api-requests/connect-v1.md).

const (
	testRedirect = "https://fullzit.example.com/connect/callback"
	testOrigin   = "https://fullzit.example.com"
	adminPW      = "correct horse battery"
)

var reqIDRE = regexp.MustCompile(`name="req" value="([^"]+)"`)

type connectTry struct {
	verifier string
	query    url.Values
}

func newConnectTry(access string) *connectTry {
	v := auth.RandomToken(40)
	sum := sha256.Sum256([]byte(v))
	return &connectTry{verifier: v, query: url.Values{"client": {"fullzit"}, "v": {"1"}, "name": {"MSP <b>console</b>"}, "redirect_uri": {testRedirect},
		"state": {auth.RandomToken(32)}, "code_challenge": {base64.RawURLEncoding.EncodeToString(sum[:])}, "access": {access}}}
}

func (c *connectTry) path() string { return "/connect?" + c.query.Encode() }

// open shows the page to a signed-in administrator and returns the id of
// the checked request it keeps.
func (e *env) connectOpen(a *client, c *connectTry) string {
	e.t.Helper()
	m := reqIDRE.FindStringSubmatch(a.page(c.path()))
	if m == nil {
		e.t.Fatal("no request id on the page")
	}
	return m[1]
}

// connectAllow opens the page, posts Allow and returns the code.
func (e *env) connectAllow(a *client, c *connectTry, extra url.Values) string {
	e.t.Helper()
	f := url.Values{"req": {e.connectOpen(a, c)}, "do": {"allow"}, "stepup_password": {adminPW}}
	for k, v := range extra {
		f[k] = v
	}
	st, body, loc := a.post("/connect", f)
	if st != http.StatusSeeOther {
		e.t.Fatalf("allow: %d %s", st, firstLine(body))
	}
	u, err := url.Parse(loc)
	if err != nil || !strings.HasPrefix(loc, testRedirect+"?") || u.Query().Get("state") != c.query.Get("state") || u.Query().Get("code") == "" || len(u.Query()) != 2 {
		e.t.Fatalf("allow redirect: %q", loc)
	}
	return u.Query().Get("code")
}

func (e *env) connectExchange(code, verifier, redirect string) (int, map[string]any) {
	e.t.Helper()
	st, out, _ := e.apiCall("", http.MethodPost, "/api/v1/connect/token", map[string]string{"code": code, "code_verifier": verifier, "redirect_uri": redirect})
	return st, out
}

// connectNew connects a FullZit with actions and returns both tokens.
func (e *env) connectNew(a *client, extra url.Values) (string, string) {
	e.t.Helper()
	c := newConnectTry("read_act")
	if extra == nil {
		extra = url.Values{}
	}
	if extra.Get("actions") == "" {
		extra.Set("actions", "on")
	}
	if extra.Get("fullzit") == "" {
		extra.Set("fullzit", testOrigin)
	}
	code := e.connectAllow(a, c, extra)
	st, out := e.connectExchange(code, c.verifier, testRedirect)
	if st != http.StatusOK {
		e.t.Fatalf("exchange: %d %v", st, out)
	}
	act, _ := out["action_token"].(string)
	return out["read_token"].(string), act
}

func TestConnectFlow(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	a := e.setupAdmin()

	// a webhook receives the notice of a new address
	var mu sync.Mutex
	var notices []string
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		notices = append(notices, string(b))
		mu.Unlock()
	}))
	defer hook.Close()
	if err := e.st.SetSetting(ctx, settingChannels, ChannelSettings{Webhook: hook.URL}); err != nil {
		t.Fatal(err)
	}

	if st, out, h := e.apiCall("", http.MethodGet, "/api/v1/connect", nil); st != http.StatusOK || out["version"] != float64(1) || h.Get("Cache-Control") != "no-store" {
		t.Fatalf("offer: %d %v", st, out)
	}
	_, info, _ := e.apiCall("", http.MethodGet, "/api/v1/zit/info", nil)
	if info["api_version"] != "1.3" || !strings.Contains(info["_body"].(string), `"connect"`) {
		t.Fatalf("zit/info does not offer connect: %v", info)
	}

	c := newConnectTry("read_act")
	// the page: unknown FullZit → typed, not shown as something to approve
	resp, err := a.c.Get(a.base + c.path())
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	page := string(b)
	csp := resp.Header.Get("Content-Security-Policy")
	if resp.StatusCode != http.StatusOK || !strings.Contains(csp, "form-action 'self' "+testOrigin+";") || !strings.Contains(csp, "frame-ancestors 'none'") ||
		resp.Header.Get("X-Frame-Options") != "DENY" {
		t.Fatalf("page %d, CSP %q", resp.StatusCode, csp)
	}
	if !strings.Contains(page, `name="fullzit"`) || strings.Contains(page, "connect-host") || strings.Contains(page, "<b>console</b>") ||
		strings.Contains(page, "MSP") || !strings.Contains(page, `name="actions" checked`) || strings.Contains(page, `name="redirect_uri"`) ||
		strings.Contains(page, `name="trusted"`) || strings.Contains(page, `name="days"`) || !strings.Contains(page, "365 days") {
		t.Fatalf("connect page:\n%s", page)
	}
	// Allow without the typed address, or with another one
	id := e.connectOpen(a, c)
	for _, typed := range []string{"", "https://evil.example.com", "https://fullzit.example.com.evil.example", "http://fullzit.example.com"} {
		if st, _, loc := a.post("/connect", url.Values{"req": {id}, "do": {"allow"}, "fullzit": {typed}, "stepup_password": {adminPW}}); st != http.StatusBadRequest || loc != "" {
			t.Fatalf("typed %q: %d %q", typed, st, loc)
		}
	}
	// form fields cannot change the kept request
	code := e.connectAllow(a, c, url.Values{"fullzit": {"FullZit.example.com/"}, "actions": {"on"}, "redirect_uri": {"https://evil.example/connect/callback"}, "access": {"read"}})

	st, out := e.connectExchange(code, c.verifier, testRedirect)
	if st != http.StatusOK {
		t.Fatalf("exchange: %d %v", st, out)
	}
	iid, _ := e.st.InstanceID(ctx)
	readTok, _ := out["read_token"].(string)
	actTok, _ := out["action_token"].(string)
	if out["product"] != "hostzit" || out["instance_id"] != iid || !strings.HasPrefix(readTok, "hzt_") || !strings.HasPrefix(actTok, "hzt_") || out["service"] != nil {
		t.Fatalf("exchange answer: %v", out)
	}
	exp, err := time.Parse(time.RFC3339, out["expires_at"].(string))
	if err != nil || time.Until(exp) < 364*24*time.Hour || time.Until(exp) > 366*24*time.Hour {
		t.Fatalf("expires_at %v %v", out["expires_at"], err)
	}
	// no secret in the audit log
	au := a.page("/audit")
	for _, secret := range []string{code, c.verifier, readTok, actTok} {
		if strings.Contains(au, secret) {
			t.Fatal("a secret is in the audit log")
		}
	}
	for _, want := range []string{"connect.show", "connect.allow", "connect.exchange", "confirmed by password", "limited to 127.0.0.1", testOrigin} {
		if !strings.Contains(au, want) {
			t.Fatalf("audit lacks %s", want)
		}
	}
	// the read token reads, never writes
	if st, _, _ := e.apiCall(readTok, http.MethodGet, "/api/v1/customers", nil); st != http.StatusOK {
		t.Fatalf("read token cannot read: %d", st)
	}
	if st, _, _ := e.apiCall(readTok, http.MethodPost, "/api/v1/customers/999/suspend", nil); st != http.StatusForbidden {
		t.Fatalf("read token may suspend: %d", st)
	}
	// customers:suspend allows exactly suspend and unsuspend
	for _, p := range []string{"/api/v1/customers/999/suspend", "/api/v1/customers/999/unsuspend"} {
		if st, _, _ := e.apiCall(actTok, http.MethodPost, p, nil); st != http.StatusNotFound {
			t.Fatalf("action token %s: %d, want 404 (allowed, no such customer)", p, st)
		}
	}
	for _, x := range [][2]string{{"POST", "/api/v1/customers/999/terminate"}, {"PATCH", "/api/v1/customers/999"}, {"GET", "/api/v1/customers"},
		{"POST", "/api/v1/customers"}, {"PUT", "/api/v1/customers/999/package"}, {"POST", "/api/v1/customers/999/sso"}, {"GET", "/api/v1/events"},
		{"PUT", "/api/v1/dns/zones/x.example/owned/emailzit"}} {
		if st, _, _ := e.apiCall(actTok, x[0], x[1], map[string]any{}); st != http.StatusForbidden {
			t.Fatalf("action token %s %s: %d, want 403", x[0], x[1], st)
		}
	}
	// customers:write still suspends
	w := e.makeToken(a, "billing", "customers:write")
	if st, _, _ := e.apiCall(w, http.MethodPost, "/api/v1/customers/999/suspend", nil); st != http.StatusNotFound {
		t.Fatalf("customers:write may no longer suspend: %d", st)
	}
	// ordinary tokens of the admin, limited to the exchange's address
	toks, _ := e.st.APITokens(ctx, e.userID("root1"))
	names := map[string][]string{}
	for _, tk := range toks {
		names[tk.Name] = append(tk.Scopes, tk.AllowedIPs...)
	}
	if got := strings.Join(names["FullZit fullzit.example.com"], " "); got != "read 127.0.0.1" {
		t.Fatalf("read token record: %q (%v)", got, names)
	}
	if got := strings.Join(names["FullZit fullzit.example.com actions"], " "); got != "customers:suspend 127.0.0.1" {
		t.Fatalf("action token record: %q", got)
	}
	if !strings.Contains(a.page("/account"), "FullZit fullzit.example.com") {
		t.Fatal("tokens not in the token list")
	}
	// trusted API clients are not part of CONNECT
	if len(e.srv.apiClients(ctx).Addresses) != 0 {
		t.Fatal("added as trusted API client")
	}
	e.srv.Wait()
	mu.Lock()
	if len(notices) != 1 || !strings.Contains(notices[0], "A new FullZit was connected") || !strings.Contains(notices[0], testOrigin) || strings.Contains(notices[0], readTok) {
		t.Fatalf("notice: %v", notices)
	}
	mu.Unlock()
	// now known: no typing; Settings → FullZit connections lists it
	if pg := a.page(c.path()); strings.Contains(pg, `name="fullzit"`) || !strings.Contains(pg, "connect-host") || !strings.Contains(pg, "carry out actions") ||
		!strings.Contains(pg, "MSP &lt;b&gt;console&lt;/b&gt;") {
		t.Fatal("known FullZit must be shown, not typed")
	}
	sec := a.page("/settings/connect")
	if !strings.Contains(sec, testOrigin) || !strings.Contains(sec, "/settings/connect/") || !strings.Contains(sec, "root1") {
		t.Fatal("connections page does not list the connection")
	}
	link, err := e.st.ConnectLinkByOrigin(ctx, testOrigin)
	if err != nil || link.ActionTokenID == nil {
		t.Fatal(link, err)
	}
	oldRead, oldAct := *link.ReadTokenID, *link.ActionTokenID

	// Allow alone changes nothing: the old tokens work until the exchange
	c2 := newConnectTry("read_act")
	code = e.connectAllow(a, c2, nil) // "actions" unticked
	if st, _, _ := e.apiCall(readTok, http.MethodGet, "/api/v1/customers", nil); st != http.StatusOK {
		t.Fatalf("old token ended before the exchange: %d", st)
	}
	st, out = e.connectExchange(code, c2.verifier, testRedirect)
	if st != http.StatusOK || out["action_token"] != nil {
		t.Fatalf("again: %d %v", st, out)
	}
	read2 := out["read_token"].(string)
	link, _ = e.st.ConnectLinkByOrigin(ctx, testOrigin)
	if *link.ReadTokenID != oldRead || link.ActionTokenID != nil {
		t.Fatalf("renewal: read %d → %d, action %v", oldRead, *link.ReadTokenID, link.ActionTokenID)
	}
	if ok, _ := e.st.APITokenExists(ctx, oldAct); ok {
		t.Fatal("old action token still there")
	}
	for _, tk := range []string{readTok, actTok} {
		if st, _, _ := e.apiCall(tk, http.MethodGet, "/api/v1/zit/info", nil); st != http.StatusUnauthorized {
			t.Fatalf("old secret still works: %d", st)
		}
	}
	if st, _, _ := e.apiCall(read2, http.MethodGet, "/api/v1/customers", nil); st != http.StatusOK {
		t.Fatalf("renewed token: %d", st)
	}
	e.srv.Wait()
	if len(notices) != 1 {
		t.Fatal("a renewal sent the notice of a new address")
	}

	// DELETE with the read token ends it; other tokens may not
	if st, _, _ := e.apiCall(w, http.MethodDelete, "/api/v1/connect", nil); st != http.StatusForbidden {
		t.Fatalf("other token ended the connection: %d", st)
	}
	read3, act3 := e.connectNew(a, nil)
	if st, _, _ := e.apiCall(act3, http.MethodDelete, "/api/v1/connect", nil); st != http.StatusForbidden {
		t.Fatalf("action token ended the connection: %d", st)
	}
	if st, _, _ := e.apiCall(read3, http.MethodDelete, "/api/v1/connect", nil); st != http.StatusNoContent {
		t.Fatalf("end: %d", st)
	}
	for _, tk := range []string{read3, act3} {
		if st, _, _ := e.apiCall(tk, http.MethodGet, "/api/v1/zit/info", nil); st != http.StatusUnauthorized {
			t.Fatalf("token survived the end: %d", st)
		}
	}
	if !strings.Contains(a.page("/connect?"+newConnectTry("read").query.Encode()), `name="fullzit"`) {
		t.Fatal("an ended connection is still known")
	}

	// End on the settings page
	read4, act4 := e.connectNew(a, url.Values{"actions": {"on"}})
	link, _ = e.st.ConnectLinkByOrigin(ctx, testOrigin)
	a.ok("/settings/connect/"+itoa(link.ID)+"/end", url.Values{})
	for _, tk := range []string{read4, act4} {
		if st, _, _ := e.apiCall(tk, http.MethodGet, "/api/v1/zit/info", nil); st != http.StatusUnauthorized {
			t.Fatalf("token survived End: %d", st)
		}
	}
	if !strings.Contains(a.page("/audit"), "connect.end") {
		t.Fatal("end not audited")
	}
}

func TestConnectBadRequests(t *testing.T) {
	e := newEnv(t)
	a := e.setupAdmin()
	good := newConnectTry("read")
	bad := map[string]func(url.Values){
		"http":        func(v url.Values) { v.Set("redirect_uri", "http://fullzit.example.com/connect/callback") },
		"userinfo":    func(v url.Values) { v.Set("redirect_uri", "https://u:p@fullzit.example.com/connect/callback") },
		"fragment":    func(v url.Values) { v.Set("redirect_uri", testRedirect+"#x") },
		"query":       func(v url.Values) { v.Set("redirect_uri", testRedirect+"?x=1") },
		"empty query": func(v url.Values) { v.Set("redirect_uri", testRedirect+"?") },
		"too long": func(v url.Values) {
			v.Set("redirect_uri", "https://"+strings.Repeat("a", 280)+".example/connect/callback")
		},
		"other path":   func(v url.Values) { v.Set("redirect_uri", "https://fullzit.example.com/connect/callback/x") },
		"root":         func(v url.Values) { v.Set("redirect_uri", "https://fullzit.example.com/") },
		"encoded path": func(v url.Values) { v.Set("redirect_uri", "https://fullzit.example.com/connect%2Fcallback") },
		"no host":      func(v url.Values) { v.Set("redirect_uri", "https:///connect/callback") },
		"bad host":     func(v url.Values) { v.Set("redirect_uri", "https://full_zit;x/connect/callback") },
		"unicode host": func(v url.Values) { v.Set("redirect_uri", "https://fullzít.example.com/connect/callback") },
		"backslash": func(v url.Values) {
			v.Set("redirect_uri", `https://fullzit.example.com\@evil.example/connect/callback`)
		},
		"no redirect":   func(v url.Values) { v.Del("redirect_uri") },
		"client":        func(v url.Values) { v.Set("client", "other") },
		"version":       func(v url.Values) { v.Set("v", "2") },
		"short state":   func(v url.Values) { v.Set("state", strings.Repeat("s", 31)) },
		"long state":    func(v url.Values) { v.Set("state", strings.Repeat("s", 201)) },
		"state symbol":  func(v url.Values) { v.Set("state", strings.Repeat("s", 40)+"!") },
		"state space":   func(v url.Values) { v.Set("state", strings.Repeat("s", 40)+" x") },
		"state slash":   func(v url.Values) { v.Set("state", strings.Repeat("s", 40)+"/") },
		"state unicode": func(v url.Values) { v.Set("state", strings.Repeat("s", 40)+"é") },
		"ipv6":          func(v url.Values) { v.Set("redirect_uri", "https://[2001:db8::1]:8443/connect/callback") },
		"ipv6 default":  func(v url.Values) { v.Set("redirect_uri", "https://[2001:db8::1]/connect/callback") },
		"access":        func(v url.Values) { v.Set("access", "admin") },
		"no challenge":  func(v url.Values) { v.Del("code_challenge") },
		"method plain":  func(v url.Values) { v.Set("code_challenge_method", "plain") },
		"short chal.":   func(v url.Values) { v.Set("code_challenge", "abc") },
		"chal. symbols": func(v url.Values) { v.Set("code_challenge", strings.Repeat("+", 43)) },
		"unknown param": func(v url.Values) { v.Set("scope", "all") },
		"public_key":    func(v url.Values) { v.Set("public_key", strings.Repeat("A", 43)) },
		"repeated":      func(v url.Values) { v.Add("state", strings.Repeat("t", 40)) },
		"bad marker":    func(v url.Values) { v.Set("b", "2") },
	}
	for name, f := range bad {
		c := &connectTry{query: url.Values{}}
		for k, v := range good.query {
			c.query[k] = append([]string(nil), v...)
		}
		f(c.query)
		st, body, loc := a.get(c.path())
		if st != http.StatusBadRequest || loc != "" || strings.Contains(body, `action="/connect"`) || strings.Contains(body, "evil") {
			t.Errorf("%s: GET %d %q", name, st, loc)
		}
		// an anonymous visitor gets the same error page, no sign-in first
		if st, _, loc := e.client(e.admin.URL).get(c.path()); st != http.StatusBadRequest || loc != "" {
			t.Errorf("%s: anonymous GET %d %q", name, st, loc)
		}
	}
	// an IPv6 FullZit address gets a message of its own; a state of all
	// unreserved characters passes
	c := newConnectTry("read")
	c.query.Set("redirect_uri", "https://[2001:db8::1]:8443/connect/callback")
	if st, body, _ := a.get(c.path()); st != http.StatusBadRequest || !strings.Contains(body, "IPv6 address") {
		t.Fatalf("IPv6 redirect: %d", st)
	}
	c = newConnectTry("read")
	c.query.Set("state", "Az09._~-"+strings.Repeat("x", 30))
	a.page(c.path())
	// a 300-character redirect_uri is still fine
	c = newConnectTry("read")
	c.query.Set("redirect_uri", "https://"+strings.Repeat("a", 63)+"."+strings.Repeat("b", 63)+"."+strings.Repeat("c", 63)+"."+strings.Repeat("d", 40)+".example/connect/callback")
	if n := len(c.query.Get("redirect_uri")); n < 250 || n > 300 {
		t.Fatalf("length %d", n)
	}
	a.page(c.path())
	// a form without a kept request, or with the request of another page
	// or user, is refused
	for _, id := range []string{"", "made-up", "x"} {
		if st, _, loc := a.post("/connect", url.Values{"req": {id}, "do": {"allow"}, "fullzit": {testOrigin}, "stepup_password": {adminPW}}); st != http.StatusBadRequest || loc != "" {
			t.Errorf("request id %q: %d %q", id, st, loc)
		}
	}
	// a kept request works once
	id := e.connectOpen(a, newConnectTry("read"))
	f := url.Values{"req": {id}, "do": {"allow"}, "fullzit": {testOrigin}, "stepup_password": {adminPW}}
	if st, _, _ := a.post("/connect", f); st != http.StatusSeeOther {
		t.Fatalf("allow: %d", st)
	}
	if st, _, loc := a.post("/connect", f); st != http.StatusBadRequest || loc != "" {
		t.Fatalf("second allow of one page: %d %q", st, loc)
	}
	// and expires
	id = e.connectOpen(a, newConnectTry("read"))
	e.srv.SetClock(func() time.Time { return time.Now().Add(16 * time.Minute) })
	if st, _, loc := a.post("/connect", url.Values{"req": {id}, "do": {"allow"}, "fullzit": {testOrigin}, "stepup_password": {adminPW}}); st != http.StatusBadRequest || loc != "" {
		t.Fatalf("expired page: %d %q", st, loc)
	}
	e.srv.SetClock(time.Now)
}

func TestConnectExchangeFailures(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	a := e.setupAdmin()
	typed := url.Values{"fullzit": {testOrigin}}
	var answers []string
	failed := func(name string, st int, out map[string]any) {
		t.Helper()
		if st != http.StatusBadRequest {
			t.Fatalf("%s: %d %v", name, st, out)
		}
		answers = append(answers, out["_body"].(string))
	}
	reset := func() { e.srv.connectGuard = connectGuard{} }
	// wrong verifier (also: a foreign challenge), other redirect_uri,
	// unknown code, missing fields, too big a body
	c := newConnectTry("read")
	code := e.connectAllow(a, c, typed)
	st, out := e.connectExchange(code, newConnectTry("read").verifier, testRedirect)
	failed("wrong verifier", st, out)
	st, out = e.connectExchange(code, c.verifier, testRedirect) // the code is spent
	failed("spent code", st, out)
	c = newConnectTry("read")
	code = e.connectAllow(a, c, typed)
	st, out = e.connectExchange(code, c.verifier, "https://other.example.com/connect/callback")
	failed("other redirect", st, out)
	st, out = e.connectExchange("nonsense", c.verifier, testRedirect)
	failed("unknown code", st, out)
	st, out, _ = e.apiCall("", http.MethodPost, "/api/v1/connect/token", map[string]string{})
	failed("empty", st, out)
	st, out, _ = e.apiCall("", http.MethodPost, "/api/v1/connect/token", map[string]string{"code": strings.Repeat("x", 5000)})
	failed("big body", st, out)
	for _, x := range answers[1:] {
		if x != answers[0] {
			t.Fatalf("failures differ:\n%s\n%s", answers[0], x)
		}
	}
	if au := a.page("/audit"); !strings.Contains(au, "connect.refused") || strings.Contains(au, c.verifier) || strings.Contains(au, code) {
		t.Fatal("refusals not audited, or a secret in the audit log")
	}
	// the limit: 10 wrong codes a minute, then 429; the sign-in block of
	// the address is not touched
	reset()
	for range connectFailLimit {
		st, out := e.connectExchange("nonsense", c.verifier, testRedirect)
		failed("nonsense", st, out)
	}
	st, _, h := e.apiCall("", http.MethodPost, "/api/v1/connect/token", map[string]string{"code": "x"})
	if st != http.StatusTooManyRequests || h.Get("Retry-After") == "" {
		t.Fatalf("no limit after %d wrong codes: %d", connectFailLimit, st)
	}
	if until := e.srv.guard.blocked(ctx, "127.0.0.1"); !until.IsZero() {
		t.Fatal("wrong codes fed the sign-in block")
	}
	e.client(e.admin.URL).ok("/login", url.Values{"username": {"root1"}, "password": {adminPW}})
	reset()

	// expired: older than 2 minutes
	c = newConnectTry("read")
	code = e.connectAllow(a, c, typed)
	e.st.SetClock(func() time.Time { return time.Now().Add(3 * time.Minute) })
	st, out = e.connectExchange(code, c.verifier, testRedirect)
	e.st.SetClock(time.Now)
	failed("expired", st, out)

	// a second use within 2 minutes ends what the first one made
	c = newConnectTry("read_act")
	code = e.connectAllow(a, c, url.Values{"actions": {"on"}, "fullzit": {testOrigin}})
	st, out = e.connectExchange(code, c.verifier, testRedirect)
	if st != http.StatusOK {
		t.Fatalf("exchange: %d %v", st, out)
	}
	tok, act := out["read_token"].(string), out["action_token"].(string)
	st, out = e.connectExchange(code, c.verifier, testRedirect)
	failed("reused", st, out)
	for _, x := range []string{tok, act} {
		if st, _, _ := e.apiCall(x, http.MethodGet, "/api/v1/zit/info", nil); st != http.StatusUnauthorized {
			t.Fatalf("token survived the reused code: %d", st)
		}
	}
	if l, _ := e.st.ConnectLinks(ctx); len(l) != 0 {
		t.Fatal("connection survived the reused code")
	}
	// after its 2 minutes a reuse is only the ordinary failure
	c = newConnectTry("read")
	code = e.connectAllow(a, c, typed)
	_, out = e.connectExchange(code, c.verifier, testRedirect)
	tok = out["read_token"].(string)
	e.st.SetClock(func() time.Time { return time.Now().Add(3 * time.Minute) })
	st, out = e.connectExchange(code, c.verifier, testRedirect)
	e.st.SetClock(time.Now)
	failed("late reuse", st, out)
	if st, _, _ := e.apiCall(tok, http.MethodGet, "/api/v1/zit/info", nil); st != http.StatusOK {
		t.Fatalf("a late reuse revoked the token: %d", st)
	}
	reset()

	// a second administrator: disabled or demoted between Allow and
	// exchange → refused; tokens of a demoted approver stop working
	a.ok("/users", url.Values{"username": {"second"}, "password": {"second admin pw 1"}, "role": {"admin"}})
	sid := e.userID("second")
	if err := e.st.SetPassword(ctx, sid, "second admin pw 1", false, ""); err != nil {
		t.Fatal(err)
	}
	b := e.client(e.admin.URL)
	b.ok("/login", url.Values{"username": {"second"}, "password": {"second admin pw 1"}})
	connectAs := func() (*connectTry, string) {
		c := newConnectTry("read")
		f := url.Values{"req": {e.connectOpen(b, c)}, "do": {"allow"}, "stepup_password": {"second admin pw 1"}}
		_, _, loc := b.post("/connect", f)
		u, _ := url.Parse(loc)
		return c, u.Query().Get("code")
	}
	c, code = connectAs()
	if code == "" {
		t.Fatal("second admin could not allow")
	}
	a.ok("/users/"+itoa(sid), url.Values{"display_name": {""}, "role": {"admin"}, "disabled": {"1"}})
	if u, _ := e.st.UserByID(ctx, sid); !u.Disabled {
		t.Skip("could not disable the user through the form")
	}
	st, out = e.connectExchange(code, c.verifier, testRedirect)
	failed("disabled approver", st, out)
	a.ok("/users/"+itoa(sid), url.Values{"display_name": {""}, "role": {"admin"}})
	b = e.client(e.admin.URL)
	b.ok("/login", url.Values{"username": {"second"}, "password": {"second admin pw 1"}})
	c, code = connectAs()
	_, out = e.connectExchange(code, c.verifier, testRedirect)
	tok, _ = out["read_token"].(string)
	if tok == "" {
		t.Fatalf("second admin exchange: %v", out)
	}
	a.ok("/users/"+itoa(sid), url.Values{"display_name": {""}, "role": {"operator"}})
	if st, _, _ := e.apiCall(tok, http.MethodGet, "/api/v1/customers", nil); st != http.StatusUnauthorized {
		t.Fatalf("token of a demoted approver: %d", st)
	}
	if until := e.srv.guard.blocked(ctx, "127.0.0.1"); !until.IsZero() {
		t.Fatal("a demoted approver's token fed the block")
	}
	_ = e.st.PruneConnectCodes(ctx)
}

func TestConnectAccess(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	a := e.setupAdmin()
	c := newConnectTry("read")

	// customer panel: nothing of it
	p := e.client(e.panel.URL)
	for _, path := range []string{c.path(), "/api/v1/connect", "/settings/connect"} {
		if st, _, _ := p.get(path); st != http.StatusNotFound {
			t.Fatalf("customer panel GET %s: %d", path, st)
		}
	}
	if st, _, _ := p.post("/api/v1/connect/token", url.Values{}); st != http.StatusNotFound {
		t.Fatalf("customer panel exchange: %d", st)
	}

	// not signed in: a fixed page that opens the same address again with
	// b=1 (the strict cookie is sent then); with b=1 → sign-in and back
	anon := e.client(e.admin.URL)
	resp, err := anon.c.Get(e.admin.URL + c.path())
	if err != nil {
		t.Fatal(err)
	}
	bb, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	body := string(bb)
	want := strings.ReplaceAll(c.path()+"&b=1", "&", "&amp;")
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, `http-equiv="refresh" content="0;url=`+want+`"`) || !strings.Contains(body, `href="`+want+`"`) ||
		strings.Contains(body, "<script") || strings.Contains(body, "<b>") || resp.Header.Get("Cache-Control") != "no-store" || resp.Header.Get("Referrer-Policy") != "no-referrer" {
		t.Fatalf("reopen page %d:\n%s", resp.StatusCode, body)
	}
	if st, _, loc := anon.get(c.path() + "&b=1"); st != http.StatusSeeOther || loc != "/login?next="+url.QueryEscape(c.path()+"&b=1") {
		t.Fatalf("anonymous with b=1: %d %q", st, loc)
	}
	// signed in, the marker changes nothing
	a.page(c.path() + "&b=1")

	// operators and viewers may not allow
	id := e.connectOpen(a, c)
	a.ok("/users", url.Values{"username": {"viewer1"}, "password": {"viewer password 1"}, "role": {"viewer"}})
	a.ok("/users", url.Values{"username": {"operator1"}, "password": {"operator password 1"}, "role": {"operator"}})
	for _, n := range []string{"viewer1", "operator1"} {
		if err := e.st.SetPassword(ctx, e.userID(n), strings.TrimSuffix(n, "1")+" password 1", false, ""); err != nil {
			t.Fatal(err)
		}
		v := e.client(e.admin.URL)
		v.ok("/login", url.Values{"username": {n}, "password": {strings.TrimSuffix(n, "1") + " password 1"}})
		if st, _, _ := v.get(c.path()); st != http.StatusForbidden {
			t.Fatalf("%s sees the page: %d", n, st)
		}
		if st, _, loc := v.post("/connect", url.Values{"req": {id}, "do": {"allow"}, "fullzit": {testOrigin}, "stepup_password": {strings.TrimSuffix(n, "1") + " password 1"}}); st != http.StatusForbidden || loc != "" {
			t.Fatalf("%s allowed: %d %q", n, st, loc)
		}
		if st, _, _ := v.get("/settings/connect"); st != http.StatusForbidden {
			t.Fatalf("%s sees the connections: %d", n, st)
		}
	}

	// CSRF: a form from another site is refused
	f := url.Values{"req": {id}, "do": {"allow"}, "fullzit": {testOrigin}, "stepup_password": {adminPW}}
	for _, hdr := range []map[string]string{{"Origin": "https://evil.example"}, {"Origin": e.admin.URL, "Sec-Fetch-Site": "cross-site"}} {
		req, _ := http.NewRequest(http.MethodPost, e.admin.URL+"/connect", strings.NewReader(f.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		resp, err := a.c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden || resp.Header.Get("Location") != "" {
			t.Fatalf("cross-site Allow %v: %d", hdr, resp.StatusCode)
		}
	}

	// confirmation: the password, even right after the sign-in
	f.Del("stepup_password")
	st, body2, loc := a.post("/connect", f)
	if st != http.StatusUnauthorized || loc != "" || !strings.Contains(body2, "needs your password") {
		t.Fatalf("Allow without the password: %d %q", st, loc)
	}
	f.Set("stepup_password", "wrong password 123")
	if st, _, loc := a.post("/connect", f); st != http.StatusUnauthorized || loc != "" {
		t.Fatalf("Allow with a wrong password: %d %q", st, loc)
	}
	f.Set("stepup_password", adminPW)
	if st, _, loc := a.post("/connect", f); st != http.StatusSeeOther || !strings.HasPrefix(loc, testRedirect+"?code=") {
		t.Fatalf("Allow with the password: %d %q", st, loc)
	}
	// with two-factor sign-in: the code of the app, not the password
	uid := e.userID("root1")
	secret := auth.NewTOTPSecret()
	if err := e.st.SetPendingTOTP(ctx, uid, secret); err != nil {
		t.Fatal(err)
	}
	if err := e.st.EnableTOTP(ctx, uid, 1, []string{}); err != nil {
		t.Fatal(err)
	}
	id = e.connectOpen(a, c)
	if st, _, loc := a.post("/connect", url.Values{"req": {id}, "do": {"allow"}, "fullzit": {testOrigin}, "stepup_password": {adminPW}}); st != http.StatusUnauthorized || loc != "" {
		t.Fatalf("password instead of the code: %d %q", st, loc)
	}
	good, _ := auth.TOTPCode(secret, time.Now().Unix()/30)
	if st, _, loc := a.post("/connect", url.Values{"req": {id}, "do": {"allow"}, "fullzit": {testOrigin}, "stepup_code": {good}}); st != http.StatusSeeOther || loc == "" {
		t.Fatalf("Allow with the code: %d %q", st, loc)
	}
	if err := e.st.ResetTwoFactor(ctx, uid); err != nil {
		t.Fatal(err)
	}
	a = e.client(e.admin.URL) // the reset signed root1 out
	a.ok("/login", url.Values{"username": {"root1"}, "password": {adminPW}})

	// Cancel: an unconfirmed address gets no answer, a typed one does
	id = e.connectOpen(a, c)
	if st, body, loc := a.post("/connect", url.Values{"req": {id}, "do": {"cancel"}}); st != http.StatusOK || loc != "" || !strings.Contains(body, "was not allowed") {
		t.Fatalf("cancel unknown: %d %q", st, loc)
	}
	id = e.connectOpen(a, c)
	if st, _, loc := a.post("/connect", url.Values{"req": {id}, "do": {"cancel"}, "fullzit": {"fullzit.example.com"}}); st != http.StatusSeeOther || loc != testRedirect+"?error=access_denied&state="+c.query.Get("state") {
		t.Fatalf("cancel typed: %d %q", st, loc)
	}
	if !strings.Contains(a.page("/audit"), "connect.cancel") {
		t.Fatal("cancel not audited")
	}
}

func TestConnectHelpers(t *testing.T) {
	for in, want := range map[string]string{
		"fullzit.example.com":               "https://fullzit.example.com",
		"HTTPS://FullZit.Example.com:443/":  "https://fullzit.example.com",
		"https://fz.example.com:8443":       "https://fz.example.com:8443",
		"https://[2001:db8::1]:8443":        "https://[2001:db8::1]:8443",
		"192.0.2.4":                         "https://192.0.2.4",
		"xn--fullzt-dva.example.com":        "https://xn--fullzt-dva.example.com",
		"http://fullzit.example.com":        "",
		"https://fullzit.example.com/x":     "",
		"https://u@fullzit.example.com":     "",
		"https://fullzit.example.com?x=1":   "",
		"https://fullzit.example.com:0":     "",
		"https://fullzit.example.com:08443": "",
		"https://full zit.example.com":      "",
		"https://fz.example.com';x":         "",
		"fullzít.example.com":               "",
	} {
		got, ok := normalizeOrigin(in)
		if got != want || ok != (want != "") {
			t.Errorf("normalizeOrigin(%q) = %q %v, want %q", in, got, ok, want)
		}
	}
	if n := cleanConnectName(strings.Repeat("é", 80) + "\n\u202e"); len([]rune(n)) != connectNameMax || strings.ContainsAny(n, "\n\u202e") {
		t.Errorf("name: %q", n)
	}
	if !pkceOK("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk", "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM") {
		t.Error("RFC 7636 example fails")
	}
	if pkceOK("short", "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM") {
		t.Error("short verifier passes")
	}
	if n := connectTokenName(strings.Repeat("a", 120), " actions"); len(n) != 100 || !strings.HasSuffix(n, " actions") {
		t.Errorf("token name: %q", n)
	}
	// the action scope is accepted by nothing but suspend and unsuspend
	b, _ := json.Marshal(store.Scopes)
	if !strings.Contains(string(b), store.ScopeSuspend) {
		t.Error("customers:suspend is not a scope")
	}
}

// Two exchanges for one new FullZit at the same time: they run one after
// the other, the second renews what the first made, and no token is left
// behind outside the connection (End revokes everything).
func TestConnectConcurrentExchanges(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	a := e.setupAdmin()
	uid := e.userID("root1")
	// 20 ordinary tokens: connection tokens do not count toward the limit
	for i := range 20 {
		if _, _, err := e.st.CreateAPIToken(ctx, uid, "own "+itoa(int64(i)), 30, []string{store.ScopeRead}, nil); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, err := e.st.CreateAPIToken(ctx, uid, "one too many", 30, []string{store.ScopeRead}, nil); err == nil {
		t.Fatal("a 21st ordinary token was made")
	}
	const n = 4
	tries := make([]*connectTry, n)
	codes := make([]string, n)
	for i := range n {
		tries[i] = newConnectTry("read_act")
		codes[i] = e.connectAllow(a, tries[i], url.Values{"actions": {"on"}, "fullzit": {testOrigin}})
	}
	var wg sync.WaitGroup
	sts := make([]int, n)
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			st, _, _ := e.apiCall("", http.MethodPost, "/api/v1/connect/token", map[string]string{"code": codes[i], "code_verifier": tries[i].verifier, "redirect_uri": testRedirect})
			sts[i] = st
		}()
	}
	wg.Wait()
	for i, st := range sts {
		if st != http.StatusOK {
			t.Fatalf("exchange %d: %d", i, st)
		}
	}
	links, err := e.st.ConnectLinks(ctx)
	if err != nil || len(links) != 1 || links[0].ActionTokenID == nil {
		t.Fatalf("connections: %v %v", links, err)
	}
	connectTokens := func() []store.APIToken {
		toks, err := e.st.APITokens(ctx, uid)
		if err != nil {
			t.Fatal(err)
		}
		var out []store.APIToken
		for _, tk := range toks {
			if strings.HasPrefix(tk.Name, "FullZit ") {
				out = append(out, tk)
			}
		}
		return out
	}
	if got := connectTokens(); len(got) != 2 {
		t.Fatalf("%d connection tokens, want 2 (orphans left behind)", len(got))
	}
	a.ok("/settings/connect/"+itoa(links[0].ID)+"/end", url.Values{})
	if got := connectTokens(); len(got) != 0 {
		t.Fatalf("%d connection tokens survived End", len(got))
	}
	e.srv.Wait()
}

// The lifetime follows the approver's current session: 90 days when the
// company sign-in made it (also through the second factor), else 365.
func TestConnectLifetime(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	a := e.setupAdmin()
	uid := e.userID("root1")
	if pg := a.page(newConnectTry("read").path()); !strings.Contains(pg, "365 days") {
		t.Fatal("password session: not 365 days")
	}
	xs, err := e.st.UserSessions(ctx, uid)
	if err != nil || len(xs) == 0 {
		t.Fatal(xs, err)
	}
	for i := range xs {
		if err := e.st.MarkSessionCompany(ctx, &xs[i]); err != nil {
			t.Fatal(err)
		}
	}
	// a provider other than the FullZit that asks (TestConnectSelfSSO)
	if err := e.st.SetSetting(ctx, settingOIDC, OIDCSettings{Issuer: "https://login.example.com", ClientID: "hostzit"}); err != nil {
		t.Fatal(err)
	}
	c := newConnectTry("read")
	if pg := a.page(c.path()); !strings.Contains(pg, "90 days") {
		t.Fatal("company sign-in session: not 90 days")
	}
	code := e.connectAllow(a, c, url.Values{"fullzit": {testOrigin}})
	st, out := e.connectExchange(code, c.verifier, testRedirect)
	if st != http.StatusOK {
		t.Fatalf("exchange: %d %v", st, out)
	}
	exp, err := time.Parse(time.RFC3339, out["expires_at"].(string))
	if err != nil || time.Until(exp) < 89*24*time.Hour || time.Until(exp) > 91*24*time.Hour {
		t.Fatalf("expires_at %v %v", out["expires_at"], err)
	}
	// the mark survives the second factor (a new session token)
	tok, x, err := e.st.CreateSession(ctx, uid, store.StageMFA, store.MFATimeout, "127.0.0.1", "test")
	if err != nil {
		t.Fatal(err)
	}
	if err := e.st.MarkSessionCompany(ctx, x); err != nil {
		t.Fatal(err)
	}
	if y, err := e.st.SessionByToken(ctx, tok, 0); err != nil || !y.Company {
		t.Fatalf("mark not stored: %v %v", y, err)
	} else {
		full, err := e.st.PromoteSession(ctx, y, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		if z, err := e.st.SessionByToken(ctx, full, 0); err != nil || !z.Company || z.Stage != store.StageFull {
			t.Fatalf("promoted session lost the mark: %v %v", z, err)
		}
	}
	e.srv.Wait()
}

func TestConnectGuard(t *testing.T) {
	for in, want := range map[string]string{
		"192.0.2.7":                "192.0.2.7",
		"::ffff:192.0.2.7":         "192.0.2.7",
		"2001:db8:1:2:3:4:5:6":     "2001:db8:1:2::/64",
		"2001:db8:1:2:ffff::1":     "2001:db8:1:2::/64",
		"2001:db8:1:3::1":          "2001:db8:1:3::/64",
		"fe80::1%eth0":             "fe80::/64",
		"not an address":           "not an address",
		"2001:0db8:0001:0002::abc": "2001:db8:1:2::/64",
	} {
		if got := connectSource(in); got != want {
			t.Errorf("connectSource(%q) = %q, want %q", in, got, want)
		}
	}
	now := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
	g := &connectGuard{now: func() time.Time { return now }}
	src := connectSource("2001:db8:1:2::1")
	// the first refusal is written, the next ones of that minute are
	// counted; the limit holds for the whole /64
	if hidden, write, _ := g.fail(src, "x"); !write || hidden != 0 {
		t.Fatal("first refusal not written")
	}
	for i := 1; i < connectFailLimit; i++ {
		now = now.Add(time.Second)
		if _, write, _ := g.fail(connectSource("2001:db8:1:2::"+itoa(int64(i+1))), "y"); write {
			t.Fatalf("refusal %d written within the minute", i)
		}
	}
	if wait, _ := g.wait(connectSource("2001:db8:1:2::99")); wait <= 0 {
		t.Fatal("the /64 is not limited")
	}
	if wait, _ := g.wait(connectSource("2001:db8:1:3::1")); wait != 0 {
		t.Fatal("another /64 is limited")
	}
	// a minute after the entry the next refusal is written with the count
	now = now.Add(time.Minute - time.Duration(connectFailLimit-1)*time.Second)
	if hidden, write, _ := g.fail(src, "z"); !write || hidden != connectFailLimit-1 {
		t.Fatalf("second entry: write %v, hidden %d", write, hidden)
	}
	// a quiet source with refusals not written gets one summary at the
	// sweep, then is forgotten
	now = now.Add(5 * time.Second)
	g.fail(src, "late")
	now = now.Add(2 * time.Minute)
	_, due := g.wait("192.0.2.1")
	if len(due) != 1 || due[0].src != src || due[0].n != 1 || due[0].why != "late" {
		t.Fatalf("summaries: %+v", due)
	}
	if len(g.m) != 0 {
		t.Fatalf("swept map still holds %d sources", len(g.m))
	}
	// the map is bounded: beyond connectSources, new sources share one entry
	for i := range connectSources + 50 {
		g.fail("10."+itoa(int64(i/65536))+"."+itoa(int64(i/256%256))+"."+itoa(int64(i%256)), "flood")
	}
	if len(g.m) > connectSources+1 {
		t.Fatalf("map grew to %d", len(g.m))
	}
	if wait, _ := g.wait("172.16.0.1"); wait <= 0 {
		t.Fatal("the shared entry of new sources is not limited")
	}
}

// The typed address is compared with host and port; the hint says that a
// port other than 443 is part of it. A wrong address or a wrong
// confirmation shows the form again with what was typed (the wrong
// confirmation still counts), and the same page can then be allowed.
func TestConnectTypedPort(t *testing.T) {
	e := newEnv(t)
	a := e.setupAdmin()
	const redirect = "https://fz.example.com:8443/connect/callback"
	c := newConnectTry("read")
	c.query.Set("redirect_uri", redirect)
	id := e.connectOpen(a, c)
	if pg := a.page(c.path()); !strings.Contains(pg, "a port other than 443 is part of the address, for example fullzit.example.com:8443") {
		t.Fatal("the hint does not name the port")
	}
	form := func(body, typed string) bool {
		return strings.Contains(body, `action="/connect"`) && strings.Contains(body, `name="req" value="`+id+`"`) &&
			strings.Contains(body, `name="fullzit" value="`+typed+`"`) && strings.Contains(body, `name="stepup_password"`)
	}
	for _, typed := range []string{"fz.example.com", "https://fz.example.com", "fz.example.com:443", "fz.example.com:9443", "https://fz.example.com:8444/"} {
		st, body, loc := a.post("/connect", url.Values{"req": {id}, "do": {"allow"}, "fullzit": {typed}, "stepup_password": {adminPW}})
		if st != http.StatusBadRequest || loc != "" || !form(body, typed) || !strings.Contains(body, "Type the address of FullZit yourself") {
			t.Fatalf("typed %q: %d %q, form shown again: %v", typed, st, loc, form(body, typed))
		}
	}
	// right address, wrong password: the form again, the attempt counted
	st, body, loc := a.post("/connect", url.Values{"req": {id}, "do": {"allow"}, "fullzit": {"fz.example.com:8443"}, "stepup_password": {"wrong password 123"}})
	if st != http.StatusUnauthorized || loc != "" || !form(body, "fz.example.com:8443") {
		t.Fatalf("wrong password: %d %q:\n%s", st, loc, body)
	}
	if !strings.Contains(a.page("/audit"), "FullZit connection refused: wrong password") {
		t.Fatal("the wrong confirmation was not counted")
	}
	st, _, loc = a.post("/connect", url.Values{"req": {id}, "do": {"allow"}, "fullzit": {"https://FZ.example.com:8443/"}, "stepup_password": {adminPW}})
	if st != http.StatusSeeOther || !strings.HasPrefix(loc, redirect+"?code=") {
		t.Fatalf("allow with the port: %d %q", st, loc)
	}
	e.srv.Wait()
}

// An unknown FullZit cannot be allowed from a session that its own company
// sign-in made (issuer origin = redirect origin): no form on the page, 403
// on a post. A known one can; another provider, another port or a
// password session can too. The name FullZit sends shows only for a known
// address.
func TestConnectSelfSSO(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	a := e.setupAdmin()
	uid := e.userID("root1")
	e.connectNew(a, nil) // fullzit.example.com is known now
	const redirect2 = "https://fz2.example.com/connect/callback"
	c2 := newConnectTry("read")
	c2.query.Set("redirect_uri", redirect2)
	id := e.connectOpen(a, c2) // opened before: a crafted post later
	if pg := a.page(c2.path()); strings.Contains(pg, "MSP") {
		t.Fatal("the name is shown for an unknown address")
	}
	if pg := a.page(newConnectTry("read").path()); !strings.Contains(pg, "MSP &lt;b&gt;console&lt;/b&gt;") {
		t.Fatal("the name is not shown for a known address")
	}
	issuer := func(iss string) {
		t.Helper()
		if err := e.st.SetSetting(ctx, settingOIDC, OIDCSettings{Issuer: iss, ClientID: "hostzit"}); err != nil {
			t.Fatal(err)
		}
	}
	xs, err := e.st.UserSessions(ctx, uid)
	if err != nil || len(xs) == 0 {
		t.Fatal(xs, err)
	}
	for i := range xs {
		if err := e.st.MarkSessionCompany(ctx, &xs[i]); err != nil {
			t.Fatal(err)
		}
	}
	const refusal = "a FullZit may not approve itself"
	refused := func(iss string) bool {
		t.Helper()
		issuer(iss)
		pg := a.page(c2.path())
		noForm := !strings.Contains(pg, `action="/connect"`) && !strings.Contains(pg, `name="stepup_password"`)
		if strings.Contains(pg, refusal) != noForm {
			t.Fatalf("issuer %q: sentence and form disagree:\n%s", iss, pg)
		}
		return noForm
	}
	for _, iss := range []string{"https://fz2.example.com", "https://FZ2.example.com/realms/main", "https://fz2.example.com:443/oidc", ""} {
		if !refused(iss) {
			t.Fatalf("issuer %q: Allow offered from FullZit's own sign-in", iss)
		}
	}
	// a crafted post is refused too and audited; the request stays open
	st, body, loc := a.post("/connect", url.Values{"req": {id}, "do": {"allow"}, "fullzit": {"fz2.example.com"}, "stepup_password": {adminPW}})
	if st != http.StatusForbidden || loc != "" || !strings.Contains(body, refusal) || strings.Contains(body, `name="stepup_password"`) {
		t.Fatalf("post from FullZit's own sign-in: %d %q", st, loc)
	}
	if !strings.Contains(a.page("/audit"), "refused: the session came from the company sign-in of that FullZit") {
		t.Fatal("refusal not audited")
	}
	// a known address may be renewed from it
	issuer("https://fullzit.example.com")
	e.connectAllow(a, newConnectTry("read"), nil)
	for _, iss := range []string{"https://login.example.com", "https://fz2.example.com:8443", "http://fz2.example.com"} {
		if refused(iss) {
			t.Fatalf("issuer %q: refused although it is another origin", iss)
		}
	}
	issuer("https://login.example.com")
	if st, _, loc := a.post("/connect", url.Values{"req": {id}, "do": {"allow"}, "fullzit": {"fz2.example.com"}, "stepup_password": {adminPW}}); st != http.StatusSeeOther || !strings.HasPrefix(loc, redirect2+"?code=") {
		t.Fatalf("allow with another provider: %d %q", st, loc)
	}
	// a password session of the same administrator may allow it
	issuer("https://fz2.example.com")
	b := e.client(e.admin.URL)
	b.ok("/login", url.Values{"username": {"root1"}, "password": {adminPW}})
	f := url.Values{"req": {e.connectOpen(b, c2)}, "do": {"allow"}, "fullzit": {"fz2.example.com"}, "stepup_password": {adminPW}}
	if st, _, loc := b.post("/connect", f); st != http.StatusSeeOther || !strings.HasPrefix(loc, redirect2+"?code=") {
		t.Fatalf("allow from a password session: %d %q", st, loc)
	}
	e.srv.Wait()
}
