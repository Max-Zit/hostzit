package web

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"html"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/max-zit/hostzit/internal/store"
)

// s1Browser is a small stand-in for a real browser that keeps the SameSite
// rules of cookies, which net/http's cookie jar ignores: a Strict cookie
// goes only with a navigation that began on the cookie's own site and
// never left it, a Lax (or unmarked) cookie also with a top-level GET from
// another site. A site here is scheme://host:port, so the two test servers
// on 127.0.0.1 count as two sites, as HostZit and EmailZit on two hosts do.
// It follows redirects and the meta refresh of a page itself, like Chrome.
type s1Browser struct {
	t       *testing.T
	c       *http.Client
	mu      sync.Mutex
	cookies map[string]map[string]*http.Cookie // site → name → cookie
	trail   []string                           // every address opened, in order
}

func newS1Browser(t *testing.T, tr http.RoundTripper) *s1Browser {
	return &s1Browser{t: t, cookies: map[string]map[string]*http.Cookie{},
		c: &http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
}

func siteOfURL(u *url.URL) string { return u.Scheme + "://" + u.Host }

var s1MetaRefresh = regexp.MustCompile(`<meta http-equiv="refresh" content="0;url=([^"]+)">`)

// open navigates like a click on a link (GET) or a form (POST, form != nil)
// on a page of the site from, and returns the page it ends on.
func (b *s1Browser) open(from, method, target string, form url.Values) (int, string, *url.URL) {
	b.t.Helper()
	cur, err := url.Parse(target)
	if err != nil {
		b.t.Fatal(err)
	}
	crossed := siteOfURL(cur) != from
	for hop := 0; hop < 20; hop++ {
		var body io.Reader
		if form != nil {
			body = strings.NewReader(form.Encode())
		}
		req, _ := http.NewRequest(method, cur.String(), body)
		if form != nil {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req.Header.Set("Origin", from)
		}
		site := siteOfURL(cur)
		b.mu.Lock()
		b.trail = append(b.trail, cur.String())
		for _, ck := range b.cookies[site] {
			switch ck.SameSite {
			case http.SameSiteStrictMode:
				if crossed {
					continue
				}
			case http.SameSiteNoneMode:
			default: // Lax and unmarked
				if crossed && method != http.MethodGet {
					continue
				}
			}
			if strings.HasPrefix(cur.Path, ck.Path) || ck.Path == "" {
				req.AddCookie(&http.Cookie{Name: ck.Name, Value: ck.Value})
			}
		}
		b.mu.Unlock()
		resp, err := b.c.Do(req)
		if err != nil {
			b.t.Fatal(err)
		}
		raw, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		b.mu.Lock()
		for _, ck := range resp.Cookies() {
			if b.cookies[site] == nil {
				b.cookies[site] = map[string]*http.Cookie{}
			}
			if ck.MaxAge < 0 {
				delete(b.cookies[site], ck.Name)
				continue
			}
			b.cookies[site][ck.Name] = ck
		}
		b.mu.Unlock()
		switch {
		case resp.StatusCode >= 300 && resp.StatusCode < 400:
			next, err := cur.Parse(resp.Header.Get("Location"))
			if err != nil {
				b.t.Fatal(err)
			}
			if siteOfURL(next) != from {
				crossed = true
			}
			if resp.StatusCode == http.StatusSeeOther || method == http.MethodPost && resp.StatusCode != http.StatusTemporaryRedirect {
				method, form = http.MethodGet, nil
			}
			cur = next
			continue
		case resp.StatusCode == http.StatusOK:
			if m := s1MetaRefresh.FindSubmatch(raw); m != nil {
				// a new navigation, started by this page (same-site for
				// a local target)
				next, err := cur.Parse(html.UnescapeString(string(m[1])))
				if err != nil {
					b.t.Fatal(err)
				}
				from, method, form, cur = site, http.MethodGet, nil, next
				crossed = siteOfURL(next) != from
				continue
			}
		}
		return resp.StatusCode, string(raw), cur
	}
	b.t.Fatal("too many redirects")
	return 0, "", nil
}

// opened reports whether the browser opened an address with this prefix.
func (b *s1Browser) opened(prefix string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, u := range b.trail {
		if strings.HasPrefix(u, prefix) {
			return true
		}
	}
	return false
}

// pkcePair is a verifier and its S256 challenge.
func pkcePair(v string) (string, string) {
	sum := sha256.Sum256([]byte(v))
	return v, base64.RawURLEncoding.EncodeToString(sum[:])
}

// signinCall calls the sign-in API of HostZit with a link's hzt_ token.
func signinCall(t *testing.T, e *env, tok, method, path string, in any) (int, map[string]any) {
	t.Helper()
	var body io.Reader
	if in != nil {
		b, _ := json.Marshal(in)
		body = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, e.admin.URL+path, body)
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	raw, _ := io.ReadAll(resp.Body)
	_ = json.Unmarshal(raw, &out)
	return resp.StatusCode, out
}

// The whole "Sign in with HostZit" path on HostZit's side, with a real
// customer panel, a real API and a browser that keeps SameSite: EmailZit
// asks for the link's details, the customer's browser comes from EmailZit
// (another site), is bounced, signs in, and lands on EmailZit's callback
// with a code; EmailZit exchanges the code for an assertion about the
// shared customer UUID. Then everything that must be refused.
func TestSignInWithHostZit(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	a := e.setupAdmin()
	callbacks := make(chan url.Values, 10)
	cb := func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == signinCallbackPath {
			callbacks <- r.URL.Query()
			_, _ = io.WriteString(w, "EmailZit callback")
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
	fa := newFakeEZ(t, cb)
	fb := newFakeEZ(t, cb)
	fb.secret, fb.token = "pairing-secret-b", "ezt_token_b"
	pairEmailZit(t, a, fa)
	a.ok("/settings/emailzit/pair", url.Values{"code": {fb.code()}})
	a.ok("/packages/new", url.Values{"name": {"P"}, "slug": {"p"}, "max_sites": {"3"}, "max_dbs": {"1"}, "max_zones": {"3"}, "disk_mb": {"100"}, "inodes": {"0"},
		"cpu_percent": {"0"}, "memory_mb": {"0"}, "processes": {"0"}, "io_weight": {"100"}, "php_workers": {"2"}, "php_memory_mb": {"128"}, "upload_mb": {"8"}, "mail_per_hour": {"10"}})
	for _, n := range []string{"shop", "other"} {
		a.ok("/customers/new", url.Values{"username": {n}, "package": {"1"}, "domain": {n + ".example.com"}, "password": {n + " password 123"}, "email": {"admin@example.com"}})
	}
	shop, _ := e.st.CustomerByRef(ctx, "shop")
	other, _ := e.st.CustomerByRef(ctx, "other")
	fa.knows = func(u string) bool { return u == shop.UUID }
	fb.knows = func(string) bool { return false }
	e.srv.Wait()
	links := e.srv.emailzitLinks(ctx)
	if len(links) != 2 {
		t.Fatalf("links %+v", links)
	}
	la, lb := links[0], links[1]
	fa.mu.Lock()
	tokA := fa.dnsTok
	fa.mu.Unlock()
	fb.mu.Lock()
	tokB := fb.dnsTok
	fb.mu.Unlock()

	// 1. EmailZit asks for the link's details with its own hzt_ token
	st, info := signinCall(t, e, tokA, "GET", "/api/v1/link/emailzit/signin", nil)
	redirect := normEmailZitURL(fa.srv.URL) + signinCallbackPath
	if st != 200 || info["client_id"] != la.ID || info["redirect_uri"] != redirect || info["issuer"] != "https://host1.hostzit.test:8443" ||
		info["authorization_endpoint"] != "https://host1.hostzit.test:8443/signin/emailzit" || info["assertion_typ"] != signinTyp {
		t.Fatalf("details: %d %v", st, info)
	}
	var jwks jose.JSONWebKeySet
	jb, _ := json.Marshal(info["jwks"])
	if err := json.Unmarshal(jb, &jwks); err != nil || len(jwks.Keys) != 1 || !jwks.Keys[0].IsPublic() {
		t.Fatalf("jwks %s", jb)
	}
	// a token that belongs to no paired link learns nothing
	manual := e.makeToken(a, "by hand", "dns:mail")
	if st, _ := signinCall(t, e, manual, "GET", "/api/v1/link/emailzit/signin", nil); st != http.StatusNotFound {
		t.Fatalf("details for a token typed in by hand: %d", st)
	}

	// the customer panel lets a sign-in form end on the EmailZit panels
	e.srv.cspForget()
	resp, err := http.Get(e.panel.URL + "/login")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if csp := resp.Header.Get("Content-Security-Policy"); !strings.Contains(csp, normEmailZitURL(fa.srv.URL)) {
		t.Fatalf("form-action lacks the EmailZit panel: %s", csp)
	}

	emailzit := siteOfURL(mustURL(fa.srv.URL))
	authorize := func(l EmailZitLink, redirect, challenge string) string {
		return e.panel.URL + "/signin/emailzit?" + url.Values{"response_type": {"code"}, "client_id": {l.ID}, "redirect_uri": {redirect},
			"state": {"state-0123456789abcdef"}, "nonce": {"nonce-0123456789abcdef"}, "code_challenge": {challenge}, "code_challenge_method": {"S256"}}.Encode()
	}
	verifier, challenge := pkcePair("verifier-0123456789-0123456789-0123456789-abc")
	br := newS1Browser(t, fa.srv.Client().Transport)

	// 2. not signed in: re-open page, then the sign-in form
	st, page, at := br.open(emailzit, "GET", authorize(la, redirect, challenge), nil)
	if st != 200 || at.Path != "/login" || !strings.Contains(page, `name="password"`) {
		t.Fatalf("not signed in: %d %s", st, at)
	}
	if !br.opened(e.panel.URL+"/signin/emailzit?") || !strings.Contains(at.Query().Get("next"), "b=1") {
		t.Fatalf("no re-open with b=1: %s", at)
	}
	// 3. the customer signs in and lands on EmailZit's callback with a code
	st, page, at = br.open(siteOfURL(mustURL(e.panel.URL)), "POST", e.panel.URL+"/login", url.Values{"username": {"shop"}, "password": {"shop password 123"}, "next": {at.Query().Get("next")}})
	if st != 200 || page != "EmailZit callback" || at.Path != signinCallbackPath {
		t.Fatalf("after the sign-in: %d %s %q", st, at, page)
	}
	q := <-callbacks
	if q.Get("state") != "state-0123456789abcdef" || q.Get("code") == "" {
		t.Fatalf("callback %v", q)
	}
	// 4. signed in already, again from EmailZit: the strict cookie is not
	// sent on the cross-site navigation, so only the re-open page finds the
	// session; the code follows without a sign-in form
	br.trail = nil
	st, page, at = br.open(emailzit, "GET", authorize(la, redirect, challenge), nil)
	if st != 200 || page != "EmailZit callback" || br.opened(e.panel.URL+"/login") {
		t.Fatalf("second sign-in: %d %s %q", st, at, page)
	}
	q2 := <-callbacks

	// 5. EmailZit exchanges the code for the assertion
	exchange := func(tok, code, verifier, redirect string) (int, map[string]any) {
		return signinCall(t, e, tok, "POST", "/api/v1/link/emailzit/signin/token", map[string]string{"code": code, "code_verifier": verifier, "redirect_uri": redirect})
	}
	st, out := exchange(tokA, q.Get("code"), verifier, redirect)
	if st != 200 || out["assertion"] == nil || out["expires_in"] != float64(60) {
		t.Fatalf("exchange: %d %v", st, out)
	}
	tok, err := jwt.ParseSigned(out["assertion"].(string), []jose.SignatureAlgorithm{jose.ES256})
	if err != nil {
		t.Fatal(err)
	}
	if typ, _ := tok.Headers[0].ExtraHeaders[jose.HeaderType].(string); typ != signinTyp || tok.Headers[0].KeyID != jwks.Keys[0].KeyID {
		t.Fatalf("header %+v", tok.Headers[0])
	}
	var std jwt.Claims
	var claims struct {
		Customer string   `json:"customer_id"`
		Link     string   `json:"link"`
		Nonce    string   `json:"nonce"`
		Username string   `json:"username"`
		Email    string   `json:"email"`
		AMR      []string `json:"amr"`
	}
	if err := tok.Claims(jwks.Keys[0].Key, &std, &claims); err != nil {
		t.Fatal("signature:", err)
	}
	if err := std.Validate(jwt.Expected{Issuer: "https://host1.hostzit.test:8443", AnyAudience: jwt.Audience{la.ID}, Subject: shop.UUID, Time: time.Now()}); err != nil {
		t.Fatal(err)
	}
	if claims.Customer != shop.UUID || claims.Link != la.ID || claims.Nonce != "nonce-0123456789abcdef" || claims.Username != "shop" || claims.Email != "" ||
		std.Expiry.Time().Sub(std.IssuedAt.Time()) != time.Minute {
		t.Fatalf("claims %+v %+v", claims, std)
	}

	// 6. a code works once
	if st, out := exchange(tokA, q.Get("code"), verifier, redirect); st != 400 || out["error"].(map[string]any)["code"] != "invalid_grant" {
		t.Fatalf("code used twice: %d %v", st, out)
	}
	// 7. a code of link A is nothing for link B's token (and is used up)
	if st, _ := exchange(tokB, q2.Get("code"), verifier, redirect); st != 400 {
		t.Fatalf("code of another link: %d", st)
	}
	if st, _ := exchange(tokA, q2.Get("code"), verifier, redirect); st != 400 {
		t.Fatalf("code after a try with another link: %d", st)
	}
	// 8. a wrong PKCE verifier is refused and uses the code up
	code := func(b *s1Browser) string {
		b.trail = nil
		st, page, at := b.open(emailzit, "GET", authorize(la, redirect, challenge), nil)
		if st != 200 || page != "EmailZit callback" {
			t.Fatalf("authorize: %d %s %q", st, at, page)
		}
		return (<-callbacks).Get("code")
	}
	k := code(br)
	if st, _ := exchange(tokA, k, "wrong-verifier-0123456789-0123456789-0123456789", redirect); st != 400 {
		t.Fatalf("wrong verifier: %d", st)
	}
	if st, _ := exchange(tokA, k, verifier, redirect); st != 400 {
		t.Fatalf("right verifier after a wrong one: %d", st)
	}
	// a token that belongs to no link cannot exchange
	if st, _ := exchange(manual, code(br), verifier, redirect); st != http.StatusNotFound {
		t.Fatalf("exchange with a token typed in by hand: %d", st)
	}
	// wrong codes are counted per link, never toward the sign-in block
	if until := e.srv.guard.blocked(ctx, "127.0.0.1"); !until.IsZero() {
		t.Fatal("wrong codes blocked the address")
	}

	// 9. an unknown client or another redirect address never gets anything
	for _, bad := range []string{
		authorize(EmailZitLink{ID: "ez00000000"}, redirect, challenge),
		authorize(la, "https://evil.example/login/hostzit/callback", challenge),
		authorize(la, normEmailZitURL(fb.srv.URL)+signinCallbackPath, challenge),
	} {
		st, _, at := br.open(emailzit, "GET", bad, nil)
		if st != http.StatusBadRequest || at.Host != mustURL(e.panel.URL).Host {
			t.Fatalf("bad client or redirect: %d %s", st, at)
		}
	}
	// PKCE is required
	st, _, at = br.open(emailzit, "GET", strings.Replace(authorize(la, redirect, challenge), "code_challenge_method=S256", "code_challenge_method=plain", 1), nil)
	if st != 200 || (<-callbacks).Get("error") != "invalid_request" {
		t.Fatalf("plain PKCE: %d %s", st, at)
	}

	// 10. link B does not serve shop (its mail is on A): refused, no code
	redirectB := normEmailZitURL(fb.srv.URL) + signinCallbackPath
	_, _, _ = br.open(emailzit, "GET", authorize(lb, redirectB, challenge), nil)
	if q := <-callbacks; q.Get("error") != "access_denied" || q.Get("error_description") != "not_served" || q.Get("code") != "" {
		t.Fatalf("customer of another EmailZit: %v", q)
	}
	// a customer no EmailZit has is not served by A either
	bo := newS1Browser(t, fa.srv.Client().Transport)
	_, _, at = bo.open(emailzit, "GET", authorize(la, redirect, challenge), nil)
	_, _, _ = bo.open(siteOfURL(mustURL(e.panel.URL)), "POST", e.panel.URL+"/login", url.Values{"username": {"other"}, "password": {"other password 123"}, "next": {at.Query().Get("next")}})
	if q := <-callbacks; q.Get("error_description") != "not_served" || q.Get("code") != "" {
		t.Fatalf("customer without EmailZit: %v (%s)", q, other.UUID)
	}

	// 11. a customer suspended between the code and the exchange: refused
	k = code(br)
	if err := e.st.SetCustomerStatus(ctx, shop.ID, store.StatusSuspended, "billing", nil); err != nil {
		t.Fatal(err)
	}
	if st, out := exchange(tokA, k, verifier, redirect); st != http.StatusConflict || out["error"].(map[string]any)["code"] != "customer_inactive" {
		t.Fatalf("suspended customer: %d %v", st, out)
	}
	if err := e.st.SetCustomerStatus(ctx, shop.ID, store.StatusActive, "", nil); err != nil {
		t.Fatal(err)
	}

	// 12. the audit names the sign-in
	seen := map[string]bool{}
	if list, err := e.st.AuditEntries(ctx, store.AuditFilter{Query: "emailzit.signin", Limit: 500}); err == nil {
		for _, x := range list {
			seen[x.Action] = true
		}
	}
	for _, want := range []string{"emailzit.signin", "emailzit.signin.token", "emailzit.signin.refused"} {
		if !seen[want] {
			t.Errorf("no audit entry %s", want)
		}
	}

	// 13. unknown codes never shut the link: far more than the old limit
	// of 20, then a real code still works (review of 2026-12-24); a new
	// browser, because the suspension above ended the customer's sessions
	bs := newS1Browser(t, fa.srv.Client().Transport)
	_, _, at = bs.open(emailzit, "GET", authorize(la, redirect, challenge), nil)
	_, _, _ = bs.open(siteOfURL(mustURL(e.panel.URL)), "POST", e.panel.URL+"/login", url.Values{"username": {"shop"}, "password": {"shop password 123"}, "next": {at.Query().Get("next")}})
	<-callbacks
	for i := 0; i < 3*tokenFailMax; i++ {
		if st, _ := exchange(tokA, "unknown-code-"+strings.Repeat("x", i%7), verifier, redirect); st != http.StatusBadRequest {
			t.Fatalf("unknown code %d: %d", i, st)
		}
	}
	if st, out := exchange(tokA, code(bs), verifier, redirect); st != 200 || out["assertion"] == nil {
		t.Fatalf("a real code after many unknown ones: %d %v", st, out)
	}
	if e.srv.tokenFails.limited(tokenSigninCode + " " + la.ID) {
		t.Fatal("unknown codes were counted for the link")
	}
	// 14. failures of real codes count for that customer on that link
	// only: the customer is stopped, nobody else is (the count starts
	// afresh: step 8 left one failure)
	e.srv.tokenFails.mu.Lock()
	delete(e.srv.tokenFails.fails, tokenSigninCode+" "+la.ID+" "+shop.UUID)
	e.srv.tokenFails.mu.Unlock()
	for i := 0; i < tokenFailMax; i++ {
		if st, _ := exchange(tokA, code(bs), "wrong-verifier-0123456789-0123456789-0123456789", redirect); st != http.StatusBadRequest {
			t.Fatalf("wrong verifier %d: %d", i, st)
		}
	}
	if st, _ := exchange(tokA, code(bs), verifier, redirect); st != http.StatusTooManyRequests {
		t.Fatalf("customer after %d failed codes: %d", tokenFailMax, st)
	}
	if !e.srv.tokenFails.limited(tokenSigninCode+" "+la.ID+" "+shop.UUID) || e.srv.tokenFails.limited(tokenSigninCode+" "+la.ID+" "+other.UUID) ||
		e.srv.tokenFails.limited(tokenSigninCode+" "+lb.ID+" "+shop.UUID) {
		t.Fatal("the failures of one customer reached another customer or link")
	}
	// the window passes
	e.srv.tokenFails.mu.Lock()
	e.srv.tokenFails.now = func() time.Time { return time.Now().Add(tokenFailWindow + time.Minute) }
	e.srv.tokenFails.mu.Unlock()
	if st, _ := exchange(tokA, code(bs), verifier, redirect); st != 200 {
		t.Fatalf("after the window: %d", st)
	}
}

// The log of unknown codes: at most one line a minute per link, with the
// count since the last line.
func TestSigninUnknownCodesLog(t *testing.T) {
	u := &signinUnknown{seen: map[string]*signinUnknownCount{}}
	t0 := time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)
	if n := u.note("ez1", t0); n != 1 {
		t.Fatalf("first: %d", n)
	}
	for i := 0; i < 5; i++ {
		if n := u.note("ez1", t0.Add(time.Second)); n != 0 {
			t.Fatalf("within the minute: %d", n)
		}
	}
	if n := u.note("ez2", t0.Add(time.Second)); n != 1 {
		t.Fatalf("another link: %d", n)
	}
	if n := u.note("ez1", t0.Add(61*time.Second)); n != 6 {
		t.Fatalf("after the minute: %d", n)
	}
}
