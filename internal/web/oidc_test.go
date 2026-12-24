package web

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
)

type fakeIdP struct {
	srv   *httptest.Server
	key   *rsa.PrivateKey
	mu    sync.Mutex
	nonce string
	email string
	// extra changes claims of the identity token (nil removes one)
	extra map[string]any
}

func newFakeIdP(t *testing.T) *fakeIdP {
	f := &fakeIdP{}
	f.key, _ = rsa.GenerateKey(rand.Reader, 2048)
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"issuer": f.srv.URL, "authorization_endpoint": f.srv.URL + "/auth", "token_endpoint": f.srv.URL + "/token",
			"jwks_uri": f.srv.URL + "/keys", "id_token_signing_alg_values_supported": []string{"RS256"}, "response_types_supported": []string{"code"}})
	})
	mux.HandleFunc("GET /keys", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &f.key.PublicKey, KeyID: "k1", Algorithm: "RS256", Use: "sig"}}})
	})
	mux.HandleFunc("POST /token", func(w http.ResponseWriter, r *http.Request) {
		if r.FormValue("code_verifier") == "" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		f.mu.Lock()
		claims := map[string]any{"iss": f.srv.URL, "aud": "hostzit", "sub": "u1", "email": f.email, "email_verified": true, "nonce": f.nonce,
			"iat": time.Now().Unix(), "exp": time.Now().Add(5 * time.Minute).Unix()}
		for k, v := range f.extra {
			if v == nil {
				delete(claims, k)
			} else {
				claims[k] = v
			}
		}
		f.mu.Unlock()
		sig, _ := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: f.key}, (&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", "k1"))
		b, _ := json.Marshal(claims)
		obj, _ := sig.Sign(b)
		tok, _ := obj.CompactSerialize()
		writeJSON(w, http.StatusOK, map[string]any{"access_token": "at", "token_type": "Bearer", "id_token": tok, "expires_in": 300})
	})
	f.srv = httptest.NewServer(mux)
	t.Cleanup(f.srv.Close)
	return f
}

func TestCompanySignIn(t *testing.T) {
	e := newEnv(t)
	f := newFakeIdP(t)
	a := e.setupAdmin()
	u, _ := e.st.CheckPassword(t.Context(), "root1", "correct horse battery")
	a.ok("/users/"+itoa(u.ID), url.Values{"display_name": {"Root"}, "email": {"boss@corp.test"}, "role": {"admin"}})
	a.ok("/settings/signin", url.Values{"issuer": {strings.Replace(f.srv.URL, "http://127.0.0.1", "http://127.0.0.1", 1)}, "client_id": {"hostzit"}, "client_secret": {"s"}, "label": {"Corp"}, "trust_mfa": {"on"}})
	signIn := func(email string) (*client, string) {
		c := e.client(e.admin.URL)
		if !strings.Contains(c.page("/login"), "Corp") {
			t.Fatal("no company sign-in button")
		}
		_, _, loc := c.get("/login/oidc")
		lu, err := url.Parse(loc)
		if err != nil || !strings.HasPrefix(loc, f.srv.URL+"/auth") || lu.Query().Get("code_challenge") == "" {
			t.Fatalf("start went to %q", loc)
		}
		f.mu.Lock()
		f.nonce, f.email = lu.Query().Get("nonce"), email
		f.mu.Unlock()
		st, body, loc := c.get("/login/oidc/callback?state=" + url.QueryEscape(lu.Query().Get("state")) + "&code=abc")
		if st == http.StatusOK {
			// signed in: the bounce page goes on from this site (strict cookie)
			m := metaRefresh.FindStringSubmatch(body)
			if m == nil {
				t.Fatalf("callback page without refresh: %s", body)
			}
			loc = html.UnescapeString(m[1])
		}
		return c, loc
	}
	c, loc := signIn("boss@corp.test")
	if loc != "/" {
		t.Fatalf("callback went to %q", loc)
	}
	c.page("/customers")
	// CONNECT: a session of the company sign-in approves tokens for 90
	// days, the password session of the same account for 365
	if pg := c.page(newConnectTry("read").path()); !strings.Contains(pg, "90 days") {
		t.Fatal("company sign-in session: CONNECT lifetime not 90 days")
	}
	if pg := a.page(newConnectTry("read").path()); !strings.Contains(pg, "365 days") {
		t.Fatal("password session: CONNECT lifetime not 365 days")
	}
	_, loc = signIn("stranger@corp.test")
	if !strings.HasPrefix(loc, "/login") {
		t.Fatal("an unknown address signed in")
	}
	// only a verified address: not false, not missing; with other providers
	// than Entra ID neither xms_edov nor preferred_username counts
	setExtra := func(x map[string]any) {
		f.mu.Lock()
		f.extra = x
		f.mu.Unlock()
	}
	for _, x := range []map[string]any{{"email_verified": false}, {"email_verified": nil}, {"email_verified": nil, "xms_edov": true},
		{"email": nil, "preferred_username": "boss@corp.test"}, {"email_verified": false, "preferred_username": "boss@corp.test"}} {
		setExtra(x)
		if _, loc := signIn("boss@corp.test"); !strings.HasPrefix(loc, "/login") {
			t.Fatalf("unverified address signed in: %v", x)
		}
	}
	// Microsoft Entra ID: xms_edov, or the UPN (preferred_username)
	entraIssuer = func(string) bool { return true }
	t.Cleanup(func() { entraIssuer = isEntraIssuer })
	for _, x := range []map[string]any{{"email_verified": nil, "xms_edov": true}, {"email": nil, "email_verified": nil, "preferred_username": "Boss@corp.test"},
		{"email": "other@corp.test", "email_verified": nil, "preferred_username": "boss@corp.test"}} {
		setExtra(x)
		if _, loc := signIn("boss@corp.test"); loc != "/" {
			t.Fatalf("Entra ID sign-in %v: %q", x, loc)
		}
	}
	for _, x := range []map[string]any{{"email_verified": nil, "xms_edov": false}, {"email": nil, "email_verified": nil, "preferred_username": "boss"}} {
		setExtra(x)
		if _, loc := signIn("boss@corp.test"); !strings.HasPrefix(loc, "/login") {
			t.Fatalf("Entra ID without a verified address signed in: %v", x)
		}
	}
	entraIssuer = isEntraIssuer
	setExtra(nil)
	for iss, want := range map[string]bool{"https://login.microsoftonline.com/0000/v2.0": true, "https://sts.windows.net/0000/": true,
		"http://login.microsoftonline.com/x": false, "https://login.microsoftonline.com.evil.test/x": false, "https://accounts.google.com": false} {
		if isEntraIssuer(iss) != want {
			t.Errorf("isEntraIssuer(%q) != %v", iss, want)
		}
	}
	// a forged state is refused
	c2 := e.client(e.admin.URL)
	_, _, _ = c2.get("/login/oidc")
	if st, body, _ := c2.get("/login/oidc/callback?state=forged&code=abc"); st != http.StatusOK || !strings.Contains(body, `content="0;url=/login"`) {
		t.Fatal("forged state accepted")
	}
}
