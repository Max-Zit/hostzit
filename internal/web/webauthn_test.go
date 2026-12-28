package web

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"testing"

	"github.com/max-zit/hostzit/internal/auth"
	"github.com/max-zit/hostzit/internal/webauthn"
	"github.com/max-zit/hostzit/internal/webauthn/webauthntest"
)

const keyHost = "panel.localhost"

// hostClient talks to the customer panel under the host name keyHost (keys
// need a host name; httptest listens on 127.0.0.1).
func (l *factorLab) hostClient(t *testing.T) (*client, string) {
	t.Helper()
	u, _ := url.Parse(l.e.panel.URL)
	addr := u.Host
	tr := &http.Transport{DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	}}
	jar, _ := cookiejar.New(nil)
	base := "http://" + keyHost + ":" + u.Port()
	return &client{t: t, base: base, c: &http.Client{Jar: jar, Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, base
}

func (c *client) postJSON(path string, v any) (int, map[string]any) {
	c.t.Helper()
	b, _ := json.Marshal(v)
	req, _ := http.NewRequest(http.MethodPost, c.base+path, strings.NewReader(string(b)))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", c.base)
	resp, err := c.c.Do(req)
	if err != nil {
		c.t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	var out map[string]any
	_ = json.Unmarshal(raw, &out)
	return resp.StatusCode, out
}

func (c *client) postFormJSON(path string, form url.Values) (int, map[string]any) {
	c.t.Helper()
	st, body, _ := c.post(path, form)
	var out map[string]any
	_ = json.Unmarshal([]byte(body), &out)
	return st, out
}

func (l *factorLab) signInAt(t *testing.T, c *client, secret string) {
	t.Helper()
	if _, _, loc := c.post("/login", url.Values{"username": {"shop"}, "password": {shopPW}}); !strings.HasPrefix(loc, "/login/2fa") {
		t.Fatalf("no code asked: %s", loc)
	}
	l.tick()
	if st, _, loc := c.post("/login/2fa", url.Values{"code": {l.codeOf(secret)}}); st != http.StatusSeeOther || strings.HasPrefix(loc, "/login") {
		t.Fatalf("sign-in with the code: %d %s", st, loc)
	}
}

// M1: a security key is added with the password and an app's code, signs
// in on its own host name, cannot be replayed, and does not count as the
// last app.
func TestSecurityKeys(t *testing.T) {
	l := newFactorLab(t)
	ctx := context.Background()
	secret := auth.NewTOTPSecret()
	l.enable(t, secret)
	c, origin := l.hostClient(t)
	l.signInAt(t, c, secret)

	// on a bare IP address keys are not offered
	ip := l.e.client(l.e.panel.URL)
	l.signInAt(t, ip, secret)
	if body := ip.page("/account/2fa/key"); !strings.Contains(body, "not an IP address") {
		t.Fatal("the key page offers keys on an IP address")
	}
	if st, _ := ip.postFormJSON("/account/2fa/key/begin", url.Values{"name": {"k"}, "current": {shopPW}, "existing_code": {"123456"}}); st != http.StatusBadRequest {
		t.Fatalf("begin on an IP address: %d", st)
	}

	// the password and an app's code are needed
	if st, _ := c.postFormJSON("/account/2fa/key/begin", url.Values{"name": {"YubiKey"}, "current": {shopPW}}); st == http.StatusOK {
		t.Fatal("begin without a code")
	}
	l.tick()
	if st, _ := c.postFormJSON("/account/2fa/key/begin", url.Values{"name": {"YubiKey"}, "current": {"wrong password 1234"}, "existing_code": {l.codeOf(secret)}}); st == http.StatusOK {
		t.Fatal("begin with a wrong password")
	}
	// finish without begin: refused
	key := webauthntest.New(webauthn.AlgES256)
	if st, _ := c.postJSON("/account/2fa/key/finish", key.Register(keyHost, origin, webauthn.B64.EncodeToString([]byte("0123456789abcdef0123456789abcdef")))); st == http.StatusOK {
		t.Fatal("finish without a challenge")
	}
	l.tick()
	st, o := c.postFormJSON("/account/2fa/key/begin", url.Values{"name": {"YubiKey"}, "current": {shopPW}, "existing_code": {l.codeOf(secret)}})
	if st != http.StatusOK || o["rp_id"] != keyHost {
		t.Fatalf("begin: %d %v", st, o)
	}
	ch, _ := o["challenge"].(string)
	// a key answering for another site is refused (and the challenge is gone)
	if st, _ := c.postJSON("/account/2fa/key/finish", key.Register("evil.localhost", origin, ch)); st == http.StatusOK {
		t.Fatal("a key for another site was added")
	}
	l.tick()
	_, o = c.postFormJSON("/account/2fa/key/begin", url.Values{"name": {"YubiKey"}, "current": {shopPW}, "existing_code": {l.codeOf(secret)}})
	ch, _ = o["challenge"].(string)
	if st, out := c.postJSON("/account/2fa/key/finish", key.Register(keyHost, origin, ch)); st != http.StatusOK {
		t.Fatalf("finish: %d %v", st, out)
	}
	list := l.factors(t)
	if len(list) != 2 || list[1].Kind != "webauthn" || list[1].Name != "YubiKey" || list[1].RPID != keyHost {
		t.Fatalf("after adding the key: %+v", list)
	}

	// sign in with the key on its host
	d, _ := l.hostClient(t)
	if _, _, loc := d.post("/login", url.Values{"username": {"shop"}, "password": {shopPW}}); !strings.HasPrefix(loc, "/login/2fa") {
		t.Fatalf("no second step: %s", loc)
	}
	if body := d.page("/login/2fa"); !strings.Contains(body, "data-webauthn-login") {
		t.Fatal("the code page does not offer the key")
	}
	st, o = d.postFormJSON("/login/2fa/key/begin", url.Values{})
	if st != http.StatusOK {
		t.Fatalf("login begin: %d %v", st, o)
	}
	ch, _ = o["challenge"].(string)
	as := key.SignIn(keyHost, origin, ch)
	if st, out := d.postJSON("/login/2fa/key/finish", map[string]string{"id": as.ID, "client_data": as.ClientDataJSON, "authenticator_data": as.AuthenticatorData, "signature": as.Signature, "next": "/"}); st != http.StatusOK {
		t.Fatalf("login finish: %d %v", st, out)
	}
	if st, _, _ := d.get("/"); st != http.StatusOK {
		t.Fatalf("not signed in after the key: %d", st)
	}

	// the same answer again (replay) does not sign in another session
	e2, _ := l.hostClient(t)
	e2.post("/login", url.Values{"username": {"shop"}, "password": {shopPW}})
	e2.postFormJSON("/login/2fa/key/begin", url.Values{})
	if st, _ := e2.postJSON("/login/2fa/key/finish", map[string]string{"id": as.ID, "client_data": as.ClientDataJSON, "authenticator_data": as.AuthenticatorData, "signature": as.Signature}); st == http.StatusOK {
		t.Fatal("a replayed key answer signed in")
	}

	// on the IP address the code page does not offer the key
	f := l.e.client(l.e.panel.URL)
	f.post("/login", url.Values{"username": {"shop"}, "password": {shopPW}})
	if body := f.page("/login/2fa"); strings.Contains(body, "data-webauthn-login") {
		t.Fatal("the key is offered on another address")
	}

	// the only app cannot be removed even with a key next to it; the key can
	l.tick()
	c.post("/account/2fa/"+itoa(list[0].ID)+"/remove", url.Values{"current": {shopPW}, "existing_code": {l.codeOf(secret)}})
	if n := len(l.factors(t)); n != 2 {
		t.Fatalf("the last app was removed next to a key (%d left)", n)
	}
	l.tick()
	if st, _, _ := c.post("/account/2fa/"+itoa(list[1].ID)+"/remove", url.Values{"current": {shopPW}, "existing_code": {l.codeOf(secret)}}); st != http.StatusSeeOther {
		t.Fatalf("remove the key: %d", st)
	}
	if keys, _ := l.e.st.Keys(ctx, l.cust.UserID); len(keys) != 0 {
		t.Fatalf("%d keys after removing", len(keys))
	}
}

func TestKeyAnswerWithoutChallengeIsNotATry(t *testing.T) {
	l := newFactorLab(t)
	secret := auth.NewTOTPSecret()
	l.enable(t, secret)
	d, _ := l.hostClient(t)
	d.post("/login", url.Values{"username": {"shop"}, "password": {shopPW}})
	for i := 0; i < 8; i++ {
		if st, _ := d.postJSON("/login/2fa/key/finish", map[string]string{"id": "x", "client_data": "x", "authenticator_data": "x", "signature": "x"}); st != http.StatusBadRequest {
			t.Fatalf("answer %d without a challenge: %d", i, st)
		}
	}
	// the sign-in is still open: the code works
	l.tick()
	if st, _, loc := d.post("/login/2fa", url.Values{"code": {l.codeOf(secret)}}); st != http.StatusSeeOther || strings.HasPrefix(loc, "/login") {
		t.Fatalf("code after answers without a challenge: %d %s", st, loc)
	}
}
