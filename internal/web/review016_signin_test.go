package web

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/max-zit/hostzit/internal/auth"
	"github.com/max-zit/hostzit/internal/store"
)

// signinLab is a server with one customer "shop" (password shopPW) and
// the old OIDC client of EmailZit set up, 2FA asked as in production.
type signinLab struct {
	e        *env
	a        *client
	cust     *store.Customer
	secret   string
	redirect string
}

const shopPW = "shop password 123"

func newSigninLab(t *testing.T) *signinLab {
	e := newEnv(t)
	a := e.setupAdmin()
	ctx := context.Background()
	a.ok("/settings/hosting", url.Values{"mode": {"shared"}, "server_name": {"host1.hostzit.test"}, "ipv4": {"192.0.2.10"}, "nameservers": {"ns1.hostzit.test\nns2.hostzit.test"},
		"default_php": {"8.4"}, "grace_days": {"14"}, "spf": {"v=spf1 a mx ~all"}})
	a.ok("/packages/new", url.Values{"name": {"P"}, "slug": {"p"}, "max_sites": {"3"}, "max_dbs": {"3"}, "max_zones": {"3"}, "disk_mb": {"1000"}, "inodes": {"0"},
		"cpu_percent": {"100"}, "memory_mb": {"512"}, "processes": {"50"}, "io_weight": {"100"}, "php_workers": {"2"}, "php_memory_mb": {"128"}, "upload_mb": {"16"}})
	a.ok("/customers/new", url.Values{"username": {"shop"}, "package": {"1"}, "domain": {"shop.example.com"}, "password": {shopPW}, "email": {"s@example.com"}})
	cust, err := e.st.CustomerByRef(ctx, "shop")
	if err != nil {
		t.Fatal(err)
	}
	l := &signinLab{e: e, a: a, cust: cust, redirect: "https://mail.example.com:8444/sso/oidc/callback"}
	_, _, loc := a.post("/settings/emailzit/sso", url.Values{"redirect_uri": {l.redirect}})
	l.secret = regexp.MustCompile(`hzc_[A-Za-z0-9_-]+`).FindString(a.page(loc))
	if l.secret == "" {
		t.Fatal("no client secret")
	}
	e.srv.DevNo2FA = false
	return l
}

// amr runs the old OIDC provider for the session of c and returns the amr
// claim of userinfo; ok is false when the provider refused.
func (l *signinLab) amr(t *testing.T, c *client) ([]string, bool) {
	t.Helper()
	code, ok := l.code(t, c)
	if !ok {
		return nil, false
	}
	at, st := l.token(t, code)
	if st != http.StatusOK {
		return nil, false
	}
	return l.userinfoAMR(t, at)
}

const oidcVerifier = "a-long-verifier-of-pkce-0123456789-0123456789-xyz"

// code asks the old OIDC provider for a code for the session of c.
func (l *signinLab) code(t *testing.T, c *client) (string, bool) {
	t.Helper()
	verifier := oidcVerifier
	sum := sha256.Sum256([]byte(verifier))
	authURL := "/oidc/authorize?" + url.Values{"response_type": {"code"}, "client_id": {"emailzit"}, "redirect_uri": {l.redirect}, "scope": {"openid"},
		"state": {"st-1"}, "nonce": {"n-1"}, "code_challenge": {base64.RawURLEncoding.EncodeToString(sum[:])}, "code_challenge_method": {"S256"}}.Encode()
	st, _, loc := c.get(authURL)
	u, _ := url.Parse(loc)
	code := u.Query().Get("code")
	return code, st == http.StatusSeeOther && code != ""
}

// token exchanges a code; it returns the access token and the status.
func (l *signinLab) token(t *testing.T, code string) (string, int) {
	t.Helper()
	verifier := oidcVerifier
	form := url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {l.redirect}, "code_verifier": {verifier}}
	req, _ := http.NewRequest(http.MethodPost, l.e.panel.URL+"/oidc/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth("emailzit", l.secret)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	resp.Body.Close()
	at, _ := out["access_token"].(string)
	return at, resp.StatusCode
}

func (l *signinLab) userinfoAMR(t *testing.T, at string) ([]string, bool) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, l.e.panel.URL+"/oidc/userinfo", nil)
	req.Header.Set("Authorization", "Bearer "+at)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var ui struct {
		AMR []string `json:"amr"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&ui)
	return ui.AMR, resp.StatusCode == http.StatusOK
}

func (l *signinLab) totp(t *testing.T, at time.Time) string {
	t.Helper()
	tf, err := l.e.st.GetTwoFactor(context.Background(), l.cust.UserID)
	if err != nil || tf.Secret == "" {
		t.Fatal("no secret", err)
	}
	c, _ := auth.TOTPCode(tf.Secret, at.Unix()/30)
	return c
}

// D2: a session that only set up a new authenticator claims no "otp"; one
// that passed the code at sign-in does. Setting it up needs the password
// and ends the other sessions.
func TestAMRNeedsPassedSecondFactor(t *testing.T) {
	l := newSigninLab(t)
	e := l.e
	c := e.client(e.panel.URL)
	c.ok("/login", url.Values{"username": {"shop"}, "password": {shopPW}})
	other := e.client(e.panel.URL)
	other.ok("/login", url.Values{"username": {"shop"}, "password": {shopPW}})
	if amr, ok := l.amr(t, c); !ok || !slices.Equal(amr, []string{"pwd"}) {
		t.Fatalf("password-only session: %v %v", amr, ok)
	}

	// set up without the password: refused
	c.page("/account/2fa")
	now := time.Now()
	if st, _, _ := c.post("/account/2fa", url.Values{"code": {l.totp(t, now)}}); st != http.StatusBadRequest {
		t.Fatalf("set up without the password: %d", st)
	}
	if st, _, _ := c.post("/account/2fa", url.Values{"code": {l.totp(t, now)}, "current": {"wrong password 1234"}}); st != http.StatusBadRequest {
		t.Fatalf("set up with a wrong password: %d", st)
	}
	if tf, _ := e.st.GetTwoFactor(context.Background(), l.cust.UserID); tf.Enabled {
		t.Fatal("enabled without the password")
	}
	if st, body, _ := c.post("/account/2fa", url.Values{"code": {l.totp(t, now)}, "current": {shopPW}}); st != http.StatusOK || !strings.Contains(body, `class="codes"`) {
		t.Fatalf("set up: %d", st)
	}
	// the session that set it up: still "pwd" only (the attack of D2)
	if amr, ok := l.amr(t, c); !ok || !slices.Equal(amr, []string{"pwd"}) {
		t.Fatalf("session that just set up the authenticator: %v %v", amr, ok)
	}
	// the other session was ended
	if st, _, loc := other.get("/"); st != http.StatusSeeOther || !strings.HasPrefix(loc, "/login") {
		t.Fatalf("other session still open: %d %s", st, loc)
	}

	// a new sign-in with the code: "otp"
	d := e.client(e.panel.URL)
	if _, _, loc := d.post("/login", url.Values{"username": {"shop"}, "password": {shopPW}}); !strings.HasPrefix(loc, "/login/2fa") {
		t.Fatalf("no code asked: %s", loc)
	}
	d.ok("/login/2fa", url.Values{"code": {l.totp(t, now.Add(30*time.Second))}})
	if amr, ok := l.amr(t, d); !ok || !slices.Equal(amr, []string{"pwd", "otp"}) {
		t.Fatalf("session that passed the code: %v %v", amr, ok)
	}

	// the set-up at sign-in (/login/enroll, 2FA required): no "otp"
	// either, and the sessions from before end
	ctx := context.Background()
	if err := e.st.ResetTwoFactor(ctx, l.cust.UserID); err != nil {
		t.Fatal(err)
	}
	old := e.client(e.panel.URL)
	old.ok("/login", url.Values{"username": {"shop"}, "password": {shopPW}})
	sec := DefaultSecurity
	sec.Customer2FA = true
	if err := e.st.SetSetting(ctx, settingSecurity, sec); err != nil {
		t.Fatal(err)
	}
	f := e.client(e.panel.URL)
	if _, _, loc := f.post("/login", url.Values{"username": {"shop"}, "password": {shopPW}}); !strings.HasPrefix(loc, "/login/enroll") {
		t.Fatalf("not sent to the set-up: %s", loc)
	}
	f.page("/login/enroll")
	if st, body, _ := f.post("/login/enroll", url.Values{"code": {l.totp(t, time.Now())}}); st != http.StatusOK || !strings.Contains(body, `class="codes"`) {
		t.Fatalf("enroll: %d", st)
	}
	if amr, ok := l.amr(t, f); !ok || !slices.Equal(amr, []string{"pwd"}) {
		t.Fatalf("session made by /login/enroll: %v %v", amr, ok)
	}
	if st, _, loc := old.get("/"); st != http.StatusSeeOther || !strings.HasPrefix(loc, "/login") {
		t.Fatalf("session from before the set-up still open: %d %s", st, loc)
	}
}

func TestSessionAMR(t *testing.T) {
	for _, c := range []struct {
		x    *store.Session
		want []string
	}{
		{nil, []string{}},
		{&store.Session{}, []string{"pwd"}},
		{&store.Session{MFAPassed: true}, []string{"pwd", "otp"}},
		{&store.Session{MFAPassed: true, SSO: true}, []string{}},
		{&store.Session{MFAPassed: true, ActingAdmin: "root1"}, []string{}},
	} {
		if got := sessionAMR(c.x); !slices.Equal(got, c.want) {
			t.Errorf("%+v: %v, want %v", c.x, got, c.want)
		}
	}
}

// D3: a "log in as" session ends when its staff user is disabled or can
// no longer write; a link without a staff user opens nothing.
func TestActingSessionFollowsStaffUser(t *testing.T) {
	l := newSigninLab(t)
	e := l.e
	e.srv.DevNo2FA = true
	ctx := context.Background()
	l.a.ok("/users", url.Values{"username": {"op1"}, "password": {"operator pass 123"}, "role": {"operator"}})
	opID := e.userID("op1")
	op := e.client(e.admin.URL)
	op.ok("/login", url.Values{"username": {"op1"}, "password": {"operator pass 123"}})
	op.ok("/account/password", url.Values{"password": {"operator pass 456"}, "password2": {"operator pass 456"}})

	open := func() *client {
		t.Helper()
		st, _, sso := op.post("/customers/"+itoa(l.cust.ID)+"/login", url.Values{})
		if st != http.StatusSeeOther || !strings.Contains(sso, "/sso/") {
			t.Fatalf("log in as: %d %s", st, sso)
		}
		c := e.client(e.panel.URL)
		c.get(mustURL(sso).Path)
		if st, _, loc := c.get("/"); st != http.StatusOK {
			t.Fatalf("acting session not open: %d %s", st, loc)
		}
		return c
	}
	closed := func(c *client, what string) {
		t.Helper()
		if st, _, loc := c.get("/"); st != http.StatusSeeOther || !strings.HasPrefix(loc, "/login") {
			t.Fatalf("%s: acting session still open: %d %s", what, st, loc)
		}
	}

	// demoted to viewer: the session ends
	c := open()
	l.a.ok("/users/"+itoa(opID), url.Values{"display_name": {""}, "role": {"viewer"}})
	closed(c, "viewer")
	// back to operator, then disabled
	l.a.ok("/users/"+itoa(opID), url.Values{"display_name": {""}, "role": {"operator"}})
	op = e.client(e.admin.URL)
	op.ok("/login", url.Values{"username": {"op1"}, "password": {"operator pass 456"}})
	c = open()
	l.a.ok("/users/"+itoa(opID), url.Values{"display_name": {""}, "role": {"operator"}, "disabled": {"1"}})
	closed(c, "disabled")
	// the check at every request, not only the clean-up: a viewer or a
	// disabled user is not OK, an operator is
	if !e.srv.actingUserOK(ctx, e.userID("root1")) || e.srv.actingUserOK(ctx, opID) || e.srv.actingUserOK(ctx, 0) || e.srv.actingUserOK(ctx, l.cust.UserID) {
		t.Fatal("actingUserOK")
	}
	// a "log in as" link that names no staff user (made before 0.16)
	tok, _, err := e.st.CreateSSOLink(ctx, l.cust.UserID, "admin:root1")
	if err != nil {
		t.Fatal(err)
	}
	d := e.client(e.panel.URL)
	d.get("/sso/" + tok)
	closed(d, "link without a staff user")

	// enabled again: a new password set by an administrator and a 2FA
	// reset end the sessions it opened too
	l.a.ok("/users/"+itoa(opID), url.Values{"display_name": {""}, "role": {"operator"}})
	for _, step := range []string{"password", "2fa"} {
		op = e.client(e.admin.URL)
		op.ok("/login", url.Values{"username": {"op1"}, "password": {"operator pass 456"}})
		c = open()
		var err error
		if step == "password" {
			err = e.st.SetPassword(ctx, opID, "operator pass 456", false, "")
		} else {
			err = e.st.ResetTwoFactor(ctx, opID)
		}
		if err != nil {
			t.Fatal(err)
		}
		closed(c, step)
	}
}

// D9: a correct sign-in clears only that user's failures: guesses at other
// names from the same address keep counting.
func TestSuccessKeepsAddressFailures(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	g := e.srv.guard
	ip := "198.51.100.9"
	for i := range DefaultSecurity.MaxAttempts - 1 {
		g.fail(ctx, ip, PanelCustomer, "victim"+itoa(int64(i)), "password")
	}
	g.success(ip, PanelCustomer, "me")
	if !g.blocked(ctx, ip).IsZero() {
		t.Fatal("blocked too early")
	}
	g.fail(ctx, ip, PanelCustomer, "victim9", "password")
	if g.blocked(ctx, ip).IsZero() {
		t.Fatal("the own sign-in reset the address's count")
	}
}

// D8: wrong second-factor codes count per sign-in and per user, also from
// the never-blocked addresses (the test client is on loopback, which is
// one), and the step-up checks count with them.
func TestSecondFactorGuessing(t *testing.T) {
	l := newSigninLab(t)
	e := l.e
	ctx := context.Background()
	secret := auth.NewTOTPSecret()
	if err := e.st.SetPendingTOTP(ctx, l.cust.UserID, secret); err != nil {
		t.Fatal(err)
	}
	if err := e.st.EnableTOTP(ctx, l.cust.UserID, 1, []string{}); err != nil {
		t.Fatal(err)
	}
	good, _ := auth.TOTPCode(secret, time.Now().Unix()/30)
	wrong := "000000"
	if good == wrong {
		wrong = "111111"
	}
	signIn := func() *client {
		t.Helper()
		c := e.client(e.panel.URL)
		if _, _, loc := c.post("/login", url.Values{"username": {"shop"}, "password": {shopPW}}); !strings.HasPrefix(loc, "/login/2fa") {
			t.Fatalf("no code asked: %s", loc)
		}
		return c
	}
	// one sign-in: four wrong codes are answered, the fifth ends it
	c := signIn()
	for i := 1; i < maxSessionCodes; i++ {
		if st, _, _ := c.post("/login/2fa", url.Values{"code": {wrong}}); st != http.StatusUnauthorized {
			t.Fatalf("wrong code %d: %d", i, st)
		}
	}
	if st, _, loc := c.post("/login/2fa", url.Values{"code": {wrong}}); st != http.StatusSeeOther || loc != "/login" {
		t.Fatalf("fifth wrong code: %d %s", st, loc)
	}
	if st, _, loc := c.post("/login/2fa", url.Values{"code": {good}}); st != http.StatusSeeOther || loc != "/login" {
		t.Fatalf("the ended sign-in still takes a code: %d %s", st, loc)
	}
	// the user: after codeLimit wrong codes in the window even the right
	// code is refused, from a never-blocked address too
	c = signIn()
	for i := 0; i < codeLimit(DefaultSecurity)-maxSessionCodes; i++ {
		c.post("/login/2fa", url.Values{"code": {wrong}})
	}
	c = signIn()
	if st, _, loc := c.post("/login/2fa", url.Values{"code": {good}}); st != http.StatusSeeOther || loc != "/login" {
		t.Fatalf("right code after the user's limit: %d %s", st, loc)
	}
	// a step-up with a code is held back the same way
	e.srv.guard.mu.Lock()
	delete(e.srv.guard.codes, userKey(PanelCustomer, "shop"))
	e.srv.guard.mu.Unlock()
	c = signIn()
	c.ok("/login/2fa", url.Values{"code": {good}})
	for i := 0; i < codeLimit(DefaultSecurity); i++ {
		if st, _, _ := c.post("/account/recovery", url.Values{"code": {wrong}}); st != http.StatusBadRequest {
			t.Fatalf("wrong recovery confirmation %d: %d", i, st)
		}
	}
	later, _ := auth.TOTPCode(secret, time.Now().Unix()/30+1)
	if st, _, _ := c.post("/account/recovery", url.Values{"code": {later}}); st != http.StatusTooManyRequests {
		t.Fatalf("recovery confirmation after the limit: %d", st)
	}
}

// D8: codes being checked count, also from a never-blocked address, so a
// burst cannot pass the limit while it is in flight.
func TestCodeGuardCountsInFlight(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	g := e.srv.guard
	var dones []func()
	for i := range codeLimit(DefaultSecurity) {
		done, ok := g.beginCode(ctx, "127.0.0.1", PanelCustomer, "shop")
		if !ok {
			t.Fatalf("code %d refused", i+1)
		}
		dones = append(dones, done)
	}
	if _, ok := g.beginCode(ctx, "127.0.0.1", PanelCustomer, "shop"); ok {
		t.Fatal("a code over the limit passed while the others were checked")
	}
	for _, d := range dones {
		d()
		d() // twice does nothing
	}
	if _, ok := g.beginCode(ctx, "127.0.0.1", PanelCustomer, "shop"); !ok {
		t.Fatal("refused after the checks ended without failures")
	}
}

// D10: the old OIDC provider checks the customer again at the token
// exchange and at every userinfo call.
func TestOIDCProviderRechecksCustomer(t *testing.T) {
	l := newSigninLab(t)
	e := l.e
	ctx := context.Background()
	c := e.client(e.panel.URL)
	c.ok("/login", url.Values{"username": {"shop"}, "password": {shopPW}})

	// a new password (from another session) between code and exchange
	code, ok := l.code(t, c)
	if !ok {
		t.Fatal("no code")
	}
	if err := e.st.SetPassword(ctx, l.cust.UserID, "another password 123", false, ""); err != nil {
		t.Fatal(err)
	}
	if _, st := l.token(t, code); st != http.StatusBadRequest {
		t.Fatalf("exchange after a new password: %d", st)
	}

	// suspended while the access token is valid: userinfo stops at once
	c = e.client(e.panel.URL)
	c.ok("/login", url.Values{"username": {"shop"}, "password": {"another password 123"}})
	code, _ = l.code(t, c)
	at, st := l.token(t, code)
	if st != http.StatusOK {
		t.Fatalf("exchange: %d", st)
	}
	if _, ok := l.userinfoAMR(t, at); !ok {
		t.Fatal("userinfo refused for an active customer")
	}
	if err := e.st.SetCustomerStatus(ctx, l.cust.ID, store.StatusSuspended, "test", nil); err != nil {
		t.Fatal(err)
	}
	if _, ok := l.userinfoAMR(t, at); ok {
		t.Fatal("userinfo still answers for a suspended customer")
	}
	// active again: the old token stays dead (its session ended)
	if err := e.st.SetCustomerStatus(ctx, l.cust.ID, store.StatusActive, "", nil); err != nil {
		t.Fatal(err)
	}
	if _, ok := l.userinfoAMR(t, at); ok {
		t.Fatal("userinfo answers again for a token whose session ended")
	}
}

// D13: http:// only for this machine, checked on the parsed address.
func TestValidIssuer(t *testing.T) {
	for iss, want := range map[string]bool{
		"https://login.example.com":                       true,
		"https://login.microsoftonline.com/tenant/v2.0":   true,
		"http://127.0.0.1:5556":                           true,
		"http://[::1]:5556/dex":                           true,
		"http://localhost:8080":                           true,
		"http://127.0.0.1.attacker.tld":                   false,
		"http://127.0.0.1:80@attacker.tld":                false,
		"https://user:pw@login.example.com":               false,
		"http://login.example.com":                        false,
		"http://localhost.attacker.tld":                   false,
		"ftp://127.0.0.1":                                 false,
		"https://":                                        false,
		"https://login.example.com/\"><script>":           false,
		"javascript:alert(1)":                             false,
		"http://127.0.0.1\\@attacker.tld":                 false,
		"https://login.example.com/path with space":       false,
		"http://[::1].attacker.tld":                       false,
		"https://login.example.com:8443/realms/hostzit/x": true,
	} {
		if got := validIssuer(iss); got != want {
			t.Errorf("%q: %v, want %v", iss, got, want)
		}
	}
}
