package web

import (
	"context"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/max-zit/hostzit/internal/auth"
	"github.com/max-zit/hostzit/internal/store"
)

// factorLab is the signin lab with a clock that the test moves on, so every
// code has a step of its own (each app has its own replay guard).
type factorLab struct {
	*signinLab
	mu  sync.Mutex
	clk time.Time
}

func newFactorLab(t *testing.T) *factorLab {
	l := &factorLab{signinLab: newSigninLab(t), clk: time.Now().Truncate(30 * time.Second)}
	now := func() time.Time { l.mu.Lock(); defer l.mu.Unlock(); return l.clk }
	l.e.srv.SetClock(now)
	l.e.st.SetClock(now)
	return l
}

// tick moves the clock to the next step.
func (l *factorLab) tick() time.Time {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.clk = l.clk.Add(30 * time.Second)
	return l.clk
}

func (l *factorLab) codeOf(secret string) string {
	l.mu.Lock()
	defer l.mu.Unlock()
	c, _ := auth.TOTPCode(secret, l.clk.Unix()/30)
	return c
}

var secretRE = regexp.MustCompile(`<code class="secret" data-copy-text>([A-Z2-7]+)</code>`)

// enable turns on two-factor sign-in for shop with a known secret and
// returns a signed-in session that passed the code.
func (l *factorLab) enable(t *testing.T, secret string) *client {
	t.Helper()
	ctx := context.Background()
	if err := l.e.st.SetPendingTOTP(ctx, l.cust.UserID, secret); err != nil {
		t.Fatal(err)
	}
	if err := l.e.st.EnableTOTP(ctx, l.cust.UserID, 0, []string{}); err != nil {
		t.Fatal(err)
	}
	return l.signIn(t, secret)
}

func (l *factorLab) signIn(t *testing.T, secret string) *client {
	t.Helper()
	c := l.e.client(l.e.panel.URL)
	if _, _, loc := c.post("/login", url.Values{"username": {"shop"}, "password": {shopPW}}); !strings.HasPrefix(loc, "/login/2fa") {
		t.Fatalf("no code asked: %s", loc)
	}
	l.tick()
	if st, _, loc := c.post("/login/2fa", url.Values{"code": {l.codeOf(secret)}}); st != http.StatusSeeOther || strings.HasPrefix(loc, "/login") {
		t.Fatalf("sign-in with the code: %d %s", st, loc)
	}
	return c
}

// addApp adds an app through the page; it returns the new secret.
func (l *factorLab) addApp(t *testing.T, c *client, name, existing string) string {
	t.Helper()
	c.page("/account/2fa/add")
	l.tick()
	_, body1, _ := c.post("/account/2fa/add", url.Values{"name": {name}, "current": {shopPW}, "existing_code": {l.codeOf(existing)}})
	m := secretRE.FindStringSubmatch(body1)
	if m == nil {
		t.Fatalf("no key after step 1: %s", flashOf(body1))
	}
	st, body, loc := c.post("/account/2fa/add", url.Values{"step": {"2"}, "code": {l.codeOf(m[1])}})
	if st != http.StatusSeeOther || !strings.HasPrefix(loc, "/account") {
		t.Fatalf("add %s: %d %s %s", name, st, loc, flashOf(body))
	}
	return m[1]
}

func flashOf(body string) string {
	if m := regexp.MustCompile(`class="flash[^"]*"[^>]*>(.*?)</div>`).FindStringSubmatch(body); m != nil {
		return m[1]
	}
	return ""
}

func (l *factorLab) factors(t *testing.T) []store.Factor {
	t.Helper()
	list, err := l.e.st.Factors(context.Background(), l.cust.UserID)
	if err != nil {
		t.Fatal(err)
	}
	return list
}

// M1: several authenticator apps; each signs in; adding needs the
// password and a code of an existing app; removing the only one is refused;
// the users columns follow the oldest app (rollback to 0.16).
func TestSeveralAuthenticatorApps(t *testing.T) {
	l := newFactorLab(t)
	ctx := context.Background()
	first := auth.NewTOTPSecret()
	c := l.enable(t, first)
	if list := l.factors(t); len(list) != 1 || list[0].Name != "Authenticator app" {
		t.Fatalf("first app: %+v", list)
	}
	if body := c.page("/account"); !strings.Contains(body, `id="factors"`) || !strings.Contains(body, "/account/2fa/add") {
		t.Fatal("no list of apps on the account page")
	}

	// step 1 shows no secret: the page alone (a stolen session) never sees it
	if body := c.page("/account/2fa/add"); secretRE.MatchString(body) {
		t.Fatal("the add page shows a key before the password and a code")
	}
	// step 2 without step 1: refused, no key in the answer
	if st, body, _ := c.post("/account/2fa/add", url.Values{"step": {"2"}, "code": {"123456"}}); st == http.StatusSeeOther || secretRE.MatchString(body) {
		t.Fatalf("step 2 without step 1: %d", st)
	}
	l.tick()
	step1 := url.Values{"name": {"Work phone"}, "current": {shopPW}, "existing_code": {l.codeOf(first)}}
	for what, f := range map[string]func(url.Values){
		"no existing code":    func(v url.Values) { v.Del("existing_code") },
		"wrong existing code": func(v url.Values) { v.Set("existing_code", "000000") },
		"wrong password":      func(v url.Values) { v.Set("current", "wrong password 1234") },
		"no name":             func(v url.Values) { v.Set("name", "  ") },
		"bidi in the name":    func(v url.Values) { v.Set("name", "Phone \u202egnp.exe") },
	} {
		v := url.Values{}
		for k, x := range step1 {
			v[k] = append([]string(nil), x...)
		}
		f(v)
		if _, body, _ := c.post("/account/2fa/add", v); secretRE.MatchString(body) {
			t.Fatalf("%s: step 1 passed", what)
		}
	}
	l.tick()
	step1.Set("existing_code", l.codeOf(first))
	_, body, _ := c.post("/account/2fa/add", step1)
	m := secretRE.FindStringSubmatch(body)
	if m == nil {
		t.Fatalf("no key after step 1: %s", flashOf(body))
	}
	pending := m[1]
	// a wrong code of the new app: refused, and the key is not shown again
	if st, body, _ := c.post("/account/2fa/add", url.Values{"step": {"2"}, "code": {"000000"}}); st == http.StatusSeeOther || secretRE.MatchString(body) {
		t.Fatalf("wrong new code: %d, key shown again: %v", st, secretRE.MatchString(body))
	}
	if n := len(l.factors(t)); n != 1 {
		t.Fatalf("refused adds left %d apps", n)
	}
	l.tick()
	if st, body, _ := c.post("/account/2fa/add", url.Values{"step": {"2"}, "code": {l.codeOf(pending)}}); st != http.StatusSeeOther {
		t.Fatalf("add: %d %s", st, flashOf(body))
	}
	// the pending key is gone: the same step 2 again adds nothing
	l.tick()
	if st, _, _ := c.post("/account/2fa/add", url.Values{"step": {"2"}, "code": {l.codeOf(pending)}}); st == http.StatusSeeOther {
		t.Fatal("the pending key was used twice")
	}
	list := l.factors(t)
	if len(list) != 2 || list[1].Name != "Work phone" {
		t.Fatalf("after add: %+v", list)
	}

	// both apps sign in, each with its own replay guard: the same step
	// works once per app
	l.signIn(t, pending)
	d := l.e.client(l.e.panel.URL)
	d.post("/login", url.Values{"username": {"shop"}, "password": {shopPW}})
	if st, _, _ := d.post("/login/2fa", url.Values{"code": {l.codeOf(pending)}}); st != http.StatusUnauthorized {
		t.Fatalf("the same code of the same app used twice: %d", st)
	}
	if _, ok, _ := l.e.st.VerifyTOTP(ctx, l.cust.UserID, l.codeOf(first), l.clk); !ok {
		t.Fatal("the first app's code of the same step was refused: the guards are not per app")
	}

	// rename (no password needed, own apps only)
	c.ok("/account/2fa/"+itoa(list[1].ID)+"/rename", url.Values{"name": {"Old phone"}})
	if got := l.factors(t)[1].Name; got != "Old phone" {
		t.Fatalf("rename: %q", got)
	}

	// remove the first app with a code of the second: the users columns
	// now hold the second app (what 0.16 reads after a rollback)
	l.tick()
	if st, _, loc := c.post("/account/2fa/"+itoa(list[0].ID)+"/remove", url.Values{"current": {shopPW}, "existing_code": {l.codeOf(pending)}}); st != http.StatusSeeOther || !strings.HasPrefix(loc, "/account") {
		t.Fatalf("remove: %d %s", st, loc)
	}
	tf, err := l.e.st.GetTwoFactor(ctx, l.cust.UserID)
	if err != nil || tf.Secret != pending || !tf.Enabled {
		t.Fatalf("users columns after removing the oldest app: %v %v", err, tf.Secret == pending)
	}
	// the last one stays
	l.tick()
	c.post("/account/2fa/"+itoa(list[1].ID)+"/remove", url.Values{"current": {shopPW}, "existing_code": {l.codeOf(pending)}})
	if n := len(l.factors(t)); n != 1 {
		t.Fatalf("the last app was removed (%d left)", n)
	}

	// at most 5
	last := pending
	for i := 0; i < store.MaxFactors-1; i++ {
		last = l.addApp(t, c, "Phone "+itoa(int64(i)), last)
	}
	if n := len(l.factors(t)); n != store.MaxFactors {
		t.Fatalf("%d apps", n)
	}
	if st, _, loc := c.get("/account/2fa/add"); st != http.StatusSeeOther || !strings.HasPrefix(loc, "/account") {
		t.Fatalf("a sixth app: %d %s", st, loc)
	}

	// an administrator reset removes them all
	if err := l.e.st.ResetTwoFactor(ctx, l.cust.UserID); err != nil {
		t.Fatal(err)
	}
	if n := len(l.factors(t)); n != 0 {
		t.Fatalf("%d apps after the reset", n)
	}
}

// M1: a session that ended adds nothing; an app of another user is not found.
func TestFactorSessionAndOwner(t *testing.T) {
	l := newFactorLab(t)
	ctx := context.Background()
	first := auth.NewTOTPSecret()
	c := l.enable(t, first)
	c.page("/account/2fa/add")
	l.tick()
	_, body, _ := c.post("/account/2fa/add", url.Values{"name": {"Late"}, "current": {shopPW}, "existing_code": {l.codeOf(first)}})
	m := secretRE.FindStringSubmatch(body)
	if m == nil {
		t.Fatal("no key after step 1")
	}
	// the session ends (password change elsewhere) before the add arrives
	var hash string
	if err := l.e.st.Pool().QueryRow(ctx, `SELECT token_hash FROM sessions WHERE user_id=$1 AND pending_totp<>''`, l.cust.UserID).Scan(&hash); err != nil {
		t.Fatal(err)
	}
	if _, err := l.e.st.Pool().Exec(ctx, `DELETE FROM sessions WHERE token_hash=$1`, hash); err != nil {
		t.Fatal(err)
	}
	if _, err := l.e.st.AddTOTPFactor(ctx, l.cust.UserID, hash, m[1], 1); err != store.ErrSessionGone {
		t.Fatalf("add from an ended session: %v", err)
	}
	// another user's app id
	c2 := l.signIn(t, first)
	if st, _, _ := c2.post("/account/2fa/999999/rename", url.Values{"name": {"x"}}); st != http.StatusNotFound {
		t.Fatalf("rename of an unknown app: %d", st)
	}
	if st, _, _ := c2.post("/account/2fa/999999/remove", url.Values{"current": {shopPW}, "existing_code": {"123456"}}); st != http.StatusNotFound {
		t.Fatalf("remove of an unknown app: %d", st)
	}
}

// M1 rollback: when 0.16 changed the users columns (reset, or a new set-up
// there), the list follows them on the next use.
func TestFactorsFollowOlderVersion(t *testing.T) {
	l := newFactorLab(t)
	ctx := context.Background()
	first := auth.NewTOTPSecret()
	c := l.enable(t, first)
	l.addApp(t, c, "Second", first)
	if n := len(l.factors(t)); n != 2 {
		t.Fatalf("%d apps", n)
	}
	// 0.16 sets up another secret in the users columns
	other := auth.NewTOTPSecret()
	if _, err := l.e.st.Pool().Exec(ctx, `UPDATE users SET totp_enabled=false WHERE id=$1`, l.cust.UserID); err != nil {
		t.Fatal(err)
	}
	if err := l.e.st.SetPendingTOTP(ctx, l.cust.UserID, other); err != nil {
		t.Fatal(err)
	}
	if _, err := l.e.st.Pool().Exec(ctx, `UPDATE users SET totp_enabled=true WHERE id=$1`, l.cust.UserID); err != nil {
		t.Fatal(err)
	}
	list := l.factors(t)
	if len(list) != 1 {
		t.Fatalf("after 0.16 set up another secret: %+v", list)
	}
	l.tick()
	if _, ok, _ := l.e.st.VerifyTOTP(ctx, l.cust.UserID, l.codeOf(other), l.clk); !ok {
		t.Fatal("the secret set up by 0.16 does not sign in")
	}
	if _, ok, _ := l.e.st.VerifyTOTP(ctx, l.cust.UserID, l.codeOf(first), l.clk); ok {
		t.Fatal("an app 0.16 replaced still signs in")
	}
	// 0.16 switched it off: no apps
	if _, err := l.e.st.Pool().Exec(ctx, `UPDATE users SET totp_enabled=false, totp_secret='' WHERE id=$1`, l.cust.UserID); err != nil {
		t.Fatal(err)
	}
	if n := len(l.factors(t)); n != 0 {
		t.Fatalf("%d apps after 0.16 switched it off", n)
	}
}

// M1: the admin panel shows the same list for staff (no switch-off there).
func TestStaffFactorList(t *testing.T) {
	l := newFactorLab(t)
	ctx := context.Background()
	id := l.e.userID("root1")
	secret := auth.NewTOTPSecret()
	if err := l.e.st.SetPendingTOTP(ctx, id, secret); err != nil {
		t.Fatal(err)
	}
	if err := l.e.st.EnableTOTP(ctx, id, 0, []string{}); err != nil {
		t.Fatal(err)
	}
	a := l.e.client(l.e.admin.URL)
	if _, _, loc := a.post("/login", url.Values{"username": {"root1"}, "password": {"correct horse battery"}}); !strings.HasPrefix(loc, "/login/2fa") {
		t.Fatalf("no code asked: %s", loc)
	}
	l.tick()
	a.post("/login/2fa", url.Values{"code": {l.codeOf(secret)}})
	body := a.page("/account")
	if !strings.Contains(body, `id="factors"`) || strings.Contains(body, "/account/2fa/off") {
		t.Fatal("admin account page: no list, or a switch-off")
	}
	if body := a.page("/account/2fa/add"); !strings.Contains(body, `name="existing_code"`) {
		t.Fatal("no add page in the admin panel")
	}
}

// M1 review: switching two-factor sign-in off needs a code too, not only
// the password; an answer of a key without an open challenge is not a try.
func TestTwoFactorOffNeedsCode(t *testing.T) {
	l := newFactorLab(t)
	secret := auth.NewTOTPSecret()
	c := l.enable(t, secret)
	c.post("/account/2fa/off", url.Values{"current": {shopPW}})
	if n := len(l.factors(t)); n != 1 {
		t.Fatal("switched off with the password alone")
	}
	l.tick()
	if st, _, loc := c.post("/account/2fa/off", url.Values{"current": {shopPW}, "existing_code": {l.codeOf(secret)}}); st != http.StatusSeeOther || !strings.HasPrefix(loc, "/login") {
		t.Fatalf("switch off with password and code: %d %s", st, loc)
	}
	if n := len(l.factors(t)); n != 0 {
		t.Fatalf("%d factors after switching off", n)
	}
}
