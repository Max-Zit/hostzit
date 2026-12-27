package web

import (
	"context"
	"crypto/subtle"
	"errors"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/max-zit/hostzit/internal/auth"
	"github.com/max-zit/hostzit/internal/netacl"
	"github.com/max-zit/hostzit/internal/store"
)

type ctxKey int

const (
	ctxUser ctxKey = iota
	ctxSession
	ctxPanel
)

// panelOf is the panel a request belongs to.
func panelOf(r *http.Request) string {
	p, _ := r.Context().Value(ctxPanel).(string)
	return p
}

func userFrom(r *http.Request) *store.User {
	u, _ := r.Context().Value(ctxUser).(*store.User)
	return u
}

func sessionFrom(r *http.Request) *store.Session {
	x, _ := r.Context().Value(ctxSession).(*store.Session)
	return x
}

// cookieName: the __Host- prefix makes browsers refuse the cookie unless
// it is Secure, host-only and for path / (not possible on the dev HTTP listener).
func cookieName(r *http.Request) string {
	n := "hzpanel"
	if panelOf(r) == PanelAdmin {
		n = "hzadmin" // the two panels share the host name (cookies ignore ports)
	}
	if r.TLS != nil {
		return "__Host-" + n
	}
	return n
}

func (s *Server) setSessionCookie(w http.ResponseWriter, r *http.Request, tok string, life time.Duration) {
	// #nosec G124 -- Secure whenever the request came over TLS; plain HTTP is only the loopback dev listener
	http.SetCookie(w, &http.Cookie{Name: cookieName(r), Value: tok, Path: "/", MaxAge: int(life.Seconds()),
		HttpOnly: true, Secure: r.TLS != nil, SameSite: http.SameSiteStrictMode})
}

func (s *Server) clearSessionCookie(w http.ResponseWriter, r *http.Request) {
	// #nosec G124 -- Secure whenever the request came over TLS; plain HTTP is only the loopback dev listener
	http.SetCookie(w, &http.Cookie{Name: cookieName(r), Path: "/", MaxAge: -1, HttpOnly: true, Secure: r.TLS != nil, SameSite: http.SameSiteStrictMode})
}

// loadSession puts the user of a full session into the request context
// (and the session of any stage).
func (s *Server) loadSession(panel string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r = r.WithContext(context.WithValue(r.Context(), ctxPanel, panel))
		c, err := r.Cookie(cookieName(r))
		if err != nil || strings.HasPrefix(r.URL.Path, "/static/") {
			next.ServeHTTP(w, r)
			return
		}
		sec := s.security(r.Context())
		x, err := s.store.SessionByToken(r.Context(), c.Value, time.Duration(sec.IdleMinutes)*time.Minute)
		if err != nil {
			if !errors.Is(err, store.ErrNotFound) {
				s.serverError(w, r, err)
				return
			}
			s.clearSessionCookie(w, r)
			next.ServeHTTP(w, r)
			return
		}
		ctx := context.WithValue(r.Context(), ctxSession, x)
		if x.Stage == store.StageFull {
			u, err := s.store.UserByID(r.Context(), x.UserID)
			// D3: a "log in as" session lives only as long as its staff
			// user is enabled and may write
			if err != nil || u.Disabled || !rightPanel(panel, u) || ((x.ActingAdmin != "" || x.ActingUserID != 0) && !s.actingUserOK(r.Context(), x.ActingUserID)) {
				_ = s.store.DeleteSession(r.Context(), x.Hash)
				s.clearSessionCookie(w, r)
				next.ServeHTTP(w, r)
				return
			}
			_ = s.store.TouchSession(r.Context(), x)
			ctx = context.WithValue(ctx, ctxUser, u)
		}
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// actingUserOK: the staff user of a "log in as" session or link exists,
// is enabled and may still write (a session without one, made before
// 0.16, is not OK).
func (s *Server) actingUserOK(ctx context.Context, id int64) bool {
	if id <= 0 {
		return false
	}
	a, err := s.store.UserByID(ctx, id)
	return err == nil && !a.Disabled && a.IsStaff() && a.CanWrite()
}

// requireUser sends visitors without a full session to the sign-in, and
// users who must change their password to their account page.
func (s *Server) requireUser(next http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u := userFrom(r)
		if u == nil {
			if n, err := s.store.UserCount(r.Context()); err == nil && n == 0 && panelOf(r) == PanelAdmin {
				http.Redirect(w, r, "/setup", http.StatusSeeOther)
				return
			}
			if r.Method == http.MethodGet {
				http.Redirect(w, r, "/login?next="+url.QueryEscape(safeNext(r.URL.RequestURI())), http.StatusSeeOther)
				return
			}
			http.Error(w, "signed out", http.StatusUnauthorized)
			return
		}
		if x := sessionFrom(r); u.MustChangePassword && (x == nil || x.ActingAdmin == "") && r.URL.Path != "/account" && r.URL.Path != "/account/password" {
			http.Redirect(w, r, "/account", http.StatusSeeOther)
			return
		}
		next(w, r)
	})
}

// requireWrite refuses viewers.
// rightPanel: staff sign in to the admin panel, customers to the customer panel.
func rightPanel(panel string, u *store.User) bool {
	if panel == PanelAdmin {
		return u.IsStaff()
	}
	return u.IsCustomer()
}

// requireCustomer refuses anything but a customer session.
func (s *Server) requireCustomer(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !userFrom(r).IsCustomer() {
			s.forbidden(w, r)
			return
		}
		next(w, r)
	}
}

func (s *Server) requireWrite(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !userFrom(r).CanWrite() {
			s.forbidden(w, r)
			return
		}
		next(w, r)
	}
}

func (s *Server) requireAdmin(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !userFrom(r).IsAdmin() {
			s.forbidden(w, r)
			return
		}
		next(w, r)
	}
}

// safeNext keeps only local paths (no open redirects).
func safeNext(p string) string {
	// Browsers drop tabs and newlines from URLs, so "/<TAB>/evil.example"
	// would become "//evil.example": refuse every control character.
	if strings.IndexFunc(p, func(r rune) bool { return r < 0x20 || r == 0x7f }) >= 0 {
		return "/"
	}
	if !strings.HasPrefix(p, "/") || strings.HasPrefix(p, "//") || strings.HasPrefix(p, "/\\") {
		return "/"
	}
	return p
}

// ---- first-run setup

type setupData struct {
	Username  string
	NeedToken bool
}

// handleSetup creates the first administrator. It works only while there
// are no users, and asks for the one-time token from the server's data
// directory, so nobody else on the network can claim a fresh server.
func (s *Server) handleSetup(w http.ResponseWriter, r *http.Request) {
	n, err := s.store.UserCount(r.Context())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if n > 0 {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	p := &Page{Title: "Set up HostZit", Data: &setupData{NeedToken: s.setupToken != ""}}
	if r.Method == http.MethodGet {
		s.render(w, r, http.StatusOK, "setup", p)
		return
	}
	d := p.Data.(*setupData)
	d.Username = strings.TrimSpace(r.FormValue("username"))
	fail := func(msg string) {
		p.Error = translate(s.lang(r, nil), msg)
		s.render(w, r, http.StatusBadRequest, "setup", p)
	}
	ip := clientIP(r)
	if until := s.guard.blocked(r.Context(), ip); !until.IsZero() {
		fail("Too many failed attempts from your address. Try again later.")
		return
	}
	if s.setupToken != "" && subtle.ConstantTimeCompare([]byte(strings.TrimSpace(r.FormValue("token"))), []byte(s.setupToken)) != 1 {
		s.guard.fail(r.Context(), ip, panelOf(r), "", "setup token")
		fail("The setup token is wrong. It is in the file setup-token.txt in the server's data directory.")
		return
	}
	if r.FormValue("password") != r.FormValue("password2") {
		fail("The passwords do not match.")
		return
	}
	u, err := s.store.CreateUser(r.Context(), store.NewUser{Username: d.Username, Password: r.FormValue("password"), Role: store.RoleAdmin, DisplayName: r.FormValue("display_name")})
	if err != nil {
		fail(err.Error())
		return
	}
	s.setupToken = ""
	// a new server accepts connections only on the ports HostZit uses
	// (Settings → Sign-in and security → Incoming connections)
	if err := s.store.SetSetting(r.Context(), settingInbound, InboundSettings{On: true}); err == nil {
		if err := s.applyFirewall(r.Context(), "setup"); err != nil {
			s.log.Warn("inbound firewall not applied", "err", err)
		}
	}
	if s.SetupTokenFile != "" {
		_ = os.Remove(s.SetupTokenFile)
	}
	s.auditAs(r, u.Username, "setup", "user:"+u.Username, "first administrator created")
	s.log.Info("first administrator created", "user", u.Username, "ip", ip)
	// The administrator must set up the second factor before the session is full.
	tok, _, err := s.store.CreateSession(r.Context(), u.ID, store.StageMFA, store.MFATimeout, ip, r.UserAgent())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.setSessionCookie(w, r, tok, store.MFATimeout)
	http.Redirect(w, r, "/login/enroll", http.StatusSeeOther)
}

// ---- sign-in

type loginData struct {
	Username string
	Next     string
	OIDC     string // label of the company sign-in button ("" = none)
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	if n, err := s.store.UserCount(r.Context()); err == nil && n == 0 && panelOf(r) == PanelAdmin {
		http.Redirect(w, r, "/setup", http.StatusSeeOther)
		return
	}
	d := &loginData{Next: safeNext(r.FormValue("next"))}
	if c := s.oidcSettings(r.Context()); c.enabled() && panelOf(r) == PanelAdmin {
		d.OIDC = orDefault(c.Label, "Company sign-in")
	}
	p := &Page{Title: "Sign in", Data: d}
	if r.Method == http.MethodGet {
		if userFrom(r) != nil {
			http.Redirect(w, r, d.Next, http.StatusSeeOther)
			return
		}
		s.render(w, r, http.StatusOK, "login", p)
		return
	}
	d.Username = strings.TrimSpace(r.FormValue("username"))
	ip := clientIP(r)
	lang := s.lang(r, nil)
	if until := s.guard.blocked(r.Context(), ip); !until.IsZero() {
		p.Error = translate(lang, "Too many failed attempts from your address. Try again after %s.", until.Local().Format("15:04"))
		s.render(w, r, http.StatusTooManyRequests, "login", p)
		return
	}
	if s.guard.userThrottled(r.Context(), ip, panelOf(r), d.Username) {
		// as slow as a checked password, without taking a hashing slot
		auth.WaitLikeVerify()
		p.Error = translate(lang, "Too many failed attempts for this user. Try again later.")
		s.render(w, r, http.StatusTooManyRequests, "login", p)
		return
	}
	// the attempt counts from here on, before the password is hashed
	done, ok := s.guard.begin(r.Context(), ip, panelOf(r), d.Username)
	defer done()
	if !ok {
		auth.WaitLikeVerify()
		p.Error = translate(lang, "Too many failed attempts. Try again later.")
		s.render(w, r, http.StatusTooManyRequests, "login", p)
		return
	}
	u, err := s.store.CheckPassword(s.hashCtx(r), d.Username, r.FormValue("password"))
	if err == nil && !rightPanel(panelOf(r), u) {
		err = store.ErrNotFound // the other panel's users do not exist here
	}
	if err != nil {
		if errors.Is(err, auth.ErrBusy) {
			s.busy(w)
			p.Error = translate(lang, "The server is busy checking other sign-ins. Try again in a few seconds.")
			s.render(w, r, http.StatusServiceUnavailable, "login", p)
			return
		}
		if !errors.Is(err, store.ErrNotFound) {
			s.serverError(w, r, err)
			return
		}
		s.guard.fail(r.Context(), ip, panelOf(r), d.Username, "password")
		s.auditAs(r, d.Username, "login.failed", "user:"+d.Username, "wrong username or password")
		p.Error = translate(lang, "Wrong username or password.")
		s.render(w, r, http.StatusUnauthorized, "login", p)
		return
	}
	if s.DevNo2FA || (u.IsCustomer() && !u.TOTPEnabled && !s.customer2FARequired(r.Context(), u)) {
		x := &store.Session{UserID: u.ID, IP: ip, UserAgent: r.UserAgent()}
		how := "password only"
		if s.DevNo2FA {
			how = "password only, development mode"
		}
		if s.finishLogin(w, r, x, u, how) {
			http.Redirect(w, r, d.Next, http.StatusSeeOther)
		}
		return
	}
	// Password ok: the second factor follows (setup if it does not exist yet).
	tok, _, err := s.store.CreateSession(r.Context(), u.ID, store.StageMFA, store.MFATimeout, ip, r.UserAgent())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.setSessionCookie(w, r, tok, store.MFATimeout)
	next := "/login/2fa"
	if !u.TOTPEnabled {
		next = "/login/enroll"
	}
	http.Redirect(w, r, next+"?next="+url.QueryEscape(d.Next), http.StatusSeeOther)
}

// mfaUser is the user of a password-verified sign-in waiting for its code.
func (s *Server) mfaUser(r *http.Request) (*store.Session, *store.User) {
	x := sessionFrom(r)
	if x == nil || x.Stage != store.StageMFA {
		return nil, nil
	}
	u, err := s.store.UserByID(r.Context(), x.UserID)
	if err != nil || u.Disabled {
		return nil, nil
	}
	return x, u
}

func (s *Server) finishLogin(w http.ResponseWriter, r *http.Request, x *store.Session, u *store.User, how string) bool {
	sec := s.security(r.Context())
	life := time.Duration(sec.SessionHours) * time.Hour
	tok, err := s.store.PromoteSession(r.Context(), x, life)
	if err != nil {
		s.serverError(w, r, err)
		return false
	}
	s.setSessionCookie(w, r, tok, life)
	_ = s.store.MarkLogin(r.Context(), u.ID)
	s.guard.success(clientIP(r), panelOf(r), u.Username)
	s.auditAs(r, u.Username, "login", "user:"+u.Username, "signed in (%s)", how)
	return true
}

// maxSessionCodes is how many codes one password-verified sign-in may try
// before it ends (D8).
const maxSessionCodes = 5

// twoFAData: Keys tells the page to offer the user's security keys that
// work on this address.
type twoFAData struct {
	Next string
	Keys bool
}

func (s *Server) handleLogin2FA(w http.ResponseWriter, r *http.Request) {
	x, u := s.mfaUser(r)
	if u == nil {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	if !u.TOTPEnabled {
		http.Redirect(w, r, "/login/enroll", http.StatusSeeOther)
		return
	}
	d := &twoFAData{Next: safeNext(r.FormValue("next"))}
	if keys, _, _, err := s.keysHere(r, u); err == nil {
		d.Keys = len(keys) > 0
	}
	p := &Page{Title: "Two-factor sign-in", Data: d, Lang: s.lang(r, u)}
	if r.Method == http.MethodGet {
		s.render(w, r, http.StatusOK, "login2fa", p)
		return
	}
	ip := clientIP(r)
	if until := s.guard.blocked(r.Context(), ip); !until.IsZero() || s.guard.userThrottled(r.Context(), ip, panelOf(r), u.Username) {
		_ = s.store.DeleteSession(r.Context(), x.Hash)
		s.clearSessionCookie(w, r)
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	// D8: every code tried on this sign-in counts before it is checked
	// (parallel requests too); after maxSessionCodes wrong ones the
	// sign-in ends and the password is needed again
	endSignIn := func() {
		_ = s.store.DeleteSession(r.Context(), x.Hash)
		s.clearSessionCookie(w, r)
		s.redirectErr(w, r, "/login", errStepUpBlocked.Error())
	}
	tried, err := s.store.CountSessionCode(r.Context(), x.Hash)
	if errors.Is(err, store.ErrNotFound) || tried > maxSessionCodes {
		endSignIn()
		return
	} else if err != nil {
		s.serverError(w, r, err)
		return
	}
	// the user's codes count from every address, the never-blocked ones too
	done, allowed := s.guard.beginCode(r.Context(), ip, panelOf(r), u.Username)
	defer done()
	if !allowed {
		endSignIn()
		return
	}
	code := strings.TrimSpace(r.FormValue("code"))
	ok, how := false, "authenticator code"
	slip := false
	if len(strings.ReplaceAll(code, " ", "")) == 6 {
		// M1: every authenticator app of the user, one check after the other
		app, good, err := s.store.VerifyTOTP(r.Context(), u.ID, code, s.now())
		if err != nil {
			s.serverError(w, r, err)
			return
		}
		ok = good
		if ok {
			how = "authenticator code (" + app + ")"
		} else {
			// the same code sent twice is a slip, not a guess
			slip = s.store.TOTPCodeUsed(r.Context(), u.ID, code, s.now())
		}
	} else if code != "" {
		ok, _ = s.store.UseRecoveryCode(r.Context(), u.ID, code)
		how = "recovery code"
	}
	if !ok {
		if !slip {
			s.guard.failCode(r.Context(), ip, panelOf(r), u.Username, "second factor")
		}
		s.auditAs(r, u.Username, "login.failed", "user:"+u.Username, "wrong second-factor code")
		if tried >= maxSessionCodes {
			s.auditAs(r, u.Username, "login.failed", "user:"+u.Username, "sign-in ended after %d wrong second-factor codes", tried)
			endSignIn()
			return
		}
		p.Error = p.T("The code is wrong or was already used.")
		s.render(w, r, http.StatusUnauthorized, "login2fa", p)
		return
	}
	// the factor existed before this sign-in: only now may the sign-in
	// providers claim amr "otp" for the session
	x.MFAPassed = true
	if s.finishLogin(w, r, x, u, how) {
		http.Redirect(w, r, d.Next, http.StatusSeeOther)
	}
}

type enrollData struct {
	Secret string
	QR     *auth.QR
	Codes  []string
	Next   string
}

// handleEnroll sets up the mandatory authenticator app.
func (s *Server) handleEnroll(w http.ResponseWriter, r *http.Request) {
	x, u := s.mfaUser(r)
	if u == nil {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	if u.TOTPEnabled {
		http.Redirect(w, r, "/login/2fa", http.StatusSeeOther)
		return
	}
	d := &enrollData{Next: safeNext(r.FormValue("next"))}
	p := &Page{Title: "Set up two-factor sign-in", Data: d, Lang: s.lang(r, u)}
	show := func(status int) {
		tf, err := s.store.GetTwoFactor(r.Context(), u.ID)
		if err != nil {
			s.serverError(w, r, err)
			return
		}
		if tf.Secret == "" {
			tf.Secret = auth.NewTOTPSecret()
			if err := s.store.SetPendingTOTP(r.Context(), u.ID, tf.Secret); err != nil {
				s.serverError(w, r, err)
				return
			}
		}
		d.Secret = tf.Secret
		d.QR, _ = auth.QRFor(auth.TOTPURI(tf.Secret, u.Username))
		s.render(w, r, status, "enroll", p)
	}
	if r.Method == http.MethodGet {
		show(http.StatusOK)
		return
	}
	tf, err := s.store.GetTwoFactor(r.Context(), u.ID)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	step, ok := auth.TOTPVerify(tf.Secret, r.FormValue("code"), s.now(), 0)
	if tf.Secret == "" || !ok {
		s.guard.fail(r.Context(), clientIP(r), panelOf(r), u.Username, "second factor setup")
		p.Error = p.T("The code is wrong. Check that the time of your phone is correct and try again.")
		show(http.StatusBadRequest)
		return
	}
	plain, hashed := auth.NewRecoveryCodes()
	if err := s.store.EnableTOTP(r.Context(), u.ID, step, hashed); err != nil {
		s.serverError(w, r, err)
		return
	}
	s.auditAs(r, u.Username, "2fa.enable", "user:"+u.Username, "authenticator app set up")
	// a new authenticator proves only the password, so the session is not
	// marked as having passed a second factor (D2), and every other
	// session of the user ends: from now on they need the code
	if n, err := s.store.EndOtherSessions(r.Context(), u.ID, x.Hash); err != nil {
		s.serverError(w, r, err)
		return
	} else if n > 0 {
		s.auditAs(r, u.Username, "account.signout", "user:"+u.Username, "signed out %d other sessions (authenticator app set up)", n)
	}
	if !s.finishLogin(w, r, x, u, "new authenticator") {
		return
	}
	d.Codes = plain
	p.User = nil // the page is shown in the guest layout
	s.render(w, r, http.StatusOK, "recoverycodes", p)
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if x := sessionFrom(r); x != nil {
		_ = s.store.DeleteSession(r.Context(), x.Hash)
		if u := userFrom(r); u != nil {
			s.audit(r, "logout", "user:"+u.Username, "signed out")
		}
	}
	s.clearSessionCookie(w, r)
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

func (s *Server) handleLang(w http.ResponseWriter, r *http.Request) {
	l := r.FormValue("lang")
	if !validLang(l) {
		http.Error(w, "unknown language", http.StatusBadRequest)
		return
	}
	// #nosec G124 -- Secure whenever the request came over TLS; plain HTTP is only the loopback dev listener
	http.SetCookie(w, &http.Cookie{Name: "lang", Value: l, Path: "/", MaxAge: 365 * 86400, Secure: r.TLS != nil, SameSite: http.SameSiteLaxMode, HttpOnly: true})
	if u := userFrom(r); u != nil {
		_ = s.store.SetLang(r.Context(), u.ID, l)
	}
	back := "/"
	if ref, err := urlPath(r.Referer()); err == nil {
		back = safeNext(ref)
	}
	http.Redirect(w, r, back, http.StatusSeeOther)
}

// ---- brute-force protection

// loginGuard counts failed sign-ins per address and per username in
// memory. An address that reaches the limit is blocked in the database
// (so a restart does not release it), each repeated block within a day
// twice as long. IPv6 addresses count per /64 (one customer line gets a
// whole /64, so single addresses cost an attacker nothing) and are
// blocked as that /64. A username that fails too often from many
// addresses is only throttled for the window, so a guesser cannot lock an
// administrator out for long; the two panels count their users apart. The
// server itself (loopback) and the never-blocked addresses are neither
// blocked nor throttled: the server's own console must always work.
//
// Attempts that are being checked count too (begin/end): requests sent
// all at once cannot all pass the check before the first failure is
// written down.
type loginGuard struct {
	store *store.Store
	now   func() time.Time
	cfg   func(ctx context.Context) SecuritySettings

	mu    sync.Mutex
	ips   map[string][]time.Time
	users map[string][]time.Time
	// attempts being checked right now, per address key and user key
	ipsBusy   map[string]int
	usersBusy map[string]int
	// codes: wrong second-factor codes per user key, counted from every
	// address, the never-blocked ones too (D8), and those being checked
	codes     map[string][]time.Time
	codesBusy map[string]int
	// swept: when the maps were last cleared of old entries
	swept time.Time
}

const maxBlock = 7 * 24 * time.Hour

func newLoginGuard(st *store.Store, now func() time.Time) *loginGuard {
	return &loginGuard{store: st, now: now, ips: map[string][]time.Time{}, users: map[string][]time.Time{},
		ipsBusy: map[string]int{}, usersBusy: map[string]int{}, codes: map[string][]time.Time{}, codesBusy: map[string]int{}}
}

func (g *loginGuard) settings(ctx context.Context) SecuritySettings {
	if g.cfg != nil {
		return g.cfg(ctx)
	}
	x := DefaultSecurity
	if err := g.store.GetSetting(ctx, settingSecurity, &x); err != nil || x.Validate() != nil {
		return DefaultSecurity
	}
	return x
}

// guardKey is what the guard counts and blocks: an IPv4 address itself,
// an IPv6 address as its /64.
func guardKey(ip string) string {
	a, ok := netacl.AddrOf(ip)
	if !ok {
		return ip
	}
	if a.Is6() && !a.Is4In6() {
		if p, err := a.Prefix(64); err == nil {
			return p.String()
		}
	}
	return a.String()
}

// userKey: the same name in the admin and in the customer panel is two
// users (a customer "admin" must not throttle the administrator "admin").
func userKey(panel, username string) string {
	return panel + "\x00" + strings.ToLower(username)
}

func prune(list []time.Time, since time.Time) []time.Time {
	out := list[:0]
	for _, t := range list {
		if t.After(since) {
			out = append(out, t)
		}
	}
	return out
}

func (g *loginGuard) blocked(ctx context.Context, ip string) time.Time {
	if g.exempt(ctx, ip) {
		return time.Time{}
	}
	k := guardKey(ip)
	until, err := g.store.BlockedUntil(ctx, k)
	if err != nil {
		return time.Time{}
	}
	if until.IsZero() && k != ip {
		// a block of the single address (made before 0.15)
		if t, err := g.store.BlockedUntil(ctx, ip); err == nil {
			until = t
		}
	}
	return until
}

// userThrottled: the user failed too often in the window (from addresses
// that are not exempt).
func (g *loginGuard) userThrottled(ctx context.Context, ip, panel, username string) bool {
	if username == "" || g.exempt(ctx, ip) {
		return false
	}
	cfg := g.settings(ctx)
	g.mu.Lock()
	defer g.mu.Unlock()
	k := userKey(panel, username)
	g.users[k] = prune(g.users[k], g.now().Add(-time.Duration(cfg.WindowMinutes)*time.Minute))
	return len(g.users[k]) >= 4*cfg.MaxAttempts
}

// begin counts an attempt that is about to be checked; ok is false when
// the address or the user has no attempts left in the window (failures
// plus attempts still being checked). done ends the attempt (call it
// after fail or success; also when ok is false, it does nothing then).
func (g *loginGuard) begin(ctx context.Context, ip, panel, username string) (done func(), ok bool) {
	if g.exempt(ctx, ip) {
		return func() {}, true
	}
	cfg := g.settings(ctx)
	since := g.now().Add(-time.Duration(cfg.WindowMinutes) * time.Minute)
	ik, uk := guardKey(ip), ""
	if username != "" {
		uk = userKey(panel, username)
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.ips[ik] = prune(g.ips[ik], since)
	if len(g.ips[ik])+g.ipsBusy[ik] >= cfg.MaxAttempts {
		return func() {}, false
	}
	if uk != "" {
		g.users[uk] = prune(g.users[uk], since)
		if len(g.users[uk])+g.usersBusy[uk] >= 4*cfg.MaxAttempts {
			return func() {}, false
		}
		g.usersBusy[uk]++
	}
	g.ipsBusy[ik]++
	var once sync.Once
	return func() {
		once.Do(func() {
			g.mu.Lock()
			defer g.mu.Unlock()
			countDown(g.ipsBusy, ik)
			if uk != "" {
				countDown(g.usersBusy, uk)
			}
		})
	}, true
}

// codeLimit is how many wrong second-factor codes a user may send in the
// window, from all addresses together.
func codeLimit(cfg SecuritySettings) int { return 2 * cfg.MaxAttempts }

// beginCode counts a second-factor code that is about to be checked (the
// code page of a sign-in and every confirmation with a code). Besides
// begin's address and user limits, it counts the user's codes from every
// address, also from the never-blocked ones and the server itself: a code
// has only a million values, and the password alone must not allow
// unlimited guesses (D8). Codes still being checked count, so a burst
// cannot pass the limit. ok false: no attempts left.
func (g *loginGuard) beginCode(ctx context.Context, ip, panel, username string) (done func(), ok bool) {
	end, ok := g.begin(ctx, ip, panel, username)
	if !ok {
		return end, false
	}
	cfg := g.settings(ctx)
	since := g.now().Add(-time.Duration(cfg.WindowMinutes) * time.Minute)
	uk := userKey(panel, username)
	g.mu.Lock()
	g.codes[uk] = prune(g.codes[uk], since)
	if len(g.codes[uk])+g.codesBusy[uk] >= codeLimit(cfg) {
		g.mu.Unlock()
		end()
		return func() {}, false
	}
	g.codesBusy[uk]++
	g.mu.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			end()
			g.mu.Lock()
			defer g.mu.Unlock()
			countDown(g.codesBusy, uk)
		})
	}, true
}

// failCode records a wrong second-factor code: as a failed sign-in (fail)
// and in the user's code count, whatever the address.
func (g *loginGuard) failCode(ctx context.Context, ip, panel, username, reason string) {
	g.fail(ctx, ip, panel, username, reason)
	cfg := g.settings(ctx)
	since := g.now().Add(-time.Duration(cfg.WindowMinutes) * time.Minute)
	uk := userKey(panel, username)
	g.mu.Lock()
	defer g.mu.Unlock()
	g.codes[uk] = append(prune(g.codes[uk], since), g.now())
}

func countDown(m map[string]int, k string) {
	if m[k] <= 1 {
		delete(m, k)
	} else {
		m[k]--
	}
}

func (g *loginGuard) fail(ctx context.Context, ip, panel, username, reason string) {
	cfg := g.settings(ctx)
	exempt := g.exempt(ctx, ip)
	since := g.now().Add(-time.Duration(cfg.WindowMinutes) * time.Minute)
	k := guardKey(ip)
	g.mu.Lock()
	g.sweep(since)
	if username != "" && !exempt {
		uk := userKey(panel, username)
		g.users[uk] = append(prune(g.users[uk], since), g.now())
	}
	var block bool
	if !exempt {
		g.ips[k] = append(prune(g.ips[k], since), g.now())
		if len(g.ips[k]) >= cfg.MaxAttempts {
			block = true
			delete(g.ips, k)
		}
	}
	g.mu.Unlock()
	if block {
		d := func(strikes int) time.Duration {
			b := time.Duration(cfg.BlockMinutes) * time.Minute
			for i := 1; i < strikes && b < maxBlock; i++ {
				b *= 2
			}
			return min(b, maxBlock)
		}
		_, _ = g.store.BlockIP(ctx, k, d, reason)
		_ = g.store.Audit(ctx, "-", ip, "login.blocked", "ip:"+k, "address blocked after failed sign-ins ("+reason+")")
	}
}

// sweep drops the failures older than since, at most once a minute (call
// with g.mu held): otherwise names and addresses tried only once stay in
// memory for good, and a spray of made-up user names makes the maps grow
// without end.
func (g *loginGuard) sweep(since time.Time) {
	now := g.now()
	if now.Sub(g.swept) < time.Minute {
		return
	}
	g.swept = now
	for _, m := range []map[string][]time.Time{g.ips, g.users, g.codes} {
		for k, l := range m {
			if l = prune(l, since); len(l) == 0 {
				delete(m, k)
			} else {
				m[k] = l
			}
		}
	}
}

// success clears the failures of the user who just signed in or confirmed
// (D9: not those of the address: one sign-in of one's own account between
// guesses at other accounts must not reset the address's count).
func (g *loginGuard) success(ip, panel, username string) {
	if username == "" {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	delete(g.users, userKey(panel, username))
	delete(g.codes, userKey(panel, username))
}

// clearIP forgets the failures of an address that proved itself another
// way (the addresses of a freshly paired EmailZit).
func (g *loginGuard) clearIP(ip string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	delete(g.ips, guardKey(ip))
}

// urlPath returns the path and query of a same-site URL (the Referer).
func urlPath(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return "", err
	}
	if u.RawQuery != "" {
		return u.Path + "?" + u.RawQuery, nil
	}
	return u.Path, nil
}

// busyRetry is the Retry-After of a sign-in refused because all password
// hashing slots were taken (auth.ErrBusy).
const busyRetry = "5"

// busy sets the headers of a 503 answer to a sign-in that found no free
// hashing slot; the caller writes the status and the page.
func (s *Server) busy(w http.ResponseWriter) {
	w.Header().Set("Retry-After", busyRetry)
	w.Header().Set("Cache-Control", "no-store")
}
