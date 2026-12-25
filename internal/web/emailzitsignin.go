package web

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/max-zit/hostzit/internal/auth"
	"github.com/max-zit/hostzit/internal/store"
)

// "Sign in with HostZit" for EmailZit customers (HostZit 0.15, plan S1).
//
// A customer on EmailZit's sign-in page presses the button of a paired
// HostZit, signs in to this customer panel (or already is), and comes back
// signed in to their EmailZit customer panel. The pull direction of the
// one-click switch (handleEmailZitOpen), with the same partner: the paired
// EmailZit link. Nothing new is exchanged at pairing time:
//
//   - the client is the link: client_id = the link's id, and the client
//     authenticates at the token call with the hzt_ token the pairing gave
//     it (API, admin port, address-bound like every call of the link);
//   - the redirect address is derived from the link's URL (the EmailZit
//     panel the pairing code named) plus a fixed path, never taken from a
//     request;
//   - EmailZit learns the client id, this panel's address and the public
//     key by asking GET /api/v1/link/emailzit/signin with that same token.
//
// So every paired link has it as soon as both sides run versions that know
// it; a link typed in by hand (no pairing token) does not, and EmailZit
// shows no button for it ("pair again").
//
// The answer of the token call is a short signed assertion (ES256, a key of
// its own, typ hostzit-signin+jwt) that names the shared customer UUID and
// the link. It is not an OpenID Connect ID token, and the old OIDC provider
// (oidcprovider.go, client "emailzit") is not involved: a different key, a
// different type and a different audience, so neither can be replayed as
// the other.

const (
	settingSigninKey = "emailzit_signin_key" // sealed PEM of the signing key
	// signinCallbackPath is the path of EmailZit's customer callback; the
	// redirect address of a link is the link's URL with this path.
	signinCallbackPath = "/login/hostzit/callback"
	// signinTyp is the "typ" header of an assertion.
	signinTyp          = "hostzit-signin+jwt"
	signinCodeTTL      = time.Minute
	signinAssertionTTL = time.Minute
	// tokenSigninCode counts the failures of REAL codes (a known code of the
	// link with a wrong PKCE verifier or redirect address) per link and
	// customer (tokenLimiter), never per address and never toward the
	// sign-in block. Unknown codes are not counted at all: see
	// apiSigninToken.
	tokenSigninCode = "signin code"
)

// signinUnknown counts the unknown codes a link sends, so the log gets at
// most one line a minute per link (with the count since the last line).
type signinUnknown struct {
	mu   sync.Mutex
	seen map[string]*signinUnknownCount // link id → count
}

type signinUnknownCount struct {
	n      int
	logged time.Time
}

var signinUnknownCodes = &signinUnknown{seen: map[string]*signinUnknownCount{}}

// note counts one unknown code of a link and returns how many there were
// since the last log line when a line is due now (0 = not yet).
func (u *signinUnknown) note(link string, now time.Time) int {
	u.mu.Lock()
	defer u.mu.Unlock()
	c := u.seen[link]
	if c == nil {
		c = &signinUnknownCount{}
		u.seen[link] = c
	}
	c.n++
	if now.Sub(c.logged) < time.Minute {
		return 0
	}
	n := c.n
	c.n, c.logged = 0, now
	return n
}

// signinGrant is what a code stands for until EmailZit exchanges it.
type signinGrant struct {
	link, redirect, challenge, nonce string
	customer                         string // UUID
	amr                              []string
	actingAdmin, lang                string
	authTime, expires                time.Time
}

type signinCodeStore struct {
	mu sync.Mutex
	m  map[string]*signinGrant // hashed code → grant
}

var signinCodes = &signinCodeStore{m: map[string]*signinGrant{}}

func (c *signinCodeStore) put(code string, g *signinGrant) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now()
	for k, v := range c.m {
		if now.After(v.expires) {
			delete(c.m, k)
		}
	}
	c.m[hashTok(code)] = g
}

// take returns the grant of a code once: a second use finds nothing.
func (c *signinCodeStore) take(code string) *signinGrant {
	c.mu.Lock()
	defer c.mu.Unlock()
	k := hashTok(code)
	g := c.m[k]
	delete(c.m, k)
	if g == nil || time.Now().After(g.expires) {
		return nil
	}
	return g
}

func init() {
	customerExtra = append(customerExtra, func(s *Server, mux *http.ServeMux, c func(string, http.HandlerFunc)) {
		// not wrapped by c: a visitor without a session first gets the
		// re-open page (strict cookie), and only then the sign-in
		mux.HandleFunc("GET /signin/emailzit", s.handleSigninAuthorize)
	})
	apiExtra = append(apiExtra, func(s *Server, need func(scope, pattern string, h http.HandlerFunc)) {
		need("dns:mail", "GET /api/v1/link/emailzit/signin", s.apiSigninInfo)
		need("dns:mail", "POST /api/v1/link/emailzit/signin/token", s.apiSigninToken)
	})
}

// signinRedirect is the one redirect address of a link.
func signinRedirect(l EmailZitLink) string {
	return normEmailZitURL(l.URL) + signinCallbackPath
}

// signinUsable: only a link made with a pairing code, that still holds its
// own hzt_ token and an https address, is a client.
func signinUsable(l EmailZitLink) bool {
	u, err := url.Parse(l.URL)
	return l.Paired && l.DNSTokenID != 0 && err == nil && u.Scheme == "https" && u.Host != "" && u.User == nil
}

// signinLink is the usable link with this id.
func (s *Server) signinLink(ctx context.Context, id string) (EmailZitLink, bool) {
	l, ok := s.emailzitLinkByID(ctx, id)
	return l, ok && signinUsable(l)
}

// signinLinkOfToken is the usable link of the request's hzt_ token.
func (s *Server) signinLinkOfToken(r *http.Request) (EmailZitLink, bool) {
	t := apiToken(r)
	if t == nil {
		return EmailZitLink{}, false
	}
	l, ok := s.linkOfToken(r.Context(), t.ID)
	return l, ok && signinUsable(l)
}

// signinServes reports whether a link may sign this customer in: the
// customer is in the link's scope and, for a link that serves all
// customers, its mail is on that link (asked now when nobody knows yet). An
// EmailZit never gets an assertion about a customer it does not serve.
func (s *Server) signinServes(ctx context.Context, l EmailZitLink, c *store.Customer) bool {
	all := s.emailzitLinks(ctx)
	if !inScope(l, c.UUID, all) {
		return false
	}
	if l.Scope == "assigned" {
		return true // the administrator assigned the customer to it
	}
	cur := s.customerLinkMap(ctx)[c.UUID]
	if cur == "" {
		nl, ok := s.resolveCustomer(ctx, c)
		if !ok {
			return false
		}
		s.background(ctx, func(bg context.Context) { s.customerMailChanged(bg, c) })
		cur = nl.ID
	}
	return cur == l.ID
}

var signinKeyMu sync.Mutex

// signinKey is the key of the assertions, made once and stored sealed (not
// the key of the OIDC provider).
func (s *Server) signinKey(ctx context.Context) (*jose.JSONWebKey, error) {
	signinKeyMu.Lock()
	defer signinKeyMu.Unlock()
	k, kid, err := s.ecKey(ctx, settingSigninKey, "emailzit.signin.key")
	if err != nil {
		return nil, err
	}
	return &jose.JSONWebKey{Key: k, KeyID: kid, Algorithm: string(jose.ES256), Use: "sig"}, nil
}

// handleSigninAuthorize is the authorization address EmailZit sends the
// customer's browser to:
//
//	GET /signin/emailzit?response_type=code&client_id=<link id>
//	    &redirect_uri=<link URL>/login/hostzit/callback&state=…&nonce=…
//	    &code_challenge=…&code_challenge_method=S256
//
// An unknown client or a redirect address that is not exactly the link's
// is a plain error page: nothing is ever sent to an address of a request.
func (s *Server) handleSigninAuthorize(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	l, ok := s.signinLink(r.Context(), q.Get("client_id"))
	if !ok || q.Get("redirect_uri") != signinRedirect(l) || len(r.URL.RawQuery) > 2048 {
		http.Error(w, "unknown client or redirect address", http.StatusBadRequest)
		return
	}
	redirect := signinRedirect(l)
	back := func(v url.Values) {
		if st := q.Get("state"); st != "" {
			v.Set("state", st)
		}
		http.Redirect(w, r, redirect+"?"+v.Encode(), http.StatusSeeOther)
	}
	switch {
	case q.Get("response_type") != "code":
		back(url.Values{"error": {"unsupported_response_type"}})
		return
	case q.Get("code_challenge_method") != "S256" || len(q.Get("code_challenge")) < 43 || len(q.Get("code_challenge")) > 128:
		back(url.Values{"error": {"invalid_request"}, "error_description": {"PKCE with S256 is required"}})
		return
	case len(q.Get("state")) < 16 || len(q.Get("nonce")) < 16 || len(q.Get("state")) > 256 || len(q.Get("nonce")) > 256:
		back(url.Values{"error": {"invalid_request"}, "error_description": {"state and nonce are required"}})
		return
	case q.Has("b") && q.Get("b") != "1":
		back(url.Values{"error": {"invalid_request"}})
		return
	}
	// EmailZit's button is a link from another site: the strict session
	// cookie is not sent. Without a session, the fixed page of this panel
	// opens the same address again with b=1 (from this site, so with the
	// cookie); with b=1 and still no session, the sign-in follows and comes
	// back here.
	if userFrom(r) == nil && !q.Has("b") {
		lang := s.lang(r, nil)
		s.bouncePage(w, lang, "/signin/emailzit?"+r.URL.RawQuery+"&b=1", translate(lang, "Opening the sign-in …"))
		return
	}
	s.requireUser(s.requireCustomer(func(w http.ResponseWriter, r *http.Request) {
		s.signinGrant(w, r, l, back)
	})).ServeHTTP(w, r)
}

// sessionAMR is the amr claim (RFC 8176) for a customer session: "pwd",
// and "otp" only when this sign-in passed a second factor that existed
// before it (MFAPassed). Having an authenticator now proves nothing: a
// password-only session may just have set one up, and a client such as
// EmailZit skips its own code for "otp". "Log in as" and one-time links
// claim nothing: the customer gave neither password nor code.
func sessionAMR(x *store.Session) []string {
	switch {
	case x == nil || x.ActingAdmin != "" || x.SSO:
		return []string{}
	case x.MFAPassed:
		return []string{"pwd", "otp"}
	}
	return []string{"pwd"}
}

// signinGrant gives a signed-in customer the code, or tells EmailZit why not.
func (s *Server) signinGrant(w http.ResponseWriter, r *http.Request, l EmailZitLink, back func(url.Values)) {
	ctx := r.Context()
	u := userFrom(r)
	c, err := s.store.CustomerByID(ctx, *u.CustomerID)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if c.Status != store.StatusActive {
		s.audit(r, "emailzit.signin.refused", "customer:"+c.Username, "sign-in to EmailZit %s refused: the customer is %s", l.Name(), c.Status)
		back(url.Values{"error": {"access_denied"}, "error_description": {"customer_inactive"}})
		return
	}
	if !s.signinServes(ctx, l, c) {
		s.audit(r, "emailzit.signin.refused", "customer:"+c.Username, "sign-in to EmailZit %s refused: that EmailZit does not serve the customer", l.Name())
		back(url.Values{"error": {"access_denied"}, "error_description": {"not_served"}})
		return
	}
	amr := sessionAMR(sessionFrom(r))
	authTime := time.Now()
	g := &signinGrant{link: l.ID, redirect: signinRedirect(l), challenge: r.URL.Query().Get("code_challenge"), nonce: r.URL.Query().Get("nonce"),
		customer: c.UUID, lang: s.lang(r, u)}
	if x := sessionFrom(r); x != nil {
		if !x.CreatedAt.IsZero() {
			authTime = x.CreatedAt
		}
		g.actingAdmin = x.ActingAdmin
	}
	g.amr, g.authTime, g.expires = amr, authTime, time.Now().Add(signinCodeTTL)
	code := auth.RandomToken(32)
	signinCodes.put(code, g)
	by := ""
	if g.actingAdmin != "" {
		by = " (administrator " + g.actingAdmin + " working in the panel)"
	}
	s.audit(r, "emailzit.signin", "customer:"+c.Username, "signed in to EmailZit %s with HostZit%s", l.Name(), by)
	back(url.Values{"code": {code}})
}

// signinInfo is what EmailZit needs to offer the button for a link.
type signinInfo struct {
	V             int                `json:"v"`
	ClientID      string             `json:"client_id"`
	Issuer        string             `json:"issuer"`
	Authorization string             `json:"authorization_endpoint"`
	RedirectURI   string             `json:"redirect_uri"`
	Typ           string             `json:"assertion_typ"`
	JWKS          jose.JSONWebKeySet `json:"jwks"`
	CodeTTL       int                `json:"code_ttl"`
}

// apiSigninInfo: GET /api/v1/link/emailzit/signin with the link's hzt_
// token. 404 for any other token (made by hand, or a link without a
// pairing): EmailZit then shows no button.
func (s *Server) apiSigninInfo(w http.ResponseWriter, r *http.Request) {
	l, ok := s.signinLinkOfToken(r)
	if !ok {
		apiError(w, http.StatusNotFound, "not_found", "this token belongs to no paired EmailZit link")
		return
	}
	k, err := s.signinKey(r.Context())
	if err != nil {
		apiError(w, http.StatusInternalServerError, "internal", "internal error")
		return
	}
	iss := s.issuer(r.Context(), r)
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, signinInfo{V: 1, ClientID: l.ID, Issuer: iss, Authorization: iss + "/signin/emailzit", RedirectURI: signinRedirect(l),
		Typ: signinTyp, JWKS: jose.JSONWebKeySet{Keys: []jose.JSONWebKey{k.Public()}}, CodeTTL: int(signinCodeTTL.Seconds())})
}

// apiSigninToken: POST /api/v1/link/emailzit/signin/token with the link's
// hzt_ token and {"code","code_verifier","redirect_uri"}. The answer is
// {"assertion","token_type":"hostzit-signin","expires_in":60}.
func (s *Server) apiSigninToken(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	l, ok := s.signinLinkOfToken(r)
	if !ok {
		apiError(w, http.StatusNotFound, "not_found", "this token belongs to no paired EmailZit link")
		return
	}
	var in struct {
		Code        string `json:"code"`
		Verifier    string `json:"code_verifier"`
		RedirectURI string `json:"redirect_uri"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		apiError(w, http.StatusBadRequest, "invalid", "send JSON: code, code_verifier, redirect_uri")
		return
	}
	g := signinCodes.take(in.Code)
	if g == nil || g.link != l.ID {
		// An unknown, used, expired or foreign code locks nothing. Codes
		// are 32 random bytes, so counting them protects nothing, and the
		// former lock per link let one stranger with a started sign-in on
		// EmailZit switch the sign-in off for every customer of the link
		// (review of 2026-12-24). The caller is always the EmailZit
		// server, so its address says nothing about who sent the code;
		// EmailZit limits the returns per visitor address before it calls
		// here. This side only logs.
		if n := signinUnknownCodes.note(l.ID, s.now()); n > 0 {
			s.log.Warn("Sign in with HostZit: unknown codes from an EmailZit link", "link", l.ID, "count", n)
		}
		apiError(w, http.StatusBadRequest, "invalid_grant", "the code is unknown, used, expired or not for this link")
		return
	}
	// A real code (now used up): only the customer it was given to can
	// make it fail, by crossing their own sign-ins, so failures count for
	// that customer on this link alone and never shut the link for anyone
	// else.
	key := tokenSigninCode + " " + l.ID + " " + g.customer
	if s.tokenFails.limited(key) {
		w.Header().Set("Retry-After", "60")
		apiError(w, http.StatusTooManyRequests, "rate_limited", "too many failed sign-ins of this customer, try again later")
		return
	}
	bad := func(msg string) {
		s.tokenFails.fail(key)
		s.log.Warn("Sign in with HostZit: a code failed its check", "link", l.ID, "reason", msg)
		apiError(w, http.StatusBadRequest, "invalid_grant", msg)
	}
	if in.RedirectURI != g.redirect || g.redirect != signinRedirect(l) {
		bad("the redirect address is not the link's")
		return
	}
	sum := sha256.Sum256([]byte(in.Verifier))
	if subtle.ConstantTimeCompare([]byte(base64.RawURLEncoding.EncodeToString(sum[:])), []byte(g.challenge)) != 1 {
		bad("PKCE verification failed")
		return
	}
	// the customer is looked at again: a minute is enough to be suspended
	// or moved to another EmailZit
	c, err := s.store.CustomerByRef(ctx, g.customer)
	if err != nil || c.Status != store.StatusActive {
		apiError(w, http.StatusConflict, "customer_inactive", "the customer is suspended, terminated or gone")
		return
	}
	if !s.signinServes(ctx, l, c) {
		apiError(w, http.StatusForbidden, "not_served", "this link does not serve the customer")
		return
	}
	k, err := s.signinKey(ctx)
	if err != nil {
		apiError(w, http.StatusInternalServerError, "internal", "internal error")
		return
	}
	sig, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: k}, (&jose.SignerOptions{}).WithType(signinTyp))
	if err != nil {
		apiError(w, http.StatusInternalServerError, "internal", "internal error")
		return
	}
	now := time.Now()
	std := jwt.Claims{Issuer: s.issuer(ctx, r), Subject: c.UUID, Audience: jwt.Audience{l.ID}, IssuedAt: jwt.NewNumericDate(now),
		NotBefore: jwt.NewNumericDate(now), Expiry: jwt.NewNumericDate(now.Add(signinAssertionTTL)), ID: auth.RandomToken(16)}
	extra := map[string]any{"customer_id": c.UUID, "link": l.ID, "username": c.Username, "nonce": g.nonce, "amr": g.amr,
		"auth_time": g.authTime.Unix(), "ui_locales": g.lang}
	if g.actingAdmin != "" {
		extra["acting_admin"] = g.actingAdmin
	}
	raw, err := jwt.Signed(sig).Claims(std).Claims(extra).Serialize()
	if err != nil {
		apiError(w, http.StatusInternalServerError, "internal", "internal error")
		return
	}
	s.apiAudit(r, "emailzit.signin.token", "customer:"+c.Username, "EmailZit %s received the sign-in of customer %s", l.Name(), c.Username)
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]any{"assertion": raw, "token_type": "hostzit-signin", "expires_in": int(signinAssertionTTL.Seconds())})
}

// signinOrigins are the origins of the redirect addresses of all usable
// links: the customer panel's form-action must allow them, because a
// sign-in form ends there through redirects (formActionSrc).
func (s *Server) signinOrigins(ctx context.Context) []string {
	var out []string
	for _, l := range s.emailzitLinks(ctx) {
		if signinUsable(l) {
			out = append(out, normEmailZitURL(l.URL))
		}
	}
	return out
}
