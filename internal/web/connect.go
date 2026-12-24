package web

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/max-zit/hostzit/internal/auth"
	"github.com/max-zit/hostzit/internal/store"
)

// CONNECT v1 (fullzit docs/api-requests/connect-v1.md, the only valid
// text): one click instead of copied API tokens. FullZit sends the
// administrator's browser to /connect on the admin panel; an administrator
// allows it there, the browser carries a one-time code back to FullZit, and
// FullZit's server exchanges the code together with its PKCE verifier at
// POST /api/v1/connect/token for ordinary API tokens of that administrator:
// a read token (scope read) and, when "Carry out actions" stays ticked, an
// action token (scope customers:suspend: suspend and unsuspend, nothing
// else). The customer panel has none of it.
//
// Safeguards:
//   - the request is checked strictly before the page is shown and again at
//     Allow; the checked request is kept on the server (the form carries
//     only its id), a bad one is an error page here, never a redirect;
//   - a FullZit address without a connection must be typed by the
//     administrator (host and port); it is known only after a completed
//     exchange, and the name FullZit sends is shown only for known ones;
//   - an unknown FullZit cannot be allowed from a session that the company
//     sign-in of that same FullZit made: it may not vouch for itself;
//   - the page may not be framed and its form may only end up on this
//     panel or the checked FullZit origin (form-action);
//   - Allow needs the authenticator code, or else the password;
//   - the code is random (32 bytes), stored hashed, valid 2 minutes, works
//     once and is bound to the redirect URI, the S256 challenge, the rights
//     and the approver; a second use within its 2 minutes revokes what the
//     first one made; nothing changes before the exchange;
//   - the tokens are made in one transaction under a lock on the origin;
//   - wrong codes are limited per source (IPv4 address, IPv6 /64), never
//     feed the sign-in block and write at most one audit entry per source
//     a minute; codes, verifiers and tokens are never logged.

const (
	connectPath = "/connect/callback"
	// connectFailLimit wrong exchanges a minute are allowed per source (an
	// IPv4 address or an IPv6 /64).
	connectFailLimit = 10
	// connectSources bounds the sources the exchange keeps in memory;
	// beyond it, new sources share one entry (connectOverflow).
	connectSources  = 1024
	connectOverflow = "other addresses"
	// connectNameMax is how much of the name FullZit sends is shown.
	connectNameMax = 60
	// connectPendingLife is how long an open page may be allowed.
	connectPendingLife = 15 * time.Minute
	// connectDays is the lifetime of the tokens; connectDaysSSO that when
	// the approver's session was made by the company sign-in.
	connectDays    = 365
	connectDaysSSO = 90
)

//lint:ignore ST1005 a message for the page, translated as written
var errConnectRequest = errors.New("This connection request is incomplete or not valid. Start the connection again in FullZit.")

//lint:ignore ST1005 a message for the page, translated as written
var errConnectRedirect = errors.New("The return address of this connection request is not valid: it must be an https address ending in /connect/callback, without a user name, query or fragment.")

//lint:ignore ST1005 a message for the page, translated as written
var errConnectIPv6 = errors.New("The return address of this connection request is an IPv6 address, which this page cannot answer. Open FullZit by a host name and start the connection again.")

//lint:ignore ST1005 a message for the page, translated as written
var errConnectChallenge = errors.New("This connection request has no valid code challenge.")

//lint:ignore ST1005 a message for the page, translated as written
var errConnectTyped = errors.New("Type the address of FullZit yourself; it must be the address of the FullZit you started from.")

//lint:ignore ST1005 a message for the page, translated as written
var errConnectExpired = errors.New("This page has expired. Start the connection again in FullZit.")

func init() {
	adminExtra = append(adminExtra, func(s *Server, mux *http.ServeMux, app, write, admin func(string, http.HandlerFunc)) {
		// GET checks the request first and handles the sign-in itself (the
		// strict session cookie is not sent on FullZit's cross-site link)
		mux.HandleFunc("GET /connect", s.handleConnect)
		admin("POST /connect", s.handleConnectPost)
		admin("GET /settings/connect", s.handleConnectSettings)
		admin("POST /settings/connect/{id}/end", s.handleConnectEnd)
	})
}

// connectReq is a checked connection request.
type connectReq struct {
	Name, RedirectURI, State, Challenge, Access string
	// Origin is https://host[:port] of the redirect URI (lower case, no
	// default port); Host is that without the scheme.
	Origin, Host string
	target       *url.URL
}

// Act reports whether FullZit asks for an action token too.
func (q *connectReq) Act() bool { return q.Access == "read_act" }

var (
	hostnameRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$`)
	b64urlRE   = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)
	verifierRE = regexp.MustCompile(`^[A-Za-z0-9._~-]{43,128}$`)
	// stateRE: FullZit's state goes back in the redirect URI unchanged, so
	// only unreserved URL characters (base64url and . ~) are taken
	stateRE = regexp.MustCompile(`^[A-Za-z0-9._~-]{32,200}$`)
)

// originOf checks the host and port of an https URL and returns its origin
// and host as shown (lower case, without :443). Only ASCII host names
// (punycode) and IP addresses pass: characters that are safe in a
// Content-Security-Policy header and cannot imitate another name.
func originOf(u *url.URL) (origin, host string, ok bool) {
	h := strings.ToLower(u.Hostname())
	switch a, err := netip.ParseAddr(h); {
	case err == nil && a.Zone() == "" && a.Is6():
		host = "[" + a.String() + "]"
	case err == nil && a.Zone() == "":
		host = a.String()
	case err == nil:
		return "", "", false
	case len(h) <= 253 && hostnameRE.MatchString(h):
		host = h
	default:
		return "", "", false
	}
	if p := u.Port(); p != "" {
		n, err := strconv.Atoi(p)
		if err != nil || n < 1 || n > 65535 || strconv.Itoa(n) != p {
			return "", "", false
		}
		if n != 443 {
			host += ":" + p
		}
	} else if strings.HasSuffix(u.Host, ":") {
		return "", "", false
	}
	return "https://" + host, host, true
}

func hasControl(s string) bool {
	return strings.IndexFunc(s, func(r rune) bool { return r <= 0x20 || r == 0x7f || r == '\\' }) >= 0
}

// parseRedirectURI checks FullZit's return address: https, at most 300
// characters, no user info, query or fragment, path exactly
// /connect/callback.
func parseRedirectURI(raw string) (*url.URL, string, string, error) {
	if len(raw) > 300 || !strings.HasPrefix(raw, "https://") || hasControl(raw) || strings.ContainsAny(raw, "#?") {
		return nil, "", "", errConnectRedirect
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Opaque != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" ||
		u.Path != connectPath || u.RawPath != "" {
		return nil, "", "", errConnectRedirect
	}
	origin, host, ok := originOf(u)
	if !ok {
		return nil, "", "", errConnectRedirect
	}
	if strings.HasPrefix(host, "[") {
		// a Content-Security-Policy source cannot name an IPv6 address, so
		// form-action could not let the answer reach it
		return nil, "", "", errConnectIPv6
	}
	return u, origin, host, nil
}

// normalizeOrigin turns what an administrator typed ("fullzit.example.com",
// "https://FullZit.example.com/") into an origin; ok is false for anything
// that is not a plain https origin.
func normalizeOrigin(v string) (string, bool) {
	v = strings.TrimSpace(v)
	if v == "" || len(v) > 300 || hasControl(v) {
		return "", false
	}
	if !strings.Contains(v, "://") {
		v = "https://" + v
	}
	u, err := url.Parse(v)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Opaque != "" || u.RawQuery != "" || u.Fragment != "" || strings.ContainsAny(v, "#?") || u.Path != "" && u.Path != "/" {
		return "", false
	}
	origin, _, ok := originOf(u)
	return origin, ok
}

// cleanConnectName makes the name FullZit sends safe to show: one line,
// no control or format characters, at most connectNameMax characters. It
// is text of a stranger and proves nothing.
func cleanConnectName(v string) string {
	v = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return -1
		}
		return r
	}, strings.ToValidUTF8(v, ""))
	v = strings.Join(strings.Fields(v), " ")
	if utf8.RuneCountInString(v) > connectNameMax {
		v = string([]rune(v)[:connectNameMax])
	}
	return v
}

// connectParams are the parameters a request may have; each at most once.
// public_key belongs to PassZit only, so HostZit refuses it like any other
// unknown parameter. b is the marker of the re-opened page.
var connectParams = map[string]bool{"client": true, "v": true, "name": true, "redirect_uri": true, "state": true, "code_challenge": true, "access": true, "b": true}

// parseConnectReq checks the raw query of a connection request.
func parseConnectReq(rawQuery string) (*connectReq, error) {
	if len(rawQuery) > 4096 {
		return nil, errConnectRequest
	}
	v, err := url.ParseQuery(rawQuery)
	if err != nil {
		return nil, errConnectRequest
	}
	for k, x := range v {
		if !connectParams[k] || len(x) != 1 {
			return nil, errConnectRequest
		}
	}
	q := &connectReq{Name: cleanConnectName(v.Get("name")), RedirectURI: v.Get("redirect_uri"), State: v.Get("state"), Challenge: v.Get("code_challenge"), Access: v.Get("access")}
	if v.Get("client") != "fullzit" || v.Get("v") != "1" || q.Access != "read" && q.Access != "read_act" || v.Has("b") && v.Get("b") != "1" ||
		!stateRE.MatchString(q.State) {
		return nil, errConnectRequest
	}
	u, origin, host, err := parseRedirectURI(q.RedirectURI)
	if err != nil {
		return nil, err
	}
	q.target, q.Origin, q.Host = u, origin, host
	if len(q.Challenge) != 43 || !b64urlRE.MatchString(q.Challenge) {
		return nil, errConnectChallenge
	}
	if b, err := base64.RawURLEncoding.DecodeString(q.Challenge); err != nil || len(b) != sha256.Size {
		return nil, errConnectChallenge
	}
	return q, nil
}

// back is the redirect URI with the answer (code and state, or the error).
func (q *connectReq) back(v url.Values) string {
	u := *q.target
	u.RawQuery = v.Encode()
	return u.String()
}

// pkceOK checks a code verifier against the S256 challenge.
func pkceOK(verifier, challenge string) bool {
	if !verifierRE.MatchString(verifier) {
		return false
	}
	sum := sha256.Sum256([]byte(verifier))
	return subtle.ConstantTimeCompare([]byte(base64.RawURLEncoding.EncodeToString(sum[:])), []byte(challenge)) == 1
}

// ---- checked requests of open pages (kept here, not in the form)

type pendingConnect struct {
	raw    string // the checked raw query (checked again at Allow)
	userID int64
	until  time.Time
}

// connectPending maps the id in the form to the checked request, in
// memory: a restart only makes the administrator start again in FullZit.
type connectPending struct {
	mu sync.Mutex
	m  map[string]pendingConnect
}

func (p *connectPending) put(raw string, userID int64, now time.Time) string {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.m == nil {
		p.m = map[string]pendingConnect{}
	}
	for k, x := range p.m {
		if now.After(x.until) {
			delete(p.m, k)
		}
	}
	if len(p.m) >= 1000 { // pages opened and left: the oldest go
		var oldest string
		for k, x := range p.m {
			if oldest == "" || x.until.Before(p.m[oldest].until) {
				oldest = k
			}
		}
		delete(p.m, oldest)
	}
	id := auth.RandomToken(18)
	p.m[id] = pendingConnect{raw: raw, userID: userID, until: now.Add(connectPendingLife)}
	return id
}

// get returns the request of the page id opened by userID; take also
// removes it (Allow or Cancel done).
func (p *connectPending) get(id string, userID int64, now time.Time, take bool) (string, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	x, ok := p.m[id]
	if !ok || x.userID != userID || now.After(x.until) {
		return "", false
	}
	if take {
		delete(p.m, id)
	}
	return x.raw, true
}

// ---- known FullZit addresses: those with a connection

func (s *Server) connectLink(ctx context.Context, origin string) *store.ConnectLink {
	l, err := s.store.ConnectLinkByOrigin(ctx, origin)
	if err != nil || l.ReadTokenID == nil && l.ActionTokenID == nil {
		return nil
	}
	return l
}

// ---- the page

// connectData is the page.
type connectData struct {
	Req       *connectReq
	ID        string             // of the checked request kept on the server
	Known     bool               // the FullZit address has a connection: no typing
	Current   *store.ConnectLink // the connection now (renewal)
	Typed     string             // what the administrator typed
	Actions   bool
	Days      int
	Cancelled bool
	// SelfSSO: the address is unknown and the administrator's session was
	// made by the company sign-in of the FullZit that asks; FullZit may not
	// vouch for itself, so the page has no Allow form.
	SelfSSO bool
}

// connectCSP is the policy of the connection page: like every page, but
// its form may also end up on the checked FullZit origin (Chrome applies
// form-action to the redirect after the form) and nothing else.
func connectCSP(w http.ResponseWriter, origin string) {
	fa := "'self'"
	if origin != "" {
		fa += " " + origin
	}
	w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; font-src 'self'; form-action "+fa+"; frame-ancestors 'none'; base-uri 'none'")
}

func (s *Server) showConnect(w http.ResponseWriter, r *http.Request, status int, d *connectData, err error) {
	origin := ""
	if d.Req != nil {
		origin = d.Req.Origin
	}
	connectCSP(w, origin)
	p := &Page{Title: "Connect FullZit", Nav: "settings", Data: d}
	if err != nil {
		p.Error = translate(s.lang(r, userFrom(r)), err.Error())
	}
	s.render(w, r, status, "connect", p)
}

// connectLifetime is the lifetime of the tokens an administrator approves:
// 365 days, 90 when the approver's current session was made by the
// company sign-in (an SSO account: the provider may disable it without
// HostZit knowing).
func connectLifetime(r *http.Request) int {
	if x := sessionFrom(r); x != nil && x.Company {
		return connectDaysSSO
	}
	return connectDays
}

// connectSelfSSO reports whether the current session of the approver was
// made by the company sign-in (OIDC, with or without the second factor
// that followed it) of the FullZit at origin: the origin of the configured
// issuer equals the origin of the redirect URI (host and port). The
// session does not keep the issuer, so the current setting is compared; a
// company sign-in session while no issuer can be read any more (the
// setting was removed) counts as such too, since it cannot be shown to
// come from another provider.
func (s *Server) connectSelfSSO(r *http.Request, origin string) bool {
	x := sessionFrom(r)
	if x == nil || !x.Company {
		return false
	}
	iss, err := url.Parse(strings.TrimSpace(s.oidcSettings(r.Context()).Issuer))
	if err != nil || iss.Host == "" {
		return true
	}
	if !strings.EqualFold(iss.Scheme, "https") {
		return false // an http issuer is never the https origin of FullZit
	}
	o, _, ok := originOf(iss)
	return !ok || o == origin
}

// handleConnect shows the page. The request is checked first: a bad one
// is an error page for everybody. FullZit's link is a cross-site
// navigation, on which the browser does not send the strict session
// cookie: a visitor without a session first gets a fixed page of this
// panel that opens the same address again with the marker b=1 (now from
// this site, cookie sent); with the marker and still no session, the
// sign-in follows.
func (s *Server) handleConnect(w http.ResponseWriter, r *http.Request) {
	q, err := parseConnectReq(r.URL.RawQuery)
	if err != nil {
		s.showConnect(w, r, http.StatusBadRequest, &connectData{}, err)
		return
	}
	if userFrom(r) == nil && r.URL.Query().Get("b") == "" {
		s.connectReopen(w, r)
		return
	}
	s.requireUser(s.requireAdmin(func(w http.ResponseWriter, r *http.Request) {
		u := userFrom(r)
		cur := s.connectLink(r.Context(), q.Origin)
		d := &connectData{Req: q, ID: s.connectPending.put(r.URL.RawQuery, u.ID, s.now()), Known: cur != nil, Current: cur, Actions: q.Act(), Days: connectLifetime(r)}
		d.SelfSSO = !d.Known && s.connectSelfSSO(r, q.Origin)
		known := "unknown"
		if d.Known {
			known = "known"
		}
		if d.SelfSSO {
			known += ", own company sign-in: no Allow"
		}
		s.audit(r, "connect.show", "connect:"+q.Host, "FullZit connection page of %s (%s address) shown, asks %s", q.Origin, known, q.Access)
		s.showConnect(w, r, http.StatusOK, d, nil)
	})).ServeHTTP(w, r)
}

// connectReopen answers the fixed page that opens the same address again
// with b=1 (bouncePage).
func (s *Server) connectReopen(w http.ResponseWriter, r *http.Request) {
	lang := s.lang(r, nil)
	s.bouncePage(w, lang, "/connect?"+r.URL.RawQuery+"&b=1", translate(lang, "Opening the connection page …"))
}

// handleConnectPost is Allow or Cancel. The request comes from the server
// side store and is checked again; the form adds only the choices.
func (s *Server) handleConnectPost(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	u := userFrom(r)
	id := r.PostFormValue("req")
	raw, ok := s.connectPending.get(id, u.ID, s.now(), false)
	if !ok {
		s.showConnect(w, r, http.StatusBadRequest, &connectData{}, errConnectExpired)
		return
	}
	q, err := parseConnectReq(raw)
	if err != nil {
		s.showConnect(w, r, http.StatusBadRequest, &connectData{}, err)
		return
	}
	cur := s.connectLink(ctx, q.Origin)
	d := &connectData{Req: q, ID: id, Known: cur != nil, Current: cur, Typed: strings.TrimSpace(r.PostFormValue("fullzit")),
		Actions: q.Act() && r.PostFormValue("actions") != "", Days: connectLifetime(r)}
	typedOK := false
	if !d.Known {
		o, ok := normalizeOrigin(d.Typed)
		typedOK = ok && o == q.Origin
	}
	if r.PostFormValue("do") == "cancel" {
		s.connectPending.get(id, u.ID, s.now(), true)
		s.audit(r, "connect.cancel", "connect:"+q.Host, "FullZit connection of %s cancelled", q.Origin)
		if d.Known || typedOK {
			http.Redirect(w, r, q.back(url.Values{"error": {"access_denied"}, "state": {q.State}}), http.StatusSeeOther)
			return
		}
		// an address nobody confirmed gets no answer from here
		s.showConnect(w, r, http.StatusOK, &connectData{Cancelled: true}, nil)
		return
	}
	if !d.Known && s.connectSelfSSO(r, q.Origin) {
		// the page had no Allow form; a crafted post is refused the same way
		d.SelfSSO = true
		s.audit(r, "connect.refused", "connect:"+q.Host, "FullZit connection of %s refused: the session came from the company sign-in of that FullZit", q.Origin)
		s.showConnect(w, r, http.StatusForbidden, d, nil)
		return
	}
	if !d.Known && !typedOK {
		// the form comes again with what was typed and the error; the
		// request stays open (it is taken only by Allow or Cancel)
		s.showConnect(w, r, http.StatusBadRequest, d, errConnectTyped)
		return
	}
	how, err := s.confirmConnectStepUp(r)
	if err != nil {
		s.showConnect(w, r, http.StatusUnauthorized, d, err)
		return
	}
	if _, ok := s.connectPending.get(id, u.ID, s.now(), true); !ok {
		s.showConnect(w, r, http.StatusBadRequest, &connectData{}, errConnectExpired)
		return
	}
	rights := "read"
	if d.Actions {
		rights = "read_act"
	}
	code, err := s.store.CreateConnectCode(ctx, store.ConnectCode{RedirectURI: q.RedirectURI, Origin: q.Origin, Challenge: q.Challenge, Access: rights, UserID: u.ID,
		Name: q.Name, ValidDays: d.Days})
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.audit(r, "connect.allow", "connect:"+q.Host, "FullZit connection of %s allowed: %s, %d days, confirmed by %s", q.Origin, rightsText(rights), d.Days, how)
	http.Redirect(w, r, q.back(url.Values{"code": {code}, "state": {q.State}}), http.StatusSeeOther)
}

func rightsText(access string) string {
	if access == "read_act" {
		return "read + actions (customers:suspend)"
	}
	return "read"
}

// ---- server to server

// apiConnectOffer tells FullZit that this console offers CONNECT v1.
func (s *Server) apiConnectOffer(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]int{"version": 1})
}

// apiConnectToken exchanges a code for the tokens. Every failure gets the
// same answer; wrong codes are counted per source (an IPv4 address or an
// IPv6 /64) by a limiter of their own and never toward the sign-in block
// of the address. The tokens are limited to the address of the exchange:
// HostZit takes it from the TCP connection and honours no forwarding
// headers, so behind a reverse proxy they would be limited to the proxy
// (not supported for CONNECT).
func (s *Server) apiConnectToken(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	ip := clientIP(r)
	src := connectSource(ip)
	wait, flush := s.connectGuard.wait(src)
	s.connectFlush(r, flush)
	if wait > 0 {
		w.Header().Set("Retry-After", strconv.Itoa(int(wait.Seconds())+1))
		apiError(w, http.StatusTooManyRequests, "rate_limited", "too many wrong codes from this address")
		return
	}
	origin := "-"
	refuse := func(why string) {
		hidden, write, flush := s.connectGuard.fail(src, why)
		s.connectFlush(r, flush)
		if write {
			more := ""
			if hidden > 0 {
				more = fmt.Sprintf("; %d more from %s refused before without an entry", hidden, src)
			}
			s.log.Warn("CONNECT exchange refused", "ip", ip, "why", why, "unlisted_before", hidden)
			s.auditAs(r, "FullZit connect", "connect.refused", "connect", "FullZit exchange from %s refused (%s), origin %s%s", ip, why, origin, more)
		}
		apiError(w, http.StatusBadRequest, "invalid_grant", "the code is not valid")
	}
	var in struct {
		Code         string `json:"code"`
		CodeVerifier string `json:"code_verifier"`
		RedirectURI  string `json:"redirect_uri"`
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 4<<10+1))
	if err != nil || len(body) > 4<<10 || json.Unmarshal(body, &in) != nil {
		refuse("bad request body")
		return
	}
	c, revoked, err := s.store.RedeemConnectCode(ctx, in.Code)
	switch {
	case errors.Is(err, store.ErrCodeReused):
		if len(revoked) > 0 {
			s.auditAs(r, "FullZit connect", "connect.end", "connect", "a connect code was used a second time from %s: API tokens %v revoked", ip, revoked)
		}
		refuse("code used twice")
		return
	case errors.Is(err, store.ErrNotFound):
		refuse("unknown or expired code")
		return
	case err != nil:
		s.log.Error("CONNECT exchange", "err", err)
		apiError(w, http.StatusInternalServerError, "internal", "internal error")
		return
	}
	origin = c.Origin
	q, perr := parseConnectRedirect(c.RedirectURI)
	switch {
	case perr != nil || in.RedirectURI != c.RedirectURI:
		refuse("other redirect_uri")
		return
	case !pkceOK(in.CodeVerifier, c.Challenge):
		refuse("wrong code_verifier")
		return
	}
	u, err := s.store.UserByID(ctx, c.UserID)
	if err != nil || u.Disabled || !u.IsAdmin() {
		refuse("the approver is no longer an active administrator")
		return
	}
	// one transaction: read the connection, make or renew its tokens, save
	// it and note the tokens on the code; any failure changes nothing
	res, err := s.store.IssueConnectTokens(ctx, store.ConnectIssue{Code: in.Code, UserID: u.ID, ApprovedBy: u.Username, Origin: q.Origin, RedirectURI: q.RedirectURI,
		Name: c.Name, CallerIP: ip, ReadName: connectTokenName(q.Host, ""), ActionName: connectTokenName(q.Host, " actions"), Action: c.Access == "read_act", ValidDays: c.ValidDays})
	switch {
	case errors.Is(err, store.ErrCodeReused):
		// the code came a second time while this exchange ran: nothing was
		// made, the old tokens stay as they were
		refuse("code used twice")
		return
	case errors.Is(err, store.ErrNotFound):
		refuse("code expired during the exchange")
		return
	case err != nil:
		s.log.Error("CONNECT tokens", "err", err)
		apiError(w, http.StatusInternalServerError, "internal", "internal error")
		return
	}
	l := res.Link
	id, err := s.store.InstanceID(ctx)
	if err != nil {
		s.log.Error("instance id", "err", err)
		apiError(w, http.StatusInternalServerError, "internal", "internal error")
		return
	}
	again := "new connection"
	if res.Renewed {
		again = "renewed, same token records"
	}
	s.auditAs(r, u.Username+" (FullZit connect)", "connect.exchange", "connect:"+q.Host, "FullZit %s connected (%s): %s, tokens #%s limited to %s, until %s",
		q.Origin, again, rightsText(c.Access), tokenIDs(l), ip, expiryText(res.ExpiresAt))
	if !res.Renewed {
		s.jobs.Add(1)
		go func() {
			defer s.jobs.Done()
			s.connectNotice(context.WithoutCancel(ctx), u, q.Origin, rightsText(c.Access), ip)
		}()
	}
	var action any
	if res.ActionToken != "" {
		action = res.ActionToken
	}
	writeJSON(w, http.StatusOK, map[string]any{"product": "hostzit", "instance_id": id, "read_token": res.ReadToken, "action_token": action,
		"expires_at": utcPtr(res.ExpiresAt), "service": nil})
}

func tokenIDs(l *store.ConnectLink) string {
	out := strconv.FormatInt(*l.ReadTokenID, 10)
	if l.ActionTokenID != nil {
		out += ", #" + strconv.FormatInt(*l.ActionTokenID, 10)
	}
	return out
}

// parseConnectRedirect checks a stored redirect URI again and gives its
// origin and host.
func parseConnectRedirect(raw string) (*connectReq, error) {
	u, origin, host, err := parseRedirectURI(raw)
	if err != nil {
		return nil, err
	}
	return &connectReq{RedirectURI: raw, Origin: origin, Host: host, target: u}, nil
}

// ---- wrong codes: limit and audit entries per source

// connectSource is what wrong codes are counted by: an IPv4 address, or the
// /64 of an IPv6 address (one host usually has a whole /64).
func connectSource(ip string) string {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return ip
	}
	a = a.Unmap().WithZone("")
	if a.Is6() {
		p, _ := a.Prefix(64)
		return p.String()
	}
	return a.String()
}

// connectGuard counts the wrong codes of the exchange per source in a
// sliding minute and keeps the audit log from growing with a flood: at
// most one entry per source a minute; the refusals in between are counted
// and named in the next entry, or in a summary entry once the source has
// been quiet for a minute. It lives in memory (a restart forgets it, which
// is harmless: it never becomes a block). The map is bounded: stale
// sources are swept at most once a minute, and when connectSources are
// held, new sources share one entry.
type connectGuard struct {
	mu      sync.Mutex
	now     func() time.Time // nil = time.Now
	max     int              // wrong codes a minute (0 = connectFailLimit)
	m       map[string]*connectFails
	sweptAt time.Time
}

type connectFails struct {
	fails   []time.Time // of the last minute
	auditAt time.Time   // the last audit entry
	hidden  int         // refusals since then without an entry
	lastWhy string
}

// connectSummary is a summary entry due for a quiet source.
type connectSummary struct {
	src, why string
	n        int
}

func (g *connectGuard) clock() time.Time {
	if g.now != nil {
		return g.now()
	}
	return time.Now()
}

func (g *connectGuard) limit() int {
	if g.max > 0 {
		return g.max
	}
	return connectFailLimit
}

// sweep drops sources quiet for a minute, at most once a minute (call with
// g.mu held); it returns the summaries due for them.
func (g *connectGuard) sweep(now time.Time) []connectSummary {
	if now.Sub(g.sweptAt) < time.Minute {
		return nil
	}
	g.sweptAt = now
	var out []connectSummary
	for k, f := range g.m {
		f.fails = prune(f.fails, now.Add(-time.Minute))
		if len(f.fails) == 0 && now.Sub(f.auditAt) >= time.Minute {
			if f.hidden > 0 {
				out = append(out, connectSummary{src: k, why: f.lastWhy, n: f.hidden})
			}
			delete(g.m, k)
		}
	}
	return out
}

// entry returns the state of src, or of the shared overflow entry when the
// map is full (call with g.mu held); create adds a missing one.
func (g *connectGuard) entry(src string, create bool) *connectFails {
	if g.m == nil {
		g.m = map[string]*connectFails{}
	}
	if f, ok := g.m[src]; ok {
		return f
	}
	if len(g.m) >= connectSources {
		src = connectOverflow
		if f, ok := g.m[src]; ok {
			return f
		}
	}
	if !create {
		return nil
	}
	f := &connectFails{}
	g.m[src] = f
	return f
}

// wait is how long src must wait before its next code is checked (0 =
// now), and the summaries now due.
func (g *connectGuard) wait(src string) (time.Duration, []connectSummary) {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.clock()
	due := g.sweep(now)
	f := g.entry(src, false)
	if f == nil {
		return 0, due
	}
	f.fails = prune(f.fails, now.Add(-time.Minute))
	n := g.limit()
	if len(f.fails) < n {
		return 0, due
	}
	return f.fails[len(f.fails)-n].Add(time.Minute).Sub(now), due
}

// fail notes a wrong code of src. write tells whether this refusal gets an
// audit entry (and a log line); hidden is how many refusals of src went
// without one since its last entry.
func (g *connectGuard) fail(src, why string) (hidden int, write bool, due []connectSummary) {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.clock()
	due = g.sweep(now)
	f := g.entry(src, true)
	f.fails = append(prune(f.fails, now.Add(-time.Minute)), now)
	if now.Sub(f.auditAt) < time.Minute {
		f.hidden++
		f.lastWhy = why
		return 0, false, due
	}
	hidden, f.hidden, f.auditAt = f.hidden, 0, now
	return hidden, true, due
}

// connectFlush writes the summary entries of sources that went quiet.
func (s *Server) connectFlush(r *http.Request, due []connectSummary) {
	if len(due) == 0 {
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 15*time.Second)
	defer cancel()
	for _, x := range due {
		s.log.Warn("CONNECT exchanges refused without an entry", "source", x.src, "count", x.n)
		// the address of the entry is the source, not this request's
		detail := fmt.Sprintf("%d more FullZit exchanges from %s refused without an entry (last: %s)", x.n, x.src, x.why)
		if err := s.store.Audit(ctx, "FullZit connect", x.src, "connect.refused", "connect", detail); err != nil {
			s.log.Error("audit log write failed", "action", "connect.refused", "err", err)
		}
	}
}

// connectTokenName is "FullZit <host>" (cut to the 100 bytes of a name).
func connectTokenName(host, suffix string) string {
	n := "FullZit " + host
	if len(n)+len(suffix) > 100 {
		n = n[:100-len(suffix)]
	}
	return n + suffix
}

func expiryText(t *time.Time) string {
	if t == nil {
		return "no end"
	}
	return t.UTC().Format(time.DateOnly)
}

// connectNotice tells the other administrators that a new FullZit address
// was connected: by mail to their addresses (Settings → Notifications and
// the e-mail of every other administrator account) and to the webhook and
// Telegram of the notices. It cannot be switched off.
func (s *Server) connectNotice(ctx context.Context, approver *store.User, origin, rights, ip string) {
	subject := "A new FullZit was connected"
	body := fmt.Sprintf("%s connected the FullZit %s to the HostZit panel %s.\nRights: %s\nAddress of FullZit's server: %s\n\nSettings → FullZit connections shows it; End there revokes its tokens.\n",
		approver.Username, origin, s.hostingSettings(ctx).ServerName, rights, ip)
	m := s.mailSettings(ctx)
	if m.Host != "" {
		var to []string
		add := func(a string) {
			a = strings.TrimSpace(a)
			if a != "" && !strings.EqualFold(a, approver.Email) && !slices.ContainsFunc(to, func(x string) bool { return strings.EqualFold(x, a) }) {
				to = append(to, a)
			}
		}
		for _, a := range m.Admins {
			add(a)
		}
		if users, err := s.store.Users(ctx); err == nil {
			for _, x := range users {
				if x.IsAdmin() && !x.Disabled && x.ID != approver.ID {
					add(x.Email)
				}
			}
		}
		if len(to) > 0 {
			if err := s.sendMail(ctx, to, subject, body); err != nil {
				s.log.Warn("notification not sent", "subject", subject, "err", err)
			}
		}
	}
	ch := s.channelSettings(ctx)
	if ch.Webhook != "" || ch.TelegramToken != "" && ch.TelegramChat != "" {
		if err := s.sendChannels(ctx, "connect:"+origin, "", subject, body); err != nil {
			s.log.Warn("notification not sent to a channel", "subject", subject, "err", err)
		}
	}
}

// apiConnectEnd ends the connection whose read token is sent: both tokens
// are revoked. It is the one change a read token may make, and it needs no
// write right of the token's owner (it only takes rights away).
func (s *Server) apiConnectEnd(w http.ResponseWriter, r *http.Request) {
	tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok {
		w.Header().Set("WWW-Authenticate", `Bearer realm="HostZit"`)
		apiError(w, http.StatusUnauthorized, "unauthorized", "send the read token of the connection: Authorization: Bearer hzt_…")
		return
	}
	u, t, ok := s.apiTokenUser(w, r, tok)
	if !ok {
		return
	}
	ctx := context.WithValue(r.Context(), ctxUser, u)
	ctx = context.WithValue(ctx, ctxAPIKey{}, t)
	r = r.WithContext(ctx)
	l, err := s.store.ConnectLinkByToken(ctx, t.ID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			apiError(w, http.StatusForbidden, "forbidden", "this token is not the read token of a FullZit connection")
			return
		}
		apiFail(w, err)
		return
	}
	if _, err := s.store.DeleteConnectLink(ctx, l.ID); err != nil {
		apiFail(w, err)
		return
	}
	s.apiAudit(r, "connect.end", "connect:"+strings.TrimPrefix(l.Origin, "https://"), "FullZit %s (address %s) ended its connection: its API tokens are revoked", l.Origin, l.CallerIP)
	w.WriteHeader(http.StatusNoContent)
}

// ---- Settings → FullZit connections

func (s *Server) handleConnectSettings(w http.ResponseWriter, r *http.Request) {
	rows, err := s.store.ConnectLinkRows(r.Context())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.render(w, r, http.StatusOK, "connections", &Page{Title: "FullZit connections", Nav: "settings", Data: rows})
}

func (s *Server) handleConnectEnd(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r, "id")
	if !ok {
		s.notFound(w, r)
		return
	}
	l, err := s.store.DeleteConnectLink(r.Context(), id)
	if err != nil {
		s.notFound(w, r)
		return
	}
	s.audit(r, "connect.end", "connect:"+strings.TrimPrefix(l.Origin, "https://"), "connection of FullZit %s (address %s) ended: its API tokens are revoked", l.Origin, l.CallerIP)
	s.redirect(w, r, "/settings/connect", "The FullZit connection was ended.")
}
