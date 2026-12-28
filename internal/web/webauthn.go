package web

import (
	"crypto/rand"
	"errors"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/max-zit/hostzit/internal/store"
	"github.com/max-zit/hostzit/internal/webauthn"
)

// M1 (0.17): security keys and passkeys (WebAuthn) as a second factor next
// to the authenticator apps. A key is added with the same proof as an app
// (password and a code of an existing app); it then signs in instead of
// the code. The last authenticator app stays: the set-up at sign-in, the
// step-up forms (API tokens, FullZit connection) and a rollback to 0.16
// use it. Keys work only on the host name they were added on, over HTTPS
// (browsers refuse keys for a bare IP address).

// challenges are kept per session for a few minutes; each is used once.
type keyChallenges struct {
	mu sync.Mutex
	m  map[string]keyChallenge
}

type keyChallenge struct {
	value   []byte
	purpose string
	name    string // the name of a key being added
	expires time.Time
}

func (c *keyChallenges) put(session, purpose, name string, now time.Time) []byte {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.m == nil {
		c.m = map[string]keyChallenge{}
	}
	for k, v := range c.m {
		if now.After(v.expires) {
			delete(c.m, k)
		}
	}
	c.m[session] = keyChallenge{value: b, purpose: purpose, name: name, expires: now.Add(5 * time.Minute)}
	return b
}

func (c *keyChallenges) take(session, purpose string, now time.Time) (keyChallenge, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	v, ok := c.m[session]
	delete(c.m, session)
	if !ok || v.purpose != purpose || now.After(v.expires) {
		return keyChallenge{}, false
	}
	return v, true
}

// relyingParty is the host name keys are bound to and the origin the
// browser must report. ok is false where keys cannot work: a bare IP
// address, or plain HTTP on anything but localhost (development).
func relyingParty(r *http.Request) (rp, origin string, ok bool) {
	host := r.Host
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if host == "" || net.ParseIP(strings.Trim(host, "[]")) != nil {
		return "", "", false
	}
	scheme := "https"
	if r.TLS == nil {
		if host != "localhost" && !strings.HasSuffix(host, ".localhost") {
			return "", "", false
		}
		scheme = "http"
	}
	return host, scheme + "://" + r.Host, true
}

type credDesc struct {
	Type string `json:"type"`
	ID   string `json:"id"`
}

type keyCreateOptions struct {
	Challenge string     `json:"challenge"`
	RPID      string     `json:"rp_id"`
	RPName    string     `json:"rp_name"`
	UserID    string     `json:"user_id"`
	UserName  string     `json:"user_name"`
	Algs      []int      `json:"algs"`
	Exclude   []credDesc `json:"exclude"`
}

type keyGetOptions struct {
	Challenge string     `json:"challenge"`
	RPID      string     `json:"rp_id"`
	Allow     []credDesc `json:"allow"`
}

func keyError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

type keyPageData struct {
	Usable bool
	Host   string
}

// handleKeyPage shows the form that adds a security key.
func (s *Server) handleKeyPage(w http.ResponseWriter, r *http.Request) {
	u, x := userFrom(r), sessionFrom(r)
	if !u.TOTPEnabled || x == nil {
		http.Redirect(w, r, "/account", http.StatusSeeOther)
		return
	}
	if x.ActingAdmin != "" {
		s.forbidden(w, r)
		return
	}
	rp, _, ok := relyingParty(r)
	s.render(w, r, http.StatusOK, "factorkey", &Page{Title: "Add a security key", Nav: "account", Data: &keyPageData{Usable: ok, Host: rp}})
}

// handleKeyBegin checks the password and a code of an existing app and
// answers with what the browser needs to create the key. The challenge is
// the proof for the second request.
func (s *Server) handleKeyBegin(w http.ResponseWriter, r *http.Request) {
	u, x := userFrom(r), sessionFrom(r)
	lang := s.lang(r, u)
	rp, _, ok := relyingParty(r)
	if !ok {
		keyError(w, http.StatusBadRequest, translate(lang, "Security keys need an HTTPS address with a host name, not an IP address."))
		return
	}
	if !u.TOTPEnabled || x == nil {
		keyError(w, http.StatusConflict, translate(lang, "set up two-factor sign-in first"))
		return
	}
	name, err := store.CleanFactorName(r.FormValue("name"))
	if err != nil {
		keyError(w, http.StatusBadRequest, translate(lang, factorMessage(s, r, err)))
		return
	}
	list, err := s.store.Factors(r.Context(), u.ID)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if len(list) >= store.MaxFactors { // before a recovery code is used up
		keyError(w, http.StatusConflict, translate(lang, store.ErrTooManyFactors.Error()))
		return
	}
	if _, err := s.confirmFactorChange(r, u); err != nil {
		keyError(w, s.factorStatus(w, err), translate(lang, factorMessage(s, r, err)))
		return
	}
	keys, err := s.store.Keys(r.Context(), u.ID)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	o := keyCreateOptions{Challenge: webauthn.B64.EncodeToString(s.keyChallenges.put(x.Hash, "register", name, s.now())), RPID: rp, RPName: "HostZit",
		UserName: u.Username, Algs: webauthn.Algorithms, Exclude: []credDesc{}}
	h := make([]byte, 16)
	_, _ = rand.Read(h)
	o.UserID = webauthn.B64.EncodeToString(h)
	for _, k := range keys {
		o.Exclude = append(o.Exclude, credDesc{Type: "public-key", ID: k.CredID})
	}
	writeJSON(w, http.StatusOK, o)
}

// handleKeyFinish checks the new key and stores it.
func (s *Server) handleKeyFinish(w http.ResponseWriter, r *http.Request) {
	u, x := userFrom(r), sessionFrom(r)
	lang := s.lang(r, u)
	if x == nil || x.ActingAdmin != "" {
		keyError(w, http.StatusForbidden, translate(lang, errFactorAdmin.Error()))
		return
	}
	var q webauthn.Registration
	if err := readJSON(r, &q); err != nil {
		keyError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	ch, ok := s.keyChallenges.take(x.Hash, "register", s.now())
	rp, origin, rpOK := relyingParty(r)
	if !ok || !rpOK {
		keyError(w, http.StatusBadRequest, translate(lang, "the set-up of this security key expired; start again"))
		return
	}
	cred, err := webauthn.VerifyRegistration(q, ch.value, rp, []string{origin})
	if err != nil {
		s.log.Info("security key registration refused", "user", u.Username, "err", err)
		keyError(w, http.StatusBadRequest, translate(lang, "The security key could not be added. Try again."))
		return
	}
	k := store.Key{Name: ch.name, CredID: webauthn.B64.EncodeToString(cred.ID), PublicKey: cred.PublicKey, Alg: cred.Alg, SignCount: cred.SignCount, RPID: rp}
	if _, err := s.store.AddKeyFactor(r.Context(), u.ID, x.Hash, k); err != nil {
		if errors.Is(err, store.ErrSessionGone) {
			keyError(w, http.StatusUnauthorized, translate(lang, factorMessage(s, r, err)))
			return
		}
		keyError(w, http.StatusConflict, translate(lang, factorMessage(s, r, err)))
		return
	}
	s.audit(r, "2fa.factor.add", "user:"+u.Username, "security key %q added for %s", ch.name, rp)
	s.mailFactorChange(r, u, "A security key was added to your account",
		"The security key \""+ch.name+"\" was added to your account "+u.Username+" from the address "+clientIP(r)+".")
	s.flash(w, r, "Security key added.")
	writeJSON(w, http.StatusOK, map[string]string{"next": "/account#factors"})
}

// keysHere are the user's keys that work on the host of this request.
func (s *Server) keysHere(r *http.Request, u *store.User) ([]store.Key, string, string, error) {
	rp, origin, ok := relyingParty(r)
	if !ok {
		return nil, "", "", nil
	}
	all, err := s.store.Keys(r.Context(), u.ID)
	if err != nil {
		return nil, "", "", err
	}
	var here []store.Key
	for _, k := range all {
		if k.RPID == rp {
			here = append(here, k)
		}
	}
	return here, rp, origin, nil
}

// handleLoginKeyBegin offers the second step with a security key (after
// the password).
func (s *Server) handleLoginKeyBegin(w http.ResponseWriter, r *http.Request) {
	x, u := s.mfaUser(r)
	if u == nil || !u.TOTPEnabled {
		keyError(w, http.StatusUnauthorized, "signed out")
		return
	}
	keys, rp, _, err := s.keysHere(r, u)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if len(keys) == 0 {
		keyError(w, http.StatusNotFound, translate(s.lang(r, u), "You have no security key for this address. Use the code of your authenticator app."))
		return
	}
	o := keyGetOptions{Challenge: webauthn.B64.EncodeToString(s.keyChallenges.put(x.Hash, "login", "", s.now())), RPID: rp}
	for _, k := range keys {
		o.Allow = append(o.Allow, credDesc{Type: "public-key", ID: k.CredID})
	}
	writeJSON(w, http.StatusOK, o)
}

type loginKeyReq struct {
	webauthn.Assertion
	Next string `json:"next"`
}

// handleLoginKeyFinish signs in with a security key. Every answer counts as
// one of the sign-in's tries (D8), like a code.
func (s *Server) handleLoginKeyFinish(w http.ResponseWriter, r *http.Request) {
	x, u := s.mfaUser(r)
	if u == nil || !u.TOTPEnabled {
		keyError(w, http.StatusUnauthorized, "signed out")
		return
	}
	lang := s.lang(r, u)
	var q loginKeyReq
	if err := readJSON(r, &q); err != nil {
		keyError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	ip := clientIP(r)
	end := func() {
		_ = s.store.DeleteSession(r.Context(), x.Hash)
		s.clearSessionCookie(w, r)
		keyError(w, http.StatusTooManyRequests, translate(lang, errStepUpBlocked.Error()))
	}
	if until := s.guard.blocked(r.Context(), ip); !until.IsZero() || s.guard.userThrottled(r.Context(), ip, panelOf(r), u.Username) {
		end()
		return
	}
	// no open challenge (expired, or the browser sent the answer twice):
	// nothing was tried, so nothing is counted
	ch, ok := s.keyChallenges.take(x.Hash, "login", s.now())
	if !ok {
		keyError(w, http.StatusBadRequest, translate(lang, "This took too long. Use the security key again."))
		return
	}
	tried, err := s.store.CountSessionCode(r.Context(), x.Hash)
	if errors.Is(err, store.ErrNotFound) || tried > maxSessionCodes {
		end()
		return
	} else if err != nil {
		s.serverError(w, r, err)
		return
	}
	keys, rp, origin, err := s.keysHere(r, u)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	var used *store.Key
	{
		for i := range keys {
			k := &keys[i]
			if k.CredID != q.ID {
				continue
			}
			n, err := webauthn.VerifyAssertion(q.Assertion, webauthn.Credential{PublicKey: k.PublicKey, Alg: k.Alg, SignCount: k.SignCount}, ch.value, rp, []string{origin})
			if err != nil {
				s.log.Info("security key refused", "user", u.Username, "err", err)
				break
			}
			if good, err := s.store.UseKey(r.Context(), u.ID, k.FactorID, n, s.now()); err != nil {
				s.serverError(w, r, err)
				return
			} else if good {
				used = k
			}
			break
		}
	}
	if used == nil {
		s.guard.fail(r.Context(), ip, panelOf(r), u.Username, "security key")
		s.auditAs(r, u.Username, "login.failed", "user:"+u.Username, "security key refused")
		if tried >= maxSessionCodes { // like the code page: the fifth wrong try ends the sign-in
			end()
			return
		}
		keyError(w, http.StatusUnauthorized, translate(lang, "The security key was not accepted."))
		return
	}
	// a key that existed before this sign-in: the providers may claim a
	// passed second factor (amr stays "otp" for EmailZit's check)
	x.MFAPassed = true
	if s.finishLogin(w, r, x, u, "security key ("+used.Name+")") {
		writeJSON(w, http.StatusOK, map[string]string{"next": safeNext(q.Next)})
	}
}
