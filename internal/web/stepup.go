package web

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/max-zit/hostzit/internal/auth"
	"github.com/max-zit/hostzit/internal/store"
)

// Step-up before an API token is made: a token works without the second
// factor for as long as it is valid, so an open browser alone (a stolen
// session cookie) must not be enough to get one. The administrator
// confirms again: with a current code of the authenticator app when
// two-factor sign-in is on; otherwise (company sign-in that trusts the
// provider's second factor) with the password or a sign-in within the last
// freshSignIn. Only the account page asks: the EmailZit pairing makes its
// link token itself and is not affected.

// freshSignIn is how recent a sign-in confirms a user without an
// authenticator app.
const freshSignIn = 10 * time.Minute

//lint:ignore ST1005 a message for the page, translated as written
var errStepUpCode = errors.New("A new API token needs a current code from your authenticator app.")

//lint:ignore ST1005 a message for the page, translated as written
var errStepUpPassword = errors.New("A new API token needs your password, or sign in again and create it within 10 minutes.")

//lint:ignore ST1005 a message for the page, translated as written
var errStepUpBlocked = errors.New("Too many failed attempts. Try again later.")

//lint:ignore ST1005 a message for the page, translated as written
var errSignInBusy = errors.New("The server is busy checking other sign-ins. Try again in a few seconds.")

// errWrongPassword: the password of a confirmation was wrong (the caller
// counts the failure and writes the audit entry).
var errWrongPassword = errors.New(wrongPasswordText)

// wrongPasswordText is never shown (the callers show their own message).
const wrongPasswordText = "wrong password"

// guardBlocked is the check every confirmation of a signed-in user makes
// before it looks at a code or a password: the address is blocked or the
// user is throttled.
func (s *Server) guardBlocked(r *http.Request, u *store.User) bool {
	ip := clientIP(r)
	return !s.guard.blocked(r.Context(), ip).IsZero() || s.guard.userThrottled(r.Context(), ip, panelOf(r), u.Username)
}

// verifyOwnPassword checks the password of a signed-in user (step-up,
// password change, two-factor off). The attempt counts before the
// password is hashed. It returns nil, errWrongPassword, errStepUpBlocked
// (no attempts left) or errSignInBusy (no hashing slot free).
func (s *Server) verifyOwnPassword(r *http.Request, u *store.User, pw string) error {
	done, ok := s.guard.begin(r.Context(), clientIP(r), panelOf(r), u.Username)
	defer done()
	if !ok {
		return errStepUpBlocked
	}
	_, err := s.store.CheckPassword(s.hashCtx(r), u.Username, pw)
	switch {
	case err == nil:
		return nil
	case errors.Is(err, auth.ErrBusy):
		return errSignInBusy
	}
	return errWrongPassword // ErrNotFound; other errors count as a failure too, as before
}

// confirmTokenStepUp checks the confirmation sent with the form; a wrong
// one counts as a failed sign-in and goes into the audit log. It returns
// how the user confirmed.
func (s *Server) confirmTokenStepUp(r *http.Request) (string, error) {
	ctx := r.Context()
	u := userFrom(r)
	if u == nil {
		return "", errStepUpPassword
	}
	ip := clientIP(r)
	if s.guardBlocked(r, u) {
		return "", errStepUpBlocked
	}
	failed := func(how string, err error) (string, error) {
		if how == "authenticator code" {
			s.guard.failCode(ctx, ip, panelOf(r), u.Username, "API token confirmation")
		} else {
			s.guard.fail(ctx, ip, panelOf(r), u.Username, "API token confirmation")
		}
		s.audit(r, "api.token.stepup", "user:"+u.Username, "new API token refused: wrong %s", how)
		return "", err
	}
	if u.TOTPEnabled {
		code := strings.ReplaceAll(strings.TrimSpace(r.FormValue("stepup_code")), " ", "")
		if code == "" {
			return "", errStepUpCode // not an attempt
		}
		// D8: the code counts before it is checked, per user from every
		// address (the never-blocked ones too)
		done, allowed := s.guard.beginCode(ctx, ip, panelOf(r), u.Username)
		defer done()
		if !allowed {
			return "", errStepUpBlocked
		}
		tf, err := s.store.GetTwoFactor(ctx, u.ID)
		if err != nil {
			return "", err
		}
		step, ok := auth.TOTPVerify(tf.Secret, code, s.now(), tf.LastStep)
		if ok {
			ok, _ = s.store.UseTOTPStep(ctx, u.ID, step)
		}
		if !ok {
			return failed("authenticator code", errStepUpCode)
		}
		s.guard.success(ip, panelOf(r), u.Username)
		return "authenticator code", nil
	}
	if pw := r.FormValue("stepup_password"); pw != "" {
		if err := s.verifyOwnPassword(r, u, pw); errors.Is(err, errWrongPassword) {
			return failed("password", errStepUpPassword)
		} else if err != nil {
			return "", err
		}
		s.guard.success(ip, panelOf(r), u.Username)
		return "password", nil
	}
	if x := sessionFrom(r); x != nil && x.ActingAdmin == "" && !x.SSO && s.now().Sub(x.CreatedAt) <= freshSignIn {
		return "recent sign-in", nil
	}
	return "", errStepUpPassword
}

//lint:ignore ST1005 a message for the page, translated as written
var errConnectStepUpCode = errors.New("Allowing FullZit needs a current code from your authenticator app.")

//lint:ignore ST1005 a message for the page, translated as written
var errConnectStepUpPassword = errors.New("Allowing FullZit needs your password.")

// confirmConnectStepUp is the confirmation of Allow on the CONNECT page,
// stricter than that of a hand-made token: the code of the authenticator
// app when two-factor sign-in is on, otherwise always the password (no
// "recent sign-in": every HostZit account has a password, also those that
// usually sign in through the company sign-in, so the sign-in provider,
// which might be the FullZit that asks, never confirms it).
func (s *Server) confirmConnectStepUp(r *http.Request) (string, error) {
	ctx := r.Context()
	u := userFrom(r)
	if u == nil {
		return "", errConnectStepUpPassword
	}
	ip := clientIP(r)
	if s.guardBlocked(r, u) {
		return "", errStepUpBlocked
	}
	failed := func(how string, err error) (string, error) {
		if how == "authenticator code" {
			s.guard.failCode(ctx, ip, panelOf(r), u.Username, "FullZit connection confirmation")
		} else {
			s.guard.fail(ctx, ip, panelOf(r), u.Username, "FullZit connection confirmation")
		}
		s.audit(r, "connect.stepup", "user:"+u.Username, "FullZit connection refused: wrong %s", how)
		return "", err
	}
	if u.TOTPEnabled {
		code := strings.ReplaceAll(strings.TrimSpace(r.FormValue("stepup_code")), " ", "")
		if code == "" {
			return "", errConnectStepUpCode
		}
		// D8: the code counts before it is checked, per user from every
		// address (the never-blocked ones too)
		done, allowed := s.guard.beginCode(ctx, ip, panelOf(r), u.Username)
		defer done()
		if !allowed {
			return "", errStepUpBlocked
		}
		tf, err := s.store.GetTwoFactor(ctx, u.ID)
		if err != nil {
			return "", err
		}
		step, ok := auth.TOTPVerify(tf.Secret, code, s.now(), tf.LastStep)
		if ok {
			ok, _ = s.store.UseTOTPStep(ctx, u.ID, step)
		}
		if !ok {
			return failed("authenticator code", errConnectStepUpCode)
		}
		s.guard.success(ip, panelOf(r), u.Username)
		return "authenticator code", nil
	}
	pw := r.FormValue("stepup_password")
	if pw == "" {
		return "", errConnectStepUpPassword
	}
	if err := s.verifyOwnPassword(r, u, pw); errors.Is(err, errWrongPassword) {
		return failed("password", errConnectStepUpPassword)
	} else if err != nil {
		return "", err
	}
	s.guard.success(ip, panelOf(r), u.Username)
	return "password", nil
}

// refusalStatus is the status of a confirmation refused by
// verifyOwnPassword: 503 with Retry-After when no hashing slot was free,
// else 429.
func (s *Server) refusalStatus(w http.ResponseWriter, err error) int {
	if errors.Is(err, errSignInBusy) {
		s.busy(w)
		return http.StatusServiceUnavailable
	}
	return http.StatusTooManyRequests
}

// hashCtx is the context of a password check of r: the server itself and
// the never-blocked addresses may use the hashing slot that ordinary
// addresses leave free, so a flood of sign-ins from outside does not lock
// the administrators out.
func (s *Server) hashCtx(r *http.Request) context.Context {
	if s.guard.exempt(r.Context(), clientIP(r)) {
		return auth.WithReservedSlot(r.Context())
	}
	return r.Context()
}
