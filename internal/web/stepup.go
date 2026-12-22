package web

import (
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/max-zit/hostzit/internal/auth"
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
	if until := s.guard.blocked(ctx, ip); !until.IsZero() || s.guard.userThrottled(u.Username) {
		return "", errStepUpBlocked
	}
	failed := func(how string, err error) (string, error) {
		s.guard.fail(ctx, ip, u.Username, "API token confirmation")
		s.audit(r, "api.token.stepup", "user:"+u.Username, "new API token refused: wrong %s", how)
		return "", err
	}
	if u.TOTPEnabled {
		code := strings.ReplaceAll(strings.TrimSpace(r.FormValue("stepup_code")), " ", "")
		if code == "" {
			return "", errStepUpCode // not an attempt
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
		s.guard.success(ip, u.Username)
		return "authenticator code", nil
	}
	if pw := r.FormValue("stepup_password"); pw != "" {
		if _, err := s.store.CheckPassword(ctx, u.Username, pw); err != nil {
			return failed("password", errStepUpPassword)
		}
		s.guard.success(ip, u.Username)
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
	if until := s.guard.blocked(ctx, ip); !until.IsZero() || s.guard.userThrottled(u.Username) {
		return "", errStepUpBlocked
	}
	failed := func(how string, err error) (string, error) {
		s.guard.fail(ctx, ip, u.Username, "FullZit connection confirmation")
		s.audit(r, "connect.stepup", "user:"+u.Username, "FullZit connection refused: wrong %s", how)
		return "", err
	}
	if u.TOTPEnabled {
		code := strings.ReplaceAll(strings.TrimSpace(r.FormValue("stepup_code")), " ", "")
		if code == "" {
			return "", errConnectStepUpCode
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
		s.guard.success(ip, u.Username)
		return "authenticator code", nil
	}
	pw := r.FormValue("stepup_password")
	if pw == "" {
		return "", errConnectStepUpPassword
	}
	if _, err := s.store.CheckPassword(ctx, u.Username, pw); err != nil {
		return failed("password", errConnectStepUpPassword)
	}
	s.guard.success(ip, u.Username)
	return "password", nil
}
