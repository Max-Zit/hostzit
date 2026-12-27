package web

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/max-zit/hostzit/internal/auth"
	"github.com/max-zit/hostzit/internal/store"
)

// M1 (0.17): several authenticator apps per account, in both panels.
// Adding and removing an app need the current password AND a code of an
// app the account already has (or a recovery code): an open session alone
// is not enough. Codes count before they are checked (beginCode), and the
// store checks the codes of one account one after the other.

//lint:ignore ST1005 a message for the page, translated as written
var errFactorCode = errors.New("The code of your authenticator app is wrong or was already used.")

//lint:ignore ST1005 a message for the page, translated as written
var errNewAppCode = errors.New("The code of the new app is wrong. Check that the time of the phone is correct and try again.")

//lint:ignore ST1005 a message for the page, translated as written
var errFactorAdmin = errors.New("An administrator working in this panel cannot change the second factors of the account.")

// confirmFactorChange checks the current password and a code of an
// existing factor. It returns how the factor was proven, for the audit.
func (s *Server) confirmFactorChange(r *http.Request, u *store.User) (string, error) {
	if x := sessionFrom(r); x == nil || x.ActingAdmin != "" {
		return "", errFactorAdmin
	}
	// blocked or throttled: refused before the password or code is checked
	if s.guardBlocked(r, u) {
		return "", errStepUpBlocked
	}
	if err := s.verifyOwnPassword(r, u, r.FormValue("current")); errors.Is(err, errWrongPassword) {
		s.guard.fail(r.Context(), clientIP(r), panelOf(r), u.Username, "second factor change")
		return "", errFactorPassword
	} else if err != nil {
		return "", err
	}
	code := strings.TrimSpace(r.FormValue("existing_code"))
	if code == "" {
		return "", errFactorCode
	}
	// D8: the code counts before it is checked, per user from every
	// address (the never-blocked ones too)
	done, allowed := s.guard.beginCode(r.Context(), clientIP(r), panelOf(r), u.Username)
	defer done()
	if !allowed {
		return "", errStepUpBlocked
	}
	if len(strings.ReplaceAll(code, " ", "")) == 6 {
		app, ok, err := s.store.VerifyTOTP(r.Context(), u.ID, code, s.now())
		if err != nil {
			return "", err
		}
		if ok {
			return "code of " + app, nil
		}
		if s.store.TOTPCodeUsed(r.Context(), u.ID, code, s.now()) {
			return "", errFactorCode // a slip, not a guess: not counted
		}
	} else if ok, _ := s.store.UseRecoveryCode(r.Context(), u.ID, code); ok {
		return "recovery code", nil
	}
	s.guard.failCode(r.Context(), clientIP(r), panelOf(r), u.Username, "second factor change")
	return "", errFactorCode
}

type addFactorData struct {
	Secret string
	QR     *auth.QR
	Name   string
	Count  int
}

// handleFactorAdd adds another authenticator app to an account that has
// two-factor sign-in already.
func (s *Server) handleFactorAdd(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r)
	x := sessionFrom(r)
	if !u.TOTPEnabled || x == nil {
		http.Redirect(w, r, "/account", http.StatusSeeOther)
		return
	}
	if x.ActingAdmin != "" {
		s.forbidden(w, r)
		return
	}
	list, err := s.store.Factors(r.Context(), u.ID)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if len(list) >= store.MaxFactors {
		s.redirectErr(w, r, "/account#factors", store.ErrTooManyFactors.Error())
		return
	}
	d := &addFactorData{Name: r.FormValue("name"), Count: len(list)}
	p := &Page{Title: "Add an authenticator app", Nav: "account", Data: d}
	secret, err := s.store.PendingFactor(r.Context(), x.Hash)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if secret == "" {
		secret = auth.NewTOTPSecret()
		if err := s.store.SetPendingFactor(r.Context(), x.Hash, secret); err != nil {
			s.serverError(w, r, err)
			return
		}
	}
	d.Secret = secret
	d.QR, _ = auth.QRFor(auth.TOTPURI(secret, u.Username))
	if r.Method != http.MethodPost {
		s.render(w, r, http.StatusOK, "factoradd", p)
		return
	}
	fail := func(status int, err error) {
		p.Error = p.T(err.Error())
		s.render(w, r, status, "factoradd", p)
	}
	name, err := store.CleanFactorName(r.FormValue("name"))
	if err != nil {
		fail(http.StatusBadRequest, err)
		return
	}
	// the new app's code first: a wrong phone clock is a slip, it costs
	// neither a password attempt nor a code of the existing app
	step, ok := auth.TOTPVerify(secret, r.FormValue("code"), s.now(), 0)
	if !ok {
		fail(http.StatusBadRequest, errNewAppCode)
		return
	}
	how, err := s.confirmFactorChange(r, u)
	if err != nil {
		fail(s.factorStatus(w, err), err)
		return
	}
	if _, err := s.store.AddTOTPFactor(r.Context(), u.ID, x.Hash, name, step); err != nil {
		if errors.Is(err, store.ErrSessionGone) {
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
		fail(http.StatusBadRequest, err)
		return
	}
	s.audit(r, "2fa.factor.add", "user:"+u.Username, "authenticator app %q added (confirmed with the password and a %s)", name, how)
	s.mailFactorChange(r, u, "An authenticator app was added to your account",
		fmt.Sprintf("The authenticator app %q was added to your account %s from the address %s.", name, u.Username, clientIP(r)))
	s.redirect(w, r, "/account#factors", "Authenticator app added.")
}

// factorID reads the {id} of a factor route.
func factorID(r *http.Request) (int64, bool) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	return id, err == nil && id > 0
}

// handleFactorRename renames one of the user's authenticator apps.
func (s *Server) handleFactorRename(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r)
	id, ok := factorID(r)
	if !ok {
		s.notFound(w, r)
		return
	}
	if x := sessionFrom(r); x == nil || x.ActingAdmin != "" {
		s.forbidden(w, r)
		return
	}
	if err := s.store.RenameFactor(r.Context(), u.ID, id, r.FormValue("name")); errors.Is(err, store.ErrNotFound) {
		s.notFound(w, r)
		return
	} else if err != nil {
		s.redirectErr(w, r, "/account#factors", err.Error())
		return
	}
	s.audit(r, "2fa.factor.rename", "user:"+u.Username, "authenticator app %d renamed", id)
	s.redirect(w, r, "/account#factors", "Name saved.")
}

// handleFactorRemove removes one of the user's authenticator apps; the
// only one stays (two-factor sign-in is switched off elsewhere, where the
// server allows it).
func (s *Server) handleFactorRemove(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r)
	id, ok := factorID(r)
	if !ok {
		s.notFound(w, r)
		return
	}
	list, err := s.store.Factors(r.Context(), u.ID)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	var target *store.Factor
	apps := 0
	for i, f := range list {
		if f.ID == id {
			target = &list[i]
		}
		if f.Kind == "totp" {
			apps++
		}
	}
	if target == nil {
		s.notFound(w, r)
		return
	}
	// security keys stand next to the apps: the last app stays
	if target.Kind == "totp" && apps <= 1 {
		s.redirectErr(w, r, "/account#factors", store.ErrLastFactor.Error())
		return
	}
	how, err := s.confirmFactorChange(r, u)
	if err != nil {
		if errors.Is(err, errFactorAdmin) {
			s.forbidden(w, r)
			return
		}
		s.redirectErr(w, r, "/account#factors", err.Error())
		return
	}
	name, err := s.store.RemoveFactor(r.Context(), u.ID, id, sessionFrom(r).Hash)
	switch {
	case errors.Is(err, store.ErrSessionGone):
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	case errors.Is(err, store.ErrNotFound):
		s.notFound(w, r)
		return
	case err != nil:
		s.redirectErr(w, r, "/account#factors", err.Error())
		return
	}
	s.audit(r, "2fa.factor.remove", "user:"+u.Username, "second factor %q (%s) removed (confirmed with the password and a %s)", name, target.Kind, how)
	s.mailFactorChange(r, u, "A second factor was removed from your account",
		fmt.Sprintf("The second factor %q was removed from your account %s from the address %s.", name, u.Username, clientIP(r)))
	s.redirect(w, r, "/account#factors", "Second factor removed.")
}

// mailFactorChange tells the user about a new or removed second factor,
// when the server sends mail and the user has an address (staff: own
// address; customer: the hosting account's address). It does not wait.
func (s *Server) mailFactorChange(r *http.Request, u *store.User, subject, body string) {
	to := u.Email
	if to == "" && u.CustomerID != nil {
		if c, err := s.store.CustomerByID(r.Context(), *u.CustomerID); err == nil {
			to = c.Email
		}
	}
	if to == "" {
		return
	}
	body += "\n\nIf this was not you, sign in, remove the app and change your password, or ask your administrator to reset your two-factor sign-in.\n"
	base := context.WithoutCancel(r.Context())
	s.jobs.Add(1)
	go func() {
		defer s.jobs.Done()
		ctx, cancel := context.WithTimeout(base, 2*time.Minute)
		defer cancel()
		if err := s.sendMail(ctx, []string{to}, "HostZit: "+subject, body); err != nil {
			s.log.Warn("second factor notice not sent", "user", u.Username, "err", err)
		}
	}()
}

// factorStatus is the status of a refused factor change.
func (s *Server) factorStatus(w http.ResponseWriter, err error) int {
	switch {
	case errors.Is(err, errSignInBusy), errors.Is(err, errStepUpBlocked):
		return s.refusalStatus(w, err)
	case errors.Is(err, errFactorAdmin):
		return http.StatusForbidden
	}
	return http.StatusBadRequest
}

//lint:ignore ST1005 a message for the page, translated as written
var errFactorPassword = errors.New("The current password is wrong.")
