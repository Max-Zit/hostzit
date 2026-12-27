package web

import (
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/max-zit/hostzit/internal/auth"
	"github.com/max-zit/hostzit/internal/store"
)

type usersData struct {
	Users    []*store.User // active
	Disabled []*store.User
	Form     store.NewUser
}

func (s *Server) handleUsers(w http.ResponseWriter, r *http.Request) {
	s.showUsers(w, r, http.StatusOK, &usersData{Form: store.NewUser{Role: store.RoleOperator}}, "")
}

func (s *Server) showUsers(w http.ResponseWriter, r *http.Request, status int, d *usersData, errMsg string) {
	all, err := s.store.Users(r.Context())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	d.Users, d.Disabled = nil, nil
	for _, u := range all {
		if u.Disabled {
			d.Disabled = append(d.Disabled, u)
		} else {
			d.Users = append(d.Users, u)
		}
	}
	p := &Page{Title: "Users", Nav: "users", Data: d}
	if errMsg != "" {
		p.Error = translate(s.lang(r, userFrom(r)), errMsg)
	}
	s.render(w, r, status, "users", p)
}

func (s *Server) handleUserCreate(w http.ResponseWriter, r *http.Request) {
	n := store.NewUser{
		Username: r.FormValue("username"), DisplayName: r.FormValue("display_name"), Password: r.FormValue("password"),
		Role:               r.FormValue("role"),
		MustChangePassword: true,
	}
	// under four-eyes approval a new administrator starts as an operator
	// until a second administrator approves the promotion: one
	// administrator alone must not make a helper who then approves
	ask := n.Role == store.RoleAdmin && s.fourEyes(r.Context())
	if ask {
		n.Role = store.RoleOperator
	}
	u, err := s.store.CreateUser(r.Context(), n)
	if err != nil {
		n.Password = ""
		if ask {
			n.Role = store.RoleAdmin
		}
		s.showUsers(w, r, http.StatusBadRequest, &usersData{Form: n}, storeErr(err))
		return
	}
	s.audit(r, "user.create", "user:"+u.Username, "created user %q with role %s", u.Username, u.Role)
	if ask {
		if _, err := s.requestUserAdmin(r, u, false); err != nil {
			s.redirectErr(w, r, "/users/"+strconv.FormatInt(u.ID, 10), storeErr(err))
			return
		}
		s.redirect(w, r, "/users/"+strconv.FormatInt(u.ID, 10), "User created as an operator. Making them an administrator waits for a second administrator under Approvals.")
		return
	}
	s.redirect(w, r, "/users/"+strconv.FormatInt(u.ID, 10), "User created. Give them the password; they must change it and set up two-factor sign-in at the first sign-in.")
}

type userData struct {
	U    *store.User
	Self bool
	// Links: the EmailZit links whose HostZit token the user owns
	// (disabling or demoting the user stops them)
	Links string
}

func (s *Server) loadUser(w http.ResponseWriter, r *http.Request) *store.User {
	id, ok := pathID(r, "id")
	if !ok {
		s.notFound(w, r)
		return nil
	}
	u, err := s.store.UserByID(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		s.notFound(w, r)
		return nil
	}
	if err != nil {
		s.serverError(w, r, err)
		return nil
	}
	return u
}

func (s *Server) handleUser(w http.ResponseWriter, r *http.Request) {
	if u := s.loadUser(w, r); u != nil {
		s.showUser(w, r, http.StatusOK, u, "")
	}
}

func (s *Server) showUser(w http.ResponseWriter, r *http.Request, status int, u *store.User, errMsg string) {
	p := &Page{Title: u.Username, Nav: "users", Data: &userData{U: u, Self: u.ID == userFrom(r).ID, Links: strings.Join(s.linksOwnedBy(r.Context(), u.ID), ", ")}}
	if errMsg != "" {
		p.Error = translate(s.lang(r, userFrom(r)), errMsg)
	}
	s.render(w, r, status, "user", p)
}

func (s *Server) handleUserUpdate(w http.ResponseWriter, r *http.Request) {
	u := s.loadUser(w, r)
	if u == nil {
		return
	}
	role, disabled := r.FormValue("role"), r.FormValue("disabled") == "1"
	if u.ID == userFrom(r).ID {
		disabled = false
	}
	// a new active administrator (promoted, or a disabled one enabled
	// again) waits for a second administrator under four-eyes approval;
	// the rest is saved now
	ask := role == store.RoleAdmin && !disabled && (!u.IsAdmin() || u.Disabled) && s.fourEyes(r.Context())
	if ask {
		role, disabled = u.Role, u.Disabled
	}
	if err := s.store.UpdateUser(r.Context(), u.ID, r.FormValue("display_name"), role, disabled); err != nil {
		s.showUser(w, r, http.StatusBadRequest, u, storeErr(err))
		return
	}
	if err := s.store.SetEmail(r.Context(), u.ID, r.FormValue("email")); err != nil {
		s.showUser(w, r, http.StatusBadRequest, u, storeErr(err))
		return
	}
	s.audit(r, "user.update", "user:"+u.Username, "role %s, disabled %v", role, disabled)
	if ask {
		if _, err := s.requestUserAdmin(r, u, u.Disabled); err != nil && !errors.Is(err, store.ErrApprovalPending) {
			s.redirectErr(w, r, "/users/"+strconv.FormatInt(u.ID, 10), storeErr(err))
			return
		}
		s.redirect(w, r, "/users/"+strconv.FormatInt(u.ID, 10), "Saved. Making the user an administrator waits for a second administrator under Approvals.")
		return
	}
	s.redirect(w, r, "/users/"+strconv.FormatInt(u.ID, 10), "Saved.")
}

func (s *Server) handleUserPassword(w http.ResponseWriter, r *http.Request) {
	u := s.loadUser(w, r)
	if u == nil {
		return
	}
	if err := s.store.SetPassword(r.Context(), u.ID, r.FormValue("password"), true, ""); err != nil {
		s.showUser(w, r, http.StatusBadRequest, u, storeErr(err))
		return
	}
	s.audit(r, "user.password", "user:"+u.Username, "password set by an administrator; all sessions of the user ended")
	s.redirect(w, r, "/users/"+strconv.FormatInt(u.ID, 10), "Password set. The user must change it at the next sign-in.")
}

func (s *Server) handleUserReset2FA(w http.ResponseWriter, r *http.Request) {
	u := s.loadUser(w, r)
	if u == nil {
		return
	}
	if u.ID == userFrom(r).ID {
		s.showUser(w, r, http.StatusBadRequest, u, "You cannot reset your own two-factor sign-in; ask another administrator.")
		return
	}
	if err := s.store.ResetTwoFactor(r.Context(), u.ID); err != nil {
		s.serverError(w, r, err)
		return
	}
	s.audit(r, "2fa.reset", "user:"+u.Username, "two-factor sign-in reset by an administrator")
	s.redirect(w, r, "/users/"+strconv.FormatInt(u.ID, 10), "Two-factor sign-in reset. The user sets it up again at the next sign-in.")
}

// ---- own account

type accountData struct {
	Sessions []store.Session
	Current  string
	Codes    []string
	Tokens   []store.APIToken
	// Factors are the authenticator apps and security keys of the user (M1)
	Factors []store.Factor
	// Apps counts the authenticator apps among them (the last one stays)
	Apps     int
	NewToken string // shown once after it is created
	// LinkTokens are the tokens of EmailZit links (id → EmailZit's name)
	LinkTokens map[int64]string
}

func (s *Server) handleAccount(w http.ResponseWriter, r *http.Request) {
	s.showAccount(w, r, http.StatusOK, &accountData{}, "")
}

func (s *Server) showAccount(w http.ResponseWriter, r *http.Request, status int, d *accountData, errMsg string) {
	u := userFrom(r)
	list, err := s.store.UserSessions(r.Context(), u.ID)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	d.Sessions, d.Current = list, sessionFrom(r).Hash
	d.LinkTokens = s.linkTokenNames(r.Context())
	if u.TOTPEnabled {
		if d.Factors, err = s.store.Factors(r.Context(), u.ID); err != nil {
			s.serverError(w, r, err)
			return
		}
		for _, f := range d.Factors {
			if f.Kind == "totp" {
				d.Apps++
			}
		}
	}
	if d.Tokens, err = s.store.APITokens(r.Context(), u.ID); err != nil {
		s.serverError(w, r, err)
		return
	}
	p := &Page{Title: "My account", Nav: "account", Data: d}
	if errMsg != "" {
		p.Error = translate(s.lang(r, u), errMsg)
	}
	s.render(w, r, status, "account", p)
}

func (s *Server) handleAccountPassword(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r)
	// a password that must be changed is a temporary one the user may never
	// have seen (accounts from a cPanel import get a random one and arrive
	// through a one-time link): it is not asked for
	if !u.MustChangePassword {
		// blocked or throttled: refused before the password is checked
		if s.guardBlocked(r, u) {
			s.showAccount(w, r, http.StatusTooManyRequests, &accountData{}, errStepUpBlocked.Error())
			return
		}
		if err := s.verifyOwnPassword(r, u, r.FormValue("current")); errors.Is(err, errWrongPassword) {
			s.guard.fail(r.Context(), clientIP(r), panelOf(r), u.Username, "password change")
			s.showAccount(w, r, http.StatusBadRequest, &accountData{}, "The current password is wrong.")
			return
		} else if err != nil {
			s.showAccount(w, r, s.refusalStatus(w, err), &accountData{}, err.Error())
			return
		}
	} else if x := sessionFrom(r); x != nil && x.ActingAdmin != "" {
		// an administrator working in the customer panel does not choose
		// the customer's password
		s.forbidden(w, r)
		return
	}
	if r.FormValue("password") != r.FormValue("password2") {
		s.showAccount(w, r, http.StatusBadRequest, &accountData{}, "The passwords do not match.")
		return
	}
	if r.FormValue("password") == r.FormValue("current") {
		s.showAccount(w, r, http.StatusBadRequest, &accountData{}, "The new password must be different.")
		return
	}
	if err := s.store.SetPassword(r.Context(), u.ID, r.FormValue("password"), false, sessionFrom(r).Hash); err != nil {
		s.showAccount(w, r, http.StatusBadRequest, &accountData{}, storeErr(err))
		return
	}
	s.audit(r, "account.password", "user:"+u.Username, "password changed; other sessions ended")
	s.redirect(w, r, "/account", "Password changed. Your other sessions were signed out.")
}

// handleAccountRecovery makes new recovery codes; it needs a current
// authenticator code, so a forgotten open browser is not enough.
func (s *Server) handleAccountRecovery(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r)
	// blocked or throttled: refused before the code is checked
	if s.guardBlocked(r, u) {
		s.showAccount(w, r, http.StatusTooManyRequests, &accountData{}, errStepUpBlocked.Error())
		return
	}
	// D8: the code counts before it is checked, per user from every
	// address (the never-blocked ones too)
	done, allowed := s.guard.beginCode(r.Context(), clientIP(r), panelOf(r), u.Username)
	defer done()
	if !allowed {
		s.showAccount(w, r, http.StatusTooManyRequests, &accountData{}, errStepUpBlocked.Error())
		return
	}
	// M1: a code of any of the user's authenticator apps
	_, ok, err := s.store.VerifyTOTP(r.Context(), u.ID, r.FormValue("code"), s.now())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if !ok {
		s.guard.failCode(r.Context(), clientIP(r), panelOf(r), u.Username, "recovery codes")
		s.showAccount(w, r, http.StatusBadRequest, &accountData{}, "The code is wrong or was already used.")
		return
	}
	plain, hashed := auth.NewRecoveryCodes()
	if err := s.store.SetRecoveryCodes(r.Context(), u.ID, hashed); err != nil {
		s.serverError(w, r, err)
		return
	}
	s.audit(r, "2fa.recovery", "user:"+u.Username, "new recovery codes made; the old ones no longer work")
	s.showAccount(w, r, http.StatusOK, &accountData{Codes: plain}, "")
}

func (s *Server) handleAccountSignout(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r)
	list, err := s.store.UserSessions(r.Context(), u.ID)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	cur := sessionFrom(r).Hash
	n := 0
	for _, x := range list {
		if x.Hash != cur {
			_ = s.store.DeleteSession(r.Context(), x.Hash)
			n++
		}
	}
	s.audit(r, "account.signout", "user:"+u.Username, "signed out %d other sessions", n)
	s.redirect(w, r, "/account", "Your other sessions were signed out.")
}

// userTable is the argument of the usertable template.
type userTable struct {
	P     *Page
	Users []*store.User
}

func init() {
	funcs["userTable"] = func(p *Page, us []*store.User) userTable { return userTable{P: p, Users: us} }
}

// requestUserAdmin asks a second administrator to make u an active
// administrator (four-eyes approval); enable: the request also enables the
// user again (disabled now). Without it the approval changes only the
// role, so a user disabled after the request stays disabled.
func (s *Server) requestUserAdmin(r *http.Request, u *store.User, enable bool) (*store.Approval, error) {
	p := map[string]string{"user": strconv.FormatInt(u.ID, 10)}
	if enable {
		p["enable"] = "1"
	}
	return s.requestApproval(r, actionUserAdmin, "user:"+u.Username, "Make "+u.Username+" an administrator", p)
}
