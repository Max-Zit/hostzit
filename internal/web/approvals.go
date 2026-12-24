package web

import (
	"context"
	"errors"
	"net/http"
	"strconv"

	"github.com/max-zit/hostzit/internal/store"
)

// Four-eyes approval: with the setting on, deleting or terminating a
// customer and deleting a package wait until a second administrator
// approves them.

func init() {
	adminExtra = append(adminExtra, func(s *Server, mux *http.ServeMux, app, write, admin func(string, http.HandlerFunc)) {
		admin("GET /approvals", s.handleApprovals)
		admin("POST /approvals/{id}/approve", s.handleApprovalDecide(true))
		admin("POST /approvals/{id}/reject", s.handleApprovalDecide(false))
	})
}

// fourEyes reports whether an action must wait for a second administrator.
func (s *Server) fourEyes(ctx context.Context) bool { return s.security(ctx).FourEyes }

// askApproval stores the request and tells the administrator.
func (s *Server) askApproval(w http.ResponseWriter, r *http.Request, back, action, target, summary string, params map[string]string) {
	if _, err := s.requestApproval(r, action, target, summary, params); err != nil {
		s.redirectErr(w, r, back, storeErr(err))
		return
	}
	s.redirect(w, r, back, "A second administrator must approve this. It is listed under Approvals.")
}

// actionFourEyesOff turns four-eyes approval off: that too waits for a
// second administrator, or one administrator could turn it off and then
// delete alone.
const actionFourEyesOff = "settings.four_eyes_off"

// actionUserAdmin makes a user an active administrator (created as one,
// promoted, or enabled again): under four-eyes approval a single
// administrator cannot add a second one who then approves alone.
const actionUserAdmin = "user.admin"

// runApproved does an approved action.
func (s *Server) runApproved(ctx context.Context, by string, a *store.Approval) error {
	switch a.Action {
	case "customer.delete", "customer.terminate":
		id, _ := strconv.ParseInt(a.Params["customer"], 10, 64)
		c, err := s.store.CustomerByID(ctx, id)
		if err != nil {
			return err
		}
		if a.Action == "customer.delete" {
			return s.deleteAccount(ctx, by, c)
		}
		return s.setStatus(ctx, by, c, store.StatusTerminated, a.Params["reason"])
	case "package.delete":
		id, _ := strconv.ParseInt(a.Params["package"], 10, 64)
		return s.store.DeletePackage(ctx, id)
	case actionUserAdmin:
		id, _ := strconv.ParseInt(a.Params["user"], 10, 64)
		// a user deleted since the request is not made again (ErrNotFound)
		u, err := s.store.UserByID(ctx, id)
		if err != nil {
			return err
		}
		// Only the role changes. A user disabled SINCE the request stays
		// disabled: approving a promotion must not undo another
		// administrator's later block. Only a request that was itself to
		// enable a disabled user again ("enable") enables.
		disabled := u.Disabled && a.Params["enable"] != "1"
		return s.store.UpdateUser(ctx, u.ID, u.DisplayName, store.RoleAdmin, disabled)
	case actionFourEyesOff:
		x := s.security(ctx)
		x.FourEyes = false
		return s.store.SetSetting(ctx, settingSecurity, x)
	}
	return errors.New("unknown action")
}

type approvalsData struct {
	List []*store.Approval
	Me   string
}

func (s *Server) handleApprovals(w http.ResponseWriter, r *http.Request) {
	list, err := s.store.Approvals(r.Context())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.render(w, r, http.StatusOK, "approvals", &Page{Title: "Approvals", Nav: "approvals", Data: &approvalsData{List: list, Me: userFrom(r).Username}})
}

func (s *Server) handleApprovalDecide(approve bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, _ := pathID(r, "id")
		by := userFrom(r).Username
		a, err := s.store.DecideApproval(r.Context(), id, by, approve)
		if err != nil {
			s.redirectErr(w, r, "/approvals", storeErr(err))
			return
		}
		if !approve {
			s.audit(r, "approval.reject", a.Target, "%s rejected (asked by %s)", a.Summary, a.RequestedBy)
			s.redirect(w, r, "/approvals", "Rejected.")
			return
		}
		by = by + " (approved, asked by " + a.RequestedBy + ")"
		if a.Action == "customer.delete" {
			// a deletion runs in the background with its own context (a
			// large account takes long; a closed tab must not stop it)
			id, _ := strconv.ParseInt(a.Params["customer"], 10, 64)
			c, err := s.store.CustomerByID(r.Context(), id)
			if err == nil {
				ip := clientIP(r)
				_, err = s.startCustomerDelete(by, ip, c, func(ctx context.Context, derr error) {
					_ = s.store.FinishApproval(ctx, a.ID, derr)
					_ = s.store.Audit(ctx, by, ip, "approval.approve", a.Target, a.Summary+" approved (asked by "+a.RequestedBy+"): "+errText(derr))
				})
			}
			if err != nil {
				_ = s.store.FinishApproval(r.Context(), a.ID, err)
				s.audit(r, "approval.approve", a.Target, "%s approved (asked by %s): %v", a.Summary, a.RequestedBy, errText(err))
				s.redirectErr(w, r, "/approvals", storeErr(err))
				return
			}
			s.redirect(w, r, "/approvals", "Approved. The deletion runs in the background; the result is in the job list and the audit log.")
			return
		}
		err = s.runApproved(r.Context(), by, a)
		_ = s.store.FinishApproval(r.Context(), a.ID, err)
		s.audit(r, "approval.approve", a.Target, "%s approved (asked by %s): %v", a.Summary, a.RequestedBy, errText(err))
		if err != nil {
			s.redirectErr(w, r, "/approvals", storeErr(err))
			return
		}
		s.redirect(w, r, "/approvals", "Approved and done.")
	}
}

func errText(err error) string {
	if err == nil {
		return "done"
	}
	return err.Error()
}

// requestApproval stores a pending action of the signed-in user (the panel
// or the token owner of the API: that user cannot approve it), writes the
// audit entry and tells the administrators.
func (s *Server) requestApproval(r *http.Request, action, target, summary string, params map[string]string) (*store.Approval, error) {
	// the user asks (the token owner for the API), so that user cannot
	// approve it; without one (never on these routes) the API actor
	by := apiActor(r)
	if u := userFrom(r); u != nil {
		by = u.Username
	}
	a := &store.Approval{Action: action, Target: target, Summary: summary, Params: params, RequestedBy: by}
	if err := s.store.RequestApproval(r.Context(), a); err != nil {
		return nil, err
	}
	if apiToken(r) != nil {
		s.apiAudit(r, "approval.request", target, "%s: %s", action, summary)
	} else {
		s.audit(r, "approval.request", target, "%s: %s", action, summary)
	}
	s.notify(r.Context(), "approval:"+strconv.FormatInt(a.ID, 10), nil, "HostZit: approval needed", by+" asks for: "+summary+"\n\nApprove or reject it in the admin panel under Approvals.\n")
	return a, nil
}
