package web

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/max-zit/hostzit/internal/auth"
	"github.com/max-zit/hostzit/internal/helper"
	"github.com/max-zit/hostzit/internal/store"
)

// Fixes of the 0.15 diff review.

// A name whose DNS lookup keeps failing for the moment postpones a renewal
// only while the certificate has more than 14 days left; then the name is
// left out, so the certificate itself does not run out.
func TestRenewalPostponeEnds(t *testing.T) {
	e, _, _, _ := logicEnv(t)
	ctx := context.Background()
	hs := e.srv.hostingSettings(ctx)
	now := time.Now()
	e.srv.SetClock(func() time.Time { return now })
	until := now.Add(20 * 24 * time.Hour)
	x := &store.Site{ID: 1, Domain: "shop.example.com", WWW: true, CertStatus: "ok", CertNotAfter: &until, CertNames: []string{"shop.example.com", "www.shop.example.com"}}
	e.srv.lookupHost = func(_ context.Context, host string) ([]string, error) {
		if strings.HasPrefix(host, "www.") {
			return nil, &net.DNSError{Err: "i/o timeout", Name: host, IsTimeout: true}
		}
		return []string{hs.IPv4}, nil
	}
	if _, _, err := e.srv.reachableNames(ctx, hs, x); err == nil {
		t.Fatal("20 days left: not postponed")
	}
	until = now.Add(10 * 24 * time.Hour)
	ok, missing, err := e.srv.reachableNames(ctx, hs, x)
	if err != nil || len(ok) != 1 || len(missing) != 1 || missing[0] != "www.shop.example.com" {
		t.Fatalf("10 days left: %v %v %v", ok, missing, err)
	}
}

// A site refused only by the account's certificate budget stays pending
// (no "failed", no six-hour wait); the CA is not asked.
func TestCertBudgetKeepsPending(t *testing.T) {
	e, _, c, _ := logicEnv(t)
	ctx := context.Background()
	hs := e.srv.hostingSettings(ctx)
	hs.ACME = "https://127.0.0.1:1/directory" // nothing may reach it
	hs.ServerName, hs.PanelURL = "", ""
	if err := e.st.SetSetting(ctx, settingHosting, hs); err != nil {
		t.Fatal(err)
	}
	e.srv.lookupHost = func(context.Context, string) ([]string, error) { return []string{hs.IPv4}, nil }
	sites, _ := e.st.Sites(ctx, c.ID)
	if len(sites) == 0 {
		t.Fatal("no site")
	}
	x := sites[0]
	x.AutoTLS = true
	if err := e.st.SaveSite(ctx, x); err != nil {
		t.Fatal(err)
	}
	for _, st := range []string{"", "failed"} {
		if err := e.st.SetCert(ctx, x.ID, st, "", nil, nil); err != nil {
			t.Fatal(err)
		}
		if st == "failed" {
			// a failed site is due again only after six hours
			e.srv.SetClock(func() time.Time { return time.Now().Add(7 * time.Hour) })
			e.st.SetClock(func() time.Time { return time.Now().Add(7 * time.Hour) })
		}
		e.srv.acmeMu.Lock()
		e.srv.certOrders = map[int64][]time.Time{}
		for range certOrdersPerHour {
			e.srv.certOrders[c.ID] = append(e.srv.certOrders[c.ID], e.srv.now())
		}
		e.srv.acmeMu.Unlock()
		e.srv.certRound(ctx)
		got, err := e.st.SiteByID(ctx, x.ID)
		if err != nil {
			t.Fatal(err)
		}
		if got.CertStatus != "pending" || !strings.Contains(got.CertError, "budget") {
			t.Fatalf("after %q: %q %q", st, got.CertStatus, got.CertError)
		}
		due, _ := e.st.CertsDue(ctx)
		found := false
		for _, d := range due {
			found = found || d.ID == x.ID
		}
		if !found {
			t.Fatalf("after %q: not due in the next round", st)
		}
	}
}

// After a failed connection to the mail server, the other notices of the
// round do not try it again (each would wait for the timeout); after the
// back-off they do.
func TestNoticeMailBackoff(t *testing.T) {
	e, _, c, _ := logicEnv(t)
	ctx := context.Background()
	if err := e.st.SetSetting(ctx, settingMail, MailSettings{Host: "smtp.example.test", Port: 587, Security: "starttls", From: "panel@example.test",
		Admins: []string{"a@example.test", "b@example.test"}}); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	e.srv.SetClock(func() time.Time { return now })
	tries := 0
	down := true
	e.srv.mailHook = func(context.Context, []string, string, string) error {
		tries++
		if down {
			return &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("connection refused")}
		}
		return nil
	}
	for _, k := range []string{"disk:a", "disk:b", "disk:c"} {
		e.srv.notify(ctx, k, c, "Disk", "full")
	}
	if tries != 1 {
		t.Fatalf("%d connection attempts in one round", tries)
	}
	down = false
	now = now.Add(mailBackoff + time.Second)
	e.srv.notify(ctx, "disk:d", c, "Disk", "full")
	if tries != 3 {
		t.Fatalf("after the back-off: %d attempts", tries)
	}
	// a refused address is no connection failure
	if mailConnFailure(errors.New("550 no such user")) || !mailConnFailure(&net.OpError{Op: "dial", Err: errors.New("x")}) {
		t.Fatal("mailConnFailure")
	}
}

// customer.delete has the long time limit; two deletions of the same
// customer run one after the other (the second finds it gone); the
// approval and the audit entry are written even when the job ran out of
// time.
func TestCustomerDeleteJob(t *testing.T) {
	if helper.OpTimeout("customer.delete") != helper.LongOpTimeout {
		t.Fatal("customer.delete without the long time limit")
	}
	e, _, c, sc := logicEnv(t)
	ctx := context.Background()
	j1, err1 := e.srv.startCustomerDelete("test", "local", c, nil)
	j2, err2 := e.srv.startCustomerDelete("test", "local", c, nil)
	if err1 != nil || err2 != nil {
		t.Fatal(err1, err2)
	}
	e.srv.jobs.Wait()
	ok, gone := 0, 0
	for _, id := range []string{j1.ID, j2.ID} {
		j, err := e.st.JobByID(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		switch {
		case j.Status == "done":
			ok++
		case strings.Contains(j.Error, "already deleted"):
			gone++
		default:
			t.Fatalf("job %+v", j)
		}
	}
	if ok != 1 || gone != 1 {
		t.Fatalf("%d done, %d already gone", ok, gone)
	}
	if n := sc.called("account.delete"); n != 1 {
		t.Fatalf("account deleted %d times", n)
	}

	// out of time: the approval still records the result
	e2, a2, _, _ := logicEnv(t)
	a2.ok("/customers/new", url.Values{"username": {"slow"}, "package": {"1"}, "password": {"slow password 123"}})
	c2, err := e2.st.CustomerByRef(ctx, "slow")
	if err != nil {
		t.Fatal(err)
	}
	ap := &store.Approval{Action: "customer.delete", Target: "customer:slow", Summary: "delete", RequestedBy: "other"}
	if err := e2.st.RequestApproval(ctx, ap); err != nil {
		t.Fatal(err)
	}
	if _, err := e2.st.DecideApproval(ctx, ap.ID, "test", true); err != nil {
		t.Fatal(err)
	}
	e2.srv.jobTimeout = time.Nanosecond
	if _, err := e2.srv.startCustomerDelete("test", "local", c2, func(rctx context.Context, derr error) {
		_ = e2.st.FinishApproval(rctx, ap.ID, derr)
	}); err != nil {
		t.Fatal(err)
	}
	e2.srv.jobs.Wait()
	list, _ := e2.st.Approvals(ctx)
	for _, x := range list {
		if x.ID == ap.ID && x.Status == "approved" {
			t.Fatalf("approval not finished: %+v", x)
		}
	}
}

// Under four-eyes approval a new administrator (created, promoted) waits
// for a second administrator; saving "four-eyes off" again while one
// request waits saves the rest and keeps one request.
func TestFourEyesNewAdmin(t *testing.T) {
	e, a, _, _ := logicEnv(t)
	ctx := context.Background()
	a.ok("/users", url.Values{"username": {"second"}, "password": {"second admin pw 1"}, "role": {"admin"}})
	sec := url.Values{"session_hours": {"8"}, "idle_minutes": {"30"}, "max_attempts": {"5"}, "window_minutes": {"15"}, "block_minutes": {"30"}, "four_eyes": {"on"}}
	a.ok("/settings/security", sec)

	a.ok("/users", url.Values{"username": {"helper1"}, "password": {"helper1 password 1"}, "role": {"admin"}})
	h1 := userNamed(t, e, "helper1")
	if h1.Role != store.RoleOperator {
		t.Fatalf("created as %+v", h1)
	}
	a.ok("/users", url.Values{"username": {"op1"}, "password": {"op1 password 123"}, "role": {"operator"}})
	op := userNamed(t, e, "op1")
	a.ok("/users/"+itoa(op.ID), url.Values{"display_name": {"Op"}, "role": {"admin"}, "email": {""}})
	op = userNamed(t, e, "op1")
	if op.Role != store.RoleOperator || op.DisplayName != "Op" {
		t.Fatalf("promoted alone: %+v", op)
	}
	list, _ := e.st.Approvals(ctx)
	n := 0
	for _, x := range list {
		if x.Action == actionUserAdmin && x.Status == "pending" {
			n++
		}
	}
	if n != 2 {
		t.Fatalf("approvals %+v", list)
	}

	// four-eyes off twice: one request, the second save goes through
	sec.Del("four_eyes")
	a.ok("/settings/security", sec)
	sec.Set("session_hours", "9")
	a.ok("/settings/security", sec)
	if got := e.srv.security(ctx); got.SessionHours != 9 || !got.FourEyes {
		t.Fatalf("security %+v", got)
	}
	list, _ = e.st.Approvals(ctx)
	n = 0
	for _, x := range list {
		if x.Action == actionFourEyesOff && x.Status == "pending" {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("%d four-eyes-off requests", n)
	}

	// the second administrator approves: op1 becomes an administrator
	b := e.client(e.admin.URL)
	b.ok("/login", url.Values{"username": {"second"}, "password": {"second admin pw 1"}})
	b.ok("/account/password", url.Values{"current": {"second admin pw 1"}, "password": {"second admin pw 2"}, "password2": {"second admin pw 2"}})
	for _, x := range list {
		if x.Action == actionUserAdmin && x.Target == "user:op1" {
			b.ok("/approvals/"+itoa(x.ID)+"/approve", url.Values{})
		}
	}
	if op = userNamed(t, e, "op1"); op.Role != store.RoleAdmin || op.Disabled {
		t.Fatalf("after approval: %+v", op)
	}
}

func userNamed(t *testing.T, e *env, name string) *store.User {
	t.Helper()
	us, err := e.st.Users(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, u := range us {
		if u.Username == name {
			return u
		}
	}
	t.Fatalf("no user %s", name)
	return nil
}

// A moved account's password hash may not cost more than this server's
// own; sign-ins from the server itself may use the reserved hashing slot.
func TestImportedHashCapAndReservedSlot(t *testing.T) {
	e, _, c, _ := logicEnv(t)
	ctx := context.Background()
	own, _ := e.st.PasswordHash(ctx, c.UserID)
	costly := strings.Replace(own, "m=65536,", "m=2097152,", 1)
	if costly == own {
		t.Fatalf("hash %s", own)
	}
	if err := e.st.SetPasswordHash(ctx, c.UserID, costly); err == nil {
		t.Fatal("costly hash stored")
	}
	if err := e.st.SetPasswordHash(ctx, c.UserID, own); err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodPost, "/login", nil)
	r.RemoteAddr = "127.0.0.1:5555"
	release := auth.TakeSlotsForTesting(auth.MaxConcurrentHashes - 1)
	defer release()
	if _, err := e.st.CheckPassword(e.srv.hashCtx(r), "shop", "shop password 123"); err != nil {
		t.Fatalf("the server itself did not get the reserved slot: %v", err)
	}
}

// Restore points of a deleted customer whose removal failed are removed by
// the hourly clean-up once it works.
func TestDropRetried(t *testing.T) {
	e, a, hook := leftoverEnv(t)
	ctx := context.Background()
	if err := e.st.SetSetting(ctx, settingRemoteBackup, RemoteBackup{Enabled: true, Dest: helper.RemoteDest{Type: "local", Path: "/var/backups/hostzit"}}); err != nil {
		t.Fatal(err)
	}
	a.ok("/customers/new", url.Values{"username": {"dropme"}, "package": {"1"}, "password": {"drop me 1234567"}})
	c := e.customer("dropme")
	fail := true
	hook.set(func(op string) (any, error, bool) {
		if op == "rbackup.drop" && fail {
			return nil, &helper.UserError{Msg: "repository locked"}, true
		}
		if strings.HasPrefix(op, "rbackup.") {
			return nil, nil, true
		}
		return nil, nil, false
	})
	if err := e.srv.deleteAccount(ctx, "test", c); err != nil {
		t.Fatal(err)
	}
	e.srv.Wait()
	var q []queuedDrop
	_ = e.st.GetSetting(ctx, settingDropQueue, &q)
	if len(q) != 1 || q[0].Customer != c.UUID || !strings.Contains(q[0].Error, "locked") {
		t.Fatalf("queue %+v", q)
	}
	// still failing: kept, tries counted
	e.srv.retryDrops(ctx)
	_ = e.st.GetSetting(ctx, settingDropQueue, &q)
	if len(q) != 1 || q[0].Tries != 2 {
		t.Fatalf("after a failed retry %+v", q)
	}
	fail = false
	e.srv.leftoverRound(ctx)
	q = nil
	_ = e.st.GetSetting(ctx, settingDropQueue, &q)
	if len(q) != 0 {
		t.Fatalf("not removed: %+v", q)
	}
	if n := len(hook.called("rbackup.drop ")); n != 3 {
		t.Fatalf("%d drops", n)
	}
}

// A move's import that ended with problems: a source before 0.15 (which
// knows only done/failed) reads "failed" and keeps its account running; a
// source that announces "problems" reads it.
func TestTransferJobStatusForOldSources(t *testing.T) {
	e, a, _ := apiFixture(t)
	ctx := context.Background()
	tok := e.makeToken(a, "move", "customers:read", "customers:write")
	j, err := e.st.CreateJob(ctx, "transfer.import", nil, "x")
	if err != nil {
		t.Fatal(err)
	}
	if err := e.st.FinishJob(ctx, j.ID, &store.JobProblems{Problems: []string{"database shop_wp: not imported"}}); err != nil {
		t.Fatal(err)
	}
	get := func(states string) map[string]any {
		req, _ := http.NewRequest(http.MethodGet, e.admin.URL+"/api/v1/jobs/"+j.ID, nil)
		req.Header.Set("Authorization", "Bearer "+tok)
		if states != "" {
			req.Header.Set(jobStatesHeader, states)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var out map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&out)
		return out
	}
	if out := get(""); out["status"] != "failed" || !strings.Contains(fmt.Sprint(out["error"]), "keeps running") {
		t.Fatalf("old source: %v", out)
	}
	if out := get("done failed problems"); out["status"] != "problems" {
		t.Fatalf("new source: %v", out)
	}
	// other jobs keep "problems"
	j2, _ := e.st.CreateJob(ctx, "import.hostzit", nil, "y")
	_ = e.st.FinishJob(ctx, j2.ID, &store.JobProblems{Problems: []string{"x"}})
	j = j2
	if out := get(""); out["status"] != "problems" {
		t.Fatalf("other job: %v", out)
	}
}

// Approving "make X an administrator" changes only the role: a user an
// administrator disabled after the request stays disabled, a request that
// was itself to enable a disabled user again enables, and a user deleted
// since is not made again.
func TestFourEyesApprovalKeepsALaterBlock(t *testing.T) {
	e, a, _, _ := logicEnv(t)
	ctx := context.Background()
	a.ok("/users", url.Values{"username": {"second"}, "password": {"second admin pw 1"}, "role": {"admin"}})
	sec := url.Values{"session_hours": {"8"}, "idle_minutes": {"30"}, "max_attempts": {"5"}, "window_minutes": {"15"}, "block_minutes": {"30"}, "four_eyes": {"on"}}
	a.ok("/settings/security", sec)
	b := e.client(e.admin.URL)
	b.ok("/login", url.Values{"username": {"second"}, "password": {"second admin pw 1"}})
	b.ok("/account/password", url.Values{"current": {"second admin pw 1"}, "password": {"second admin pw 2"}, "password2": {"second admin pw 2"}})
	approve := func(user string) {
		t.Helper()
		list, _ := e.st.Approvals(ctx)
		for _, x := range list {
			if x.Action == actionUserAdmin && x.Target == "user:"+user && x.Status == "pending" {
				_, _, _ = b.post("/approvals/"+itoa(x.ID)+"/approve", url.Values{})
				return
			}
		}
		t.Fatalf("no pending request for %s: %+v", user, list)
	}

	// 1. promotion asked, then the user is disabled: approved, still disabled
	a.ok("/users", url.Values{"username": {"op2"}, "password": {"op2 password 123"}, "role": {"operator"}})
	op := userNamed(t, e, "op2")
	a.ok("/users/"+itoa(op.ID), url.Values{"display_name": {"Op"}, "role": {"admin"}, "email": {""}})
	a.ok("/users/"+itoa(op.ID), url.Values{"display_name": {"Op"}, "role": {"operator"}, "disabled": {"1"}, "email": {""}})
	if op = userNamed(t, e, "op2"); !op.Disabled {
		t.Fatalf("not disabled: %+v", op)
	}
	approve("op2")
	if op = userNamed(t, e, "op2"); op.Role != store.RoleAdmin || !op.Disabled {
		t.Fatalf("the approval enabled a user disabled since the request: %+v", op)
	}

	// 2. a disabled user asked to be enabled again as an administrator:
	// the approval enables
	a.ok("/users", url.Values{"username": {"op3"}, "password": {"op3 password 123"}, "role": {"operator"}})
	op3 := userNamed(t, e, "op3")
	a.ok("/users/"+itoa(op3.ID), url.Values{"display_name": {"Op3"}, "role": {"operator"}, "disabled": {"1"}, "email": {""}})
	a.ok("/users/"+itoa(op3.ID), url.Values{"display_name": {"Op3"}, "role": {"admin"}, "email": {""}})
	if op3 = userNamed(t, e, "op3"); op3.Role != store.RoleOperator || !op3.Disabled {
		t.Fatalf("enabled as an administrator alone: %+v", op3)
	}
	approve("op3")
	if op3 = userNamed(t, e, "op3"); op3.Role != store.RoleAdmin || op3.Disabled {
		t.Fatalf("an approved enable did not enable: %+v", op3)
	}

	// 3. the user is gone by the time of the approval: refused, not made
	a.ok("/users", url.Values{"username": {"op4"}, "password": {"op4 password 123"}, "role": {"operator"}})
	op4 := userNamed(t, e, "op4")
	a.ok("/users/"+itoa(op4.ID), url.Values{"display_name": {"Op4"}, "role": {"admin"}, "email": {""}})
	if _, err := e.st.Pool().Exec(ctx, `DELETE FROM users WHERE id=$1`, op4.ID); err != nil {
		t.Fatal(err)
	}
	approve("op4")
	if _, err := e.st.UserByID(ctx, op4.ID); err == nil {
		t.Fatal("a deleted user came back")
	}
	list, _ := e.st.Approvals(ctx)
	for _, x := range list {
		if x.Target == "user:op4" && x.Status != "failed" {
			t.Fatalf("the approval of a deleted user does not read as failed: %+v", x)
		}
	}
}

// A deletion holds the customer's status lock for as long as the account
// takes to delete: a status change meanwhile is refused at once (panel
// flash, API 409) instead of hanging; with no deletion running a change
// that meets a short lock waits for it and goes through.
func TestStatusChangeDuringDeletion(t *testing.T) {
	e, a, c, _ := logicEnv(t)
	ctx := context.Background()
	tok := e.makeToken(a, "billing", "customers:write")
	unlock := e.srv.lockStatus(c.ID)
	done := e.srv.markDeleting(c.ID)
	start := time.Now()
	_, _, loc := a.post("/customers/"+itoa(c.ID)+"/status", url.Values{"status": {"suspended"}, "reason": {"admin"}})
	if page := a.page(loc); !strings.Contains(page, "A deletion of this customer is running") {
		t.Fatalf("no flash about the running deletion at %s", loc)
	}
	if st, out, _ := e.apiCall(tok, http.MethodPost, "/api/v1/customers/shop/suspend", nil); st != http.StatusConflict || !strings.Contains(out["_body"].(string), "deletion of this customer is running") {
		t.Fatalf("API during a deletion: %d %v", st, out["_body"])
	}
	if time.Since(start) > 10*time.Second {
		t.Fatalf("the refusals waited %v", time.Since(start))
	}
	if cur, _ := e.st.CustomerByID(ctx, c.ID); cur.Status != store.StatusActive {
		t.Fatalf("status changed during the deletion: %s", cur.Status)
	}
	// a short hold by another status change: waited for, then done
	done()
	go func() { time.Sleep(200 * time.Millisecond); unlock() }()
	if err := e.srv.setStatus(ctx, "test", c, store.StatusSuspended, "admin"); err != nil {
		t.Fatalf("a change behind a short lock: %v", err)
	}
	if cur, _ := e.st.CustomerByID(ctx, c.ID); cur.Status != store.StatusSuspended {
		t.Fatalf("status %s", cur.Status)
	}
}

// leftOutHelper answers db.import like a helper that left objects out.
type leftOutHelper struct{ Helper }

func (h leftOutHelper) CallAs(ctx context.Context, by, reqID, op string, args, result any) error {
	if op != "db.import" {
		return h.Helper.CallAs(ctx, by, reqID, op, args, result)
	}
	if r, ok := result.(*helper.DBImportResult); ok {
		*r = helper.DBImportResult{LeftOut: []string{"trigger orders_bi", "view big_orders"}, File: "hostzit-left-out-shop_wp.sql"}
	}
	return nil
}

// The objects an import left out are named in the job's notes, with the
// file that holds their statements; the database itself counts as loaded.
func TestImportNotesLeftOutObjects(t *testing.T) {
	e, _, c, _ := logicEnv(t)
	e.srv.help = leftOutHelper{e.hp}
	rep := &ImportReport{}
	if err := e.srv.importDB(context.Background(), "test", c, "shop_wp", ".hz-import/mysql-shop_wp.sql", rep); err != nil {
		t.Fatal(err)
	}
	if len(rep.Problems) != 0 || len(rep.Notes) != 1 || !strings.Contains(rep.Notes[0], "trigger orders_bi, view big_orders") || !strings.Contains(rep.Notes[0], "~/hostzit-left-out-shop_wp.sql") {
		t.Fatalf("report %+v", rep)
	}
}
