package web

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/max-zit/hostzit/internal/store"
)

// R-V2: every path that saves the network settings keeps the customer
// panel open to everyone when its list is empty (it used the management
// list type, which allowed only loopback until a restart).
func TestSaveNetworkKeepsCustomerPanelOpen(t *testing.T) {
	e := newEnv(t)
	a := e.setupAdmin()
	ctx := context.Background()
	public := netip.MustParseAddr("198.51.100.7")
	if !e.srv.PanelACL.Allows(public) {
		t.Fatal("customer panel closed at start")
	}
	// 1. the network form
	a.ok("/settings/network", url.Values{"admin_listen": {":8442"}, "admin_allowed": {"127.0.0.0/8\n::1/128"}, "panel_listen": {":8443"}, "panel_allowed": {""}})
	if !e.srv.PanelACL.Allows(public) {
		t.Fatal("network form: customer panel allows only loopback now")
	}
	// 2. EmailZit pairing adds its addresses to the admin port
	added, err := e.srv.allowAdminAddresses(ctx, []string{"203.0.113.5"})
	if err != nil || len(added) != 1 {
		t.Fatal(added, err)
	}
	if !e.srv.PanelACL.Allows(public) {
		t.Fatal("EmailZit pairing: customer panel allows only loopback now")
	}
	if !e.srv.AdminACL.Allows(netip.MustParseAddr("203.0.113.5")) {
		t.Fatal("EmailZit address not allowed on the admin port")
	}
	// 3. unlink takes them back
	e.srv.removeAdminAddresses(ctx, added, "")
	if !e.srv.PanelACL.Allows(public) {
		t.Fatal("EmailZit unlink: customer panel allows only loopback now")
	}
	if e.srv.AdminACL.Allows(netip.MustParseAddr("203.0.113.5")) {
		t.Fatal("EmailZit address still allowed on the admin port")
	}
	// a non-empty list still limits the customer panel
	a.ok("/settings/network", url.Values{"admin_listen": {":8442"}, "admin_allowed": {"127.0.0.0/8\n::1/128"}, "panel_listen": {":8443"}, "panel_allowed": {"192.0.2.0/24"}})
	if e.srv.PanelACL.Allows(public) || !e.srv.PanelACL.Allows(netip.MustParseAddr("192.0.2.9")) {
		t.Fatal("customer panel list not applied")
	}
}

// R-V3: a failed account apply does not stop the suspension of the
// websites and the timers; the errors come back together.
func TestSetStatusContinuesAfterAccountError(t *testing.T) {
	e, _, c, sc := logicEnv(t)
	ctx := context.Background()
	if err := e.st.AddCronJob(ctx, &store.CronJob{CustomerID: c.ID, Schedule: "*/15 * * * *", Command: "php -v", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	sc.fail = func(op, _ string) error {
		if op == "account.apply" {
			return errors.New("home broken")
		}
		return nil
	}
	sc.calls = nil
	err := e.srv.setStatus(ctx, "test", c, store.StatusSuspended, "unpaid")
	if err == nil || !strings.Contains(err.Error(), "home broken") {
		t.Fatalf("error lost: %v", err)
	}
	if sc.called(`site.apply`) == 0 || sc.called(`cron.apply {"account":"shop"`) != 1 {
		t.Fatalf("sites or cron skipped: %v", sc.calls)
	}
}

// opHelper answers chosen helper operations itself (answer reports whether
// it did) and passes the rest on.
type opHelper struct {
	next   Helper
	mu     sync.Mutex
	calls  []string
	answer func(op, args string, result any) (bool, error)
}

func (o *opHelper) CallAs(ctx context.Context, by, reqID, op string, args, result any) error {
	b, _ := json.Marshal(args)
	o.mu.Lock()
	o.calls = append(o.calls, op+" "+string(b))
	o.mu.Unlock()
	if o.answer != nil {
		if done, err := o.answer(op, string(b), result); done {
			return err
		}
	}
	return o.next.CallAs(ctx, by, reqID, op, args, result)
}

func (o *opHelper) called(prefix string) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	for _, c := range o.calls {
		if strings.HasPrefix(c, prefix) {
			return true
		}
	}
	return false
}

// R-V4: a database that does not load makes the import "done with
// problems"; the unpacked archive stays; the job is stored so.
func TestImportDatabaseFailureIsAProblem(t *testing.T) {
	e, _, _, _ := logicEnv(t)
	ctx := context.Background()
	oh := &opHelper{next: e.hp, answer: func(op, args string, result any) (bool, error) {
		switch {
		case op == "import.stage":
			return true, nil
		case op == "db.import":
			return true, errors.New("this database dump is not imported: the dump switches to another database")
		case op == "files" && strings.Contains(args, `"op":"list"`):
			return true, nil
		case op == "files" && strings.Contains(args, `"op":"delete"`):
			return true, nil
		}
		return false, nil
	}}
	e.srv.help = oh
	m := &Manifest{Product: "hostzit", Package: "p", Customer: map[string]string{"username": "moved"}, Databases: []string{"moved_wp"}}
	rep, c, err := e.srv.importHostZit(ctx, "test", "hostzit-20261224-101010-abcdef.tar.gz", "moved", 0, m, true)
	if err != nil || c == nil {
		t.Fatal(err)
	}
	if len(rep.Problems) != 1 || !strings.Contains(rep.Problems[0], "moved_wp") {
		t.Fatalf("problems %v", rep.Problems)
	}
	if oh.called(`files {"account":"moved","req":{"op":"delete"`) {
		t.Fatal("the unpacked archive was deleted although a database did not load")
	}
	var p *store.JobProblems
	if !errors.As(rep.result(), &p) {
		t.Fatalf("result %v", rep.result())
	}
	j, _ := e.st.CreateJob(ctx, "import.hostzit", nil, "x")
	if err := e.st.FinishJob(ctx, j.ID, rep.result()); err != nil {
		t.Fatal(err)
	}
	if j, _ = e.st.JobByID(ctx, j.ID); j.Status != "problems" || !strings.Contains(j.Error, "moved_wp") {
		t.Fatalf("job %+v", j)
	}
	// without problems the archive is removed
	oh.answer = func(op, args string, result any) (bool, error) {
		switch {
		case op == "import.stage", op == "db.import", op == "files" && (strings.Contains(args, `"op":"list"`) || strings.Contains(args, `"op":"delete"`)):
			return true, nil
		}
		return false, nil
	}
	m.Customer["username"], m.Databases = "moved2", []string{"moved2_wp"}
	if rep, _, err = e.srv.importHostZit(ctx, "test", "hostzit-20261224-101010-abcdef.tar.gz", "moved2", 0, m, true); err != nil || len(rep.Problems) != 0 {
		t.Fatal(err, rep.Problems)
	}
	if !oh.called(`files {"account":"moved2","req":{"op":"delete"`) {
		t.Fatal("archive kept without problems")
	}
}

// fakeTarget is a HostZit target for moves: it records the tokens it
// received and finishes the import with the given job status.
func fakeTarget(t *testing.T, jobStatus string, tokens *[]string, mu *sync.Mutex) (*httptest.Server, string) {
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		*tokens = append(*tokens, r.Method+" "+r.URL.Path+" "+r.Header.Get("Authorization"))
		mu.Unlock()
		switch {
		case r.URL.Path == "/api/v1/zit/info":
			_, _ = w.Write([]byte(`{"product":"hostzit","version":"0.15.0"}`))
		case r.URL.Path == "/api/v1/packages":
			_, _ = w.Write([]byte(`{"items":[{"slug":"p"}]}`))
		case strings.HasPrefix(r.URL.Path, "/api/v1/customers/"):
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":{"message":"not found"}}`))
		case strings.HasSuffix(r.URL.Path, "/import"):
			w.WriteHeader(http.StatusAccepted)
			_, _ = w.Write([]byte(`{"job_id":"j1"}`))
		case r.URL.Path == "/api/v1/jobs/j1":
			_, _ = w.Write([]byte(`{"status":"` + jobStatus + `","error":"database shop_wp: import failed"}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(ts.Close)
	sum := sha256.Sum256(ts.Certificate().Raw)
	return ts, hex.EncodeToString(sum[:])
}

// R-S9: the token goes to the target only after the administrator
// confirmed the fingerprint; a changed certificate is refused.
func TestTransferFingerprintBeforeToken(t *testing.T) {
	_, a, c, _ := logicEnv(t)
	var mu sync.Mutex
	var seen []string
	ts, fp := fakeTarget(t, "done", &seen, &mu)
	path := "/customers/" + strconv.FormatInt(c.ID, 10) + "/transfer/check"
	st, page, _ := a.post(path, url.Values{"url": {ts.URL}, "token": {"hzt_secret"}, "suspend": {"1"}})
	if st != http.StatusOK || !strings.Contains(page, fp) || !strings.Contains(page, "The fingerprint is right") {
		t.Fatalf("step 1: %d %s", st, firstLine(page))
	}
	mu.Lock()
	n := len(seen)
	mu.Unlock()
	if n != 0 {
		t.Fatalf("the target got requests before the confirmation: %v", seen)
	}
	// a fingerprint that is not the target's: refused, still no token
	st, _, loc := a.post(path, url.Values{"url": {ts.URL}, "token": {"hzt_secret"}, "fingerprint": {strings.Repeat("ab", 32)}})
	if st != http.StatusSeeOther || flashErr(a, loc) == "" {
		t.Fatalf("wrong fingerprint: %d %s", st, loc)
	}
	mu.Lock()
	n = len(seen)
	mu.Unlock()
	if n != 0 {
		t.Fatalf("the token went to an unconfirmed target: %v", seen)
	}
	// confirmed: now the checks run with the token
	st, page, _ = a.post(path, url.Values{"url": {ts.URL}, "token": {"hzt_secret"}, "fingerprint": {fp}, "suspend": {"1"}})
	if st != http.StatusOK || !strings.Contains(page, "/transfer\"") || !strings.Contains(page, "0.15.0") {
		t.Fatalf("step 2: %d %s", st, firstLine(page))
	}
	mu.Lock()
	defer mu.Unlock()
	if len(seen) == 0 || !strings.Contains(seen[0], "Bearer hzt_secret") {
		t.Fatalf("calls %v", seen)
	}
}

// R-V4: a target that finished "with problems" never gets the source
// account suspended.
func TestTransferProblemsKeepsSourceRunning(t *testing.T) {
	if testing.Short() {
		t.Skip("waits for the target's job")
	}
	e, _, c, _ := logicEnv(t)
	var mu sync.Mutex
	var seen []string
	ts, fp := fakeTarget(t, "problems", &seen, &mu)
	e.srv.help = &opHelper{next: e.hp, answer: func(op, args string, result any) (bool, error) {
		switch op {
		case "backup.transfer":
			return true, json.Unmarshal([]byte(`{"name":"hostzit-20261224-101010-abcdef.tar.gz"}`), result)
		case "transfer.send":
			return true, nil
		}
		return false, nil
	}}
	err := e.srv.transferAccount(context.Background(), "test", c, ts.URL, "hzt_secret", fp, true)
	var p *store.JobProblems
	if !errors.As(err, &p) || !strings.Contains(err.Error(), "not suspended") {
		t.Fatalf("err %v", err)
	}
	if x, _ := e.st.CustomerByID(context.Background(), c.ID); x.Status != store.StatusActive {
		t.Fatalf("source suspended: %s", x.Status)
	}
}

// R-N1: the link's health looks at the owner of HostZit's token; its
// refused token never blocks EmailZit's address; the owner's user page
// warns before the owner is disabled or demoted.
func TestEmailZitLinkTokenOwner(t *testing.T) {
	e := newEnv(t)
	a := e.setupAdmin()
	ctx := context.Background()
	f := newFakeEZ(t, nil)
	f.addresses = []string{"127.0.0.1", "192.0.2.50"}
	pairEmailZit(t, a, f)
	l := firstLink(e)
	tok, err := e.st.APIToken(ctx, l.DNSTokenID)
	if err != nil {
		t.Fatal(err)
	}
	owner := tok.UserID
	if body := a.page("/users/" + strconv.FormatInt(owner, 10)); !strings.Contains(body, "owns HostZit") {
		t.Fatal("no warning on the owner's page")
	}
	e.srv.checkEmailZitLinks(ctx)
	if l := firstLink(e); l.State == "broken" {
		t.Fatalf("broken with an active owner: %q", l.StateMsg)
	}
	// a second administrator demotes the owner to viewer
	other, err := e.st.CreateUser(ctx, store.NewUser{Username: "root2", Password: "correct horse battery 2", Role: store.RoleAdmin})
	if err != nil {
		t.Fatal(err)
	}
	_ = other
	if err := e.st.UpdateUser(ctx, owner, "", store.RoleViewer, false); err != nil {
		t.Fatal(err)
	}
	e.srv.checkEmailZitLinks(ctx)
	if l := firstLink(e); l.State != "broken" || l.StateMsg != msgLinkTokenOwner {
		t.Fatalf("demoted owner: %q %q", l.State, l.StateMsg)
	}
	// disabled: EmailZit's calls are refused but never block its address
	if err := e.st.UpdateUser(ctx, owner, "", store.RoleAdmin, true); err != nil {
		t.Fatal(err)
	}
	for range 30 {
		r := httptest.NewRequest(http.MethodGet, "/api/v1/zit/info", nil)
		r.RemoteAddr = "192.0.2.50:4444"
		w := httptest.NewRecorder()
		if _, _, ok := e.srv.apiTokenUser(w, r, f.dnsTok); ok {
			t.Fatal("token of a disabled owner accepted")
		}
	}
	if until, _ := e.st.BlockedUntil(ctx, "192.0.2.50"); !until.IsZero() {
		t.Fatal("EmailZit's address blocked by its link token")
	}
	// a guessed token from there still counts
	for range 30 {
		r := httptest.NewRequest(http.MethodGet, "/api/v1/zit/info", nil)
		r.RemoteAddr = "192.0.2.50:4444"
		_, _, _ = e.srv.apiTokenUser(httptest.NewRecorder(), r, "hzt_guessed")
	}
	if until, _ := e.st.BlockedUntil(ctx, "192.0.2.50"); until.IsZero() {
		t.Fatal("guessed tokens no longer block")
	}
}

// R-N2: every address gets its own message; when nothing reached anyone
// it is tried again after an hour.
func TestNoticePerRecipient(t *testing.T) {
	e, _, c, _ := logicEnv(t)
	ctx := context.Background()
	if err := e.st.SetSetting(ctx, settingMail, MailSettings{Host: "smtp.example.test", Port: 587, Security: "starttls", From: "panel@example.test",
		Admins: []string{"a@example.test", "b@example.test"}, Customer: true}); err != nil {
		t.Fatal(err)
	}
	c.Email = "gone@example.test"
	var mu sync.Mutex
	var sent []string
	refuse := map[string]bool{"a@example.test": true, "gone@example.test": true}
	e.srv.mailHook = func(_ context.Context, to []string, _, _ string) error {
		if len(to) != 1 {
			t.Errorf("one message for %v", to)
		}
		mu.Lock()
		defer mu.Unlock()
		if refuse[to[0]] {
			return errors.New("550 no such user")
		}
		sent = append(sent, to[0])
		return nil
	}
	e.srv.notify(ctx, "disk:shop", c, "Disk", "full")
	if len(sent) != 1 || sent[0] != "b@example.test" {
		t.Fatalf("sent %v", sent)
	}
	if e.st.NoticeDue(ctx, "disk:shop", 24*time.Hour) {
		t.Fatal("a delivered notice was released")
	}
	// nobody reachable: tried again after an hour, not at every check
	refuse["b@example.test"] = true
	e.srv.notify(ctx, "cert:shop.example.com", c, "Cert", "none")
	sent = nil
	delete(refuse, "b@example.test")
	e.srv.notify(ctx, "cert:shop.example.com", c, "Cert", "none")
	if len(sent) != 0 {
		t.Fatalf("retried at once: %v", sent)
	}
	later := time.Now().Add(noticeRetry + time.Minute)
	e.st.SetClock(func() time.Time { return later })
	e.srv.notify(ctx, "cert:shop.example.com", c, "Cert", "none")
	if len(sent) != 1 {
		t.Fatalf("not retried: %v", sent)
	}
}

// R-N3: a customer reactivated after the list of due deletions was read
// is not deleted; a still terminated one is.
func TestPurgeRechecksStatus(t *testing.T) {
	e, _, c, _ := logicEnv(t)
	ctx := context.Background()
	if err := e.srv.setStatus(ctx, "test", c, store.StatusTerminated, "unpaid"); err != nil {
		t.Fatal(err)
	}
	later := func() time.Time { return time.Now().AddDate(0, 0, 30) }
	e.srv.SetClock(later)
	e.st.SetClock(later)
	ids, err := e.st.DueForDeletion(ctx)
	if err != nil || len(ids) != 1 {
		t.Fatal(ids, err)
	}
	// reactivated between the list and the deletion
	if err := e.srv.setStatus(ctx, "test", c, store.StatusActive, ""); err != nil {
		t.Fatal(err)
	}
	e.srv.purgeOne(ctx, ids[0])
	if _, err := e.st.CustomerByID(ctx, c.ID); err != nil {
		t.Fatalf("reactivated customer deleted: %v", err)
	}
	// terminated again with a fresh grace period: not due yet
	if err := e.srv.setStatus(ctx, "test", c, store.StatusTerminated, "unpaid"); err != nil {
		t.Fatal(err)
	}
	e.srv.purgeOne(ctx, c.ID)
	if _, err := e.st.CustomerByID(ctx, c.ID); err != nil {
		t.Fatalf("deleted before its date: %v", err)
	}
	muchLater := func() time.Time { return time.Now().AddDate(0, 0, 60) }
	e.srv.SetClock(muchLater)
	e.st.SetClock(muchLater)
	e.srv.purgeOne(ctx, c.ID)
	if _, err := e.st.CustomerByID(ctx, c.ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("due customer kept: %v", err)
	}
}

// R-N5: turning four-eyes approval off waits for a second administrator;
// approval texts name what goes; an approved deletion runs as a job.
func TestFourEyesOffNeedsApproval(t *testing.T) {
	e, a, c, _ := logicEnv(t)
	ctx := context.Background()
	a.ok("/users", url.Values{"username": {"second"}, "password": {"second admin pw 1"}, "role": {"admin"}})
	sec := url.Values{"session_hours": {"8"}, "idle_minutes": {"30"}, "max_attempts": {"5"}, "window_minutes": {"15"}, "block_minutes": {"30"}, "four_eyes": {"on"}}
	a.ok("/settings/security", sec)
	sec.Del("four_eyes")
	a.ok("/settings/security", sec)
	if !e.srv.fourEyes(ctx) {
		t.Fatal("one administrator turned four-eyes approval off")
	}
	list, _ := e.st.Approvals(ctx)
	if len(list) != 1 || list[0].Action != actionFourEyesOff || list[0].Status != "pending" {
		t.Fatalf("approvals %+v", list)
	}
	off := list[0].ID
	// texts name the package and the customer
	a.ok("/packages/1/delete", url.Values{})
	a.ok("/customers/"+itoa(c.ID)+"/delete", url.Values{"confirm": {"shop"}})
	list, _ = e.st.Approvals(ctx)
	var texts []string
	for _, x := range list {
		texts = append(texts, x.Summary)
	}
	all := strings.Join(texts, " | ")
	if !strings.Contains(all, "Delete the package P (p)") || !strings.Contains(all, "Delete the customer shop") {
		t.Fatalf("texts: %s", all)
	}
	b := e.client(e.admin.URL)
	b.ok("/login", url.Values{"username": {"second"}, "password": {"second admin pw 1"}})
	b.ok("/account/password", url.Values{"current": {"second admin pw 1"}, "password": {"second admin pw 2"}, "password2": {"second admin pw 2"}})
	for _, x := range list {
		if x.Action == "customer.delete" {
			b.ok("/approvals/"+itoa(x.ID)+"/approve", url.Values{})
		}
	}
	e.srv.Wait()
	if _, err := e.st.CustomerByRef(ctx, "shop"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("approved deletion not done: %v", err)
	}
	jobs, _ := e.st.Jobs(ctx, 10)
	found := false
	for _, j := range jobs {
		if j.Kind == "customer.delete" && j.Status == "done" {
			found = true
		}
	}
	if !found {
		t.Fatal("the approved deletion did not run as a job")
	}
	b.ok("/approvals/"+itoa(off)+"/approve", url.Values{})
	if e.srv.fourEyes(ctx) {
		t.Fatal("four-eyes approval still on after the approval")
	}
}

// R-S8, R-N6: a round writes back only its status fields (settings saved
// meanwhile stay); a list of accounts that cannot be read is a failed
// round, not an empty good one.
func TestRemoteBackupRoundStatus(t *testing.T) {
	e, _, _, _ := logicEnv(t)
	ctx := context.Background()
	rb := e.srv.remoteBackup(ctx)
	rb.Enabled, rb.Keep = true, 7
	if err := e.st.SetSetting(ctx, settingRemoteBackup, rb); err != nil {
		t.Fatal(err)
	}
	e.srv.help = &opHelper{next: e.hp, answer: func(op, _ string, _ any) (bool, error) {
		switch op {
		case "rbackup.init", "rbackup.forget":
			return true, nil
		case "rbackup.run":
			// the administrator saves other settings during the round
			cur := e.srv.remoteBackup(ctx)
			cur.Keep = 30
			_ = e.st.SetSetting(ctx, settingRemoteBackup, cur)
			return true, nil
		}
		return false, nil
	}}
	e.srv.remoteBackupRound(ctx, true)
	got := e.srv.remoteBackup(ctx)
	if got.Keep != 30 {
		t.Fatalf("the round wrote its old settings back: keep %d", got.Keep)
	}
	if got.Running || got.LastOK != 1 || got.LastFail != 0 {
		t.Fatalf("status %+v", got)
	}
	// the list cannot be read (here: the context ends after the init)
	cctx, cancel := context.WithCancel(ctx)
	e.srv.help = &opHelper{next: e.hp, answer: func(op, _ string, _ any) (bool, error) {
		if op == "rbackup.init" {
			cancel()
			return true, nil
		}
		return true, nil
	}}
	e.srv.remoteBackupRound(cctx, true)
	got = e.srv.remoteBackup(ctx)
	if got.Running || got.LastFail != 1 || !strings.Contains(got.LastError, "list of accounts") {
		t.Fatalf("unreadable list: %+v", got)
	}
}

// R-N7: every loop over all customers goes past a page; the hourly EmailZit
// run never forgets the mapping of a customer beyond it.
func TestAllCustomersPaged(t *testing.T) {
	e, a, _, _ := logicEnv(t)
	ctx := context.Background()
	for _, u := range []string{"cust2", "cust3", "cust4"} {
		a.ok("/customers/new", url.Values{"username": {u}, "package": {"1"}, "password": {"cust password 123"}})
	}
	e.st.SetCustomerPage(2)
	all, err := e.st.AllCustomers(ctx, store.CustomerFilter{})
	if err != nil || len(all) != 4 {
		t.Fatalf("%d customers, %v", len(all), err)
	}
	last := all[3]
	// a linked EmailZit knows the last customer: the run keeps it
	f := newFakeEZ(t, nil)
	pairEmailZit(t, a, f)
	l := firstLink(e)
	e.srv.setCustomerLink(ctx, last.UUID, l.ID)
	e.srv.resolveAllCustomers(ctx)
	if _, ok := e.srv.customerLinkMap(ctx)[last.UUID]; !ok {
		t.Fatal("the mapping of a customer beyond the first page was forgotten")
	}
	// the customer list pages too
	if body := a.page("/customers"); !strings.Contains(body, "cust4") {
		t.Fatal("list")
	}
}

// R-N8: a name of the valid certificate whose lookup fails for the moment
// postpones the renewal; a name that does not exist any more is left out.
func TestRenewalPostponedOnDNSHiccup(t *testing.T) {
	e, _, _, _ := logicEnv(t)
	ctx := context.Background()
	hs := e.srv.hostingSettings(ctx)
	until := time.Now().Add(20 * 24 * time.Hour)
	x := &store.Site{ID: 1, Domain: "shop.example.com", WWW: true, CertStatus: "ok", CertNotAfter: &until, CertNames: []string{"shop.example.com", "www.shop.example.com"}}
	wwwErr := error(&net.DNSError{Err: "i/o timeout", Name: "www.shop.example.com", IsTimeout: true})
	e.srv.lookupHost = func(_ context.Context, host string) ([]string, error) {
		if strings.HasPrefix(host, "www.") {
			return nil, wwwErr
		}
		return []string{hs.IPv4}, nil
	}
	if _, _, err := e.srv.reachableNames(ctx, hs, x); err == nil || !strings.Contains(err.Error(), "waits") {
		t.Fatalf("timeout: %v", err)
	}
	wwwErr = &net.DNSError{Err: "no such host", Name: "www.shop.example.com", IsNotFound: true}
	ok, missing, err := e.srv.reachableNames(ctx, hs, x)
	if err != nil || len(ok) != 1 || len(missing) != 1 {
		t.Fatalf("gone name: %v %v %v", ok, missing, err)
	}
	// without a valid certificate there is nothing to keep: no postponing
	wwwErr = &net.DNSError{Err: "i/o timeout", IsTimeout: true}
	x.CertStatus = "failed"
	if _, _, err := e.srv.reachableNames(ctx, hs, x); err != nil {
		t.Fatalf("no valid certificate: %v", err)
	}
}

// R-b: each account may order at most 10 certificates an hour and 30 a
// day; other accounts keep theirs.
func TestCertOrderBudget(t *testing.T) {
	e, _, _, _ := logicEnv(t)
	now := time.Now()
	e.srv.SetClock(func() time.Time { return now })
	for i := range certOrdersPerHour {
		if err := e.srv.certBudget(7); err != nil {
			t.Fatalf("order %d: %v", i+1, err)
		}
	}
	if err := e.srv.certBudget(7); err == nil {
		t.Fatal("11th order in an hour allowed")
	}
	if err := e.srv.certBudget(8); err != nil {
		t.Fatalf("another account: %v", err)
	}
	for h := 1; h <= 2; h++ {
		now = now.Add(time.Hour)
		for range certOrdersPerHour {
			if err := e.srv.certBudget(7); err != nil {
				t.Fatalf("hour %d: %v", h, err)
			}
		}
	}
	now = now.Add(time.Hour)
	if err := e.srv.certBudget(7); err == nil {
		t.Fatal("31st order in a day allowed")
	}
	now = now.Add(24 * time.Hour)
	if err := e.srv.certBudget(7); err != nil {
		t.Fatalf("next day: %v", err)
	}
}

// R-a: a DKIM key row never moves to another customer while its owner
// uses the domain; a www name next to another customer's website is
// refused even with the ownership check off.
func TestDKIMKeyStaysWithItsCustomer(t *testing.T) {
	e, a, c, _ := logicEnv(t)
	ctx := context.Background()
	a.ok("/customers/new", url.Values{"username": {"rival"}, "package": {"1"}, "password": {"rival password 123"}})
	b, err := e.st.CustomerByRef(ctx, "rival")
	if err != nil {
		t.Fatal(err)
	}
	sites, _ := e.st.Sites(ctx, c.ID)
	x := sites[0]
	x.WWW = false
	if err := e.st.SaveSite(ctx, x); err != nil {
		t.Fatal(err)
	}
	sec := e.srv.security(ctx)
	sec.DomainCheck = false
	if err := e.st.SetSetting(ctx, settingSecurity, sec); err != nil {
		t.Fatal(err)
	}
	if err := e.srv.nameTaken(ctx, b.ID, "www."+x.Domain); err == nil {
		t.Fatal("www name next to another customer's website accepted")
	}
	if err := e.srv.nameTaken(ctx, c.ID, "www."+x.Domain); err != nil {
		t.Fatalf("the owner's own www name refused: %v", err)
	}
	// the key row of shop's domain
	e.srv.syncMailAccount(ctx, "test", c)
	owner, err := e.st.DKIMKeyOwner(ctx, x.Domain)
	if err != nil || owner != c.ID {
		t.Fatalf("owner %d %v", owner, err)
	}
	k := store.DKIMKey{Domain: x.Domain, CustomerID: b.ID, Selector: "hz", PrivateKey: "x", Record: "v=DKIM1"}
	if err := e.st.SaveDKIMKey(ctx, k); !errors.Is(err, store.ErrDKIMOtherCustomer) {
		t.Fatalf("save over another customer's key: %v", err)
	}
	if e.srv.releaseStaleDKIM(ctx, x.Domain) {
		t.Fatal("a key in use was released")
	}
	if owner, _ := e.st.DKIMKeyOwner(ctx, x.Domain); owner != c.ID {
		t.Fatal("the key moved")
	}
	// once shop no longer uses the domain, its stale key may go
	if err := e.st.DeleteSite(ctx, x.ID); err != nil {
		t.Fatal(err)
	}
	if !e.srv.releaseStaleDKIM(ctx, x.Domain) {
		t.Fatal("a stale key was kept")
	}
	if err := e.st.SaveDKIMKey(ctx, k); err != nil {
		t.Fatal(err)
	}
}
