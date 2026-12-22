package web

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/max-zit/hostzit/internal/store"
)

// scripted wraps the test helper: it records every call and lets a test
// make chosen calls fail.
type scripted struct {
	next  Helper
	mu    sync.Mutex
	calls []string
	fail  func(op, args string) error
}

func (s *scripted) CallAs(ctx context.Context, by, reqID, op string, args, result any) error {
	b, _ := json.Marshal(args)
	s.mu.Lock()
	s.calls = append(s.calls, op+" "+string(b))
	fail := s.fail
	s.mu.Unlock()
	if fail != nil {
		if err := fail(op, string(b)); err != nil {
			return err
		}
	}
	return s.next.CallAs(ctx, by, reqID, op, args, result)
}

func (s *scripted) called(prefix string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, c := range s.calls {
		if strings.HasPrefix(c, prefix) {
			n++
		}
	}
	return n
}

// logicEnv: an admin, a package and the customer "shop" with the website
// shop.example.com.
func logicEnv(t *testing.T) (*env, *client, *store.Customer, *scripted) {
	t.Helper()
	e := newEnv(t)
	a := e.setupAdmin()
	a.ok("/settings/hosting", url.Values{"mode": {"shared"}, "server_name": {"host1.hostzit.test"}, "ipv4": {"192.0.2.10"}, "nameservers": {"ns1.hostzit.test\nns2.hostzit.test"},
		"default_php": {"8.4"}, "grace_days": {"14"}, "spf": {"v=spf1 a mx ~all"}})
	a.ok("/packages/new", url.Values{"name": {"P"}, "slug": {"p"}, "max_sites": {"5"}, "max_dbs": {"5"}, "max_zones": {"5"}, "disk_mb": {"1000"}, "inodes": {"0"},
		"cpu_percent": {"100"}, "memory_mb": {"512"}, "processes": {"50"}, "io_weight": {"100"}, "php_workers": {"2"}, "php_memory_mb": {"128"}, "upload_mb": {"16"}})
	a.ok("/customers/new", url.Values{"username": {"shop"}, "package": {"1"}, "domain": {"shop.example.com"}, "password": {"shop password 123"}})
	c, err := e.st.CustomerByRef(context.Background(), "shop")
	if err != nil {
		t.Fatal(err)
	}
	sc := &scripted{next: e.hp}
	e.srv.help = sc
	return e, a, c, sc
}

func wpOn(t *testing.T, e *env, siteID int64, path string, stagingOf *int64) *store.WPInstall {
	t.Helper()
	in := &store.WPInstall{SiteID: siteID, Path: path, DBName: "shop_wp", AdminUser: "admin", Version: "6.8", StagingOf: stagingOf}
	if err := e.st.AddWPInstall(context.Background(), in); err != nil {
		t.Fatal(err)
	}
	in, err := e.st.WPInstallByID(context.Background(), in.ID)
	if err != nil {
		t.Fatal(err)
	}
	return in
}

// L-A1: a staging copy never lands on an existing website (whose files the
// copy would replace), also not on one that has the name as an alias.
func TestStagingRefusesExistingSite(t *testing.T) {
	e, a, c, sc := logicEnv(t)
	ctx := context.Background()
	sites, _ := e.st.Sites(ctx, c.ID)
	live := wpOn(t, e, sites[0].ID, "sites/shop.example.com/public", nil)

	// a website of the customer by that name
	other, err := e.srv.addSite(ctx, "test", c, "staging.shop.example.com", false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.srv.createStaging(ctx, "test", c, live); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("existing site: %v", err)
	}
	if sc.called("site.copy") > 0 {
		t.Fatal("copied over an existing site")
	}
	if err := e.srv.deleteSite(ctx, "test", other, map[string]any{"account": c.Username, "id": other.ID}); err != nil {
		t.Fatal(err)
	}
	// the name as an alias of another website of the customer
	blog, err := e.srv.addSite(ctx, "test", c, "blog.example.com", false)
	if err != nil {
		t.Fatal(err)
	}
	blog.Aliases = []string{"staging.shop.example.com"}
	if err := e.st.SaveSite(ctx, blog); err != nil {
		t.Fatal(err)
	}
	if _, err := e.srv.createStaging(ctx, "test", c, live); err == nil || !strings.Contains(err.Error(), "alias") {
		t.Fatalf("alias: %v", err)
	}
	blog.Aliases = nil
	if err := e.st.SaveSite(ctx, blog); err != nil {
		t.Fatal(err)
	}
	// the name on another account
	a.ok("/customers/new", url.Values{"username": {"beta"}, "package": {"1"}, "domain": {"staging.shop.example.com"}, "password": {"beta password 123"}})
	if _, err := e.srv.createStaging(ctx, "test", c, live); err == nil || !strings.Contains(err.Error(), "another account") {
		t.Fatalf("other account: %v", err)
	}
	if sc.called("site.copy") > 0 {
		t.Fatal("copied over a site of another account")
	}
}

// L-A1: a staging copy that fails half way takes the website it made away
// again, so the next try is not refused.
func TestStagingFailureFreesTheName(t *testing.T) {
	e, _, c, sc := logicEnv(t)
	ctx := context.Background()
	sites, _ := e.st.Sites(ctx, c.ID)
	live := wpOn(t, e, sites[0].ID, "sites/shop.example.com/public", nil)
	sc.fail = func(op, _ string) error {
		if op == "site.copy" {
			return errors.New("cp: Disk quota exceeded")
		}
		return nil
	}
	if _, err := e.srv.createStaging(ctx, "test", c, live); err == nil {
		t.Fatal("no error")
	}
	if _, err := e.st.SiteForName(ctx, "staging.shop.example.com"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("the half made staging site stayed: %v", err)
	}
	if sc.called("site.delete") == 0 {
		t.Fatal("its web server configuration stayed")
	}
}

// L-A2: when the database cannot be copied during a push, the snapshot
// made just before puts the live site back.
func TestPushRestoresOnDatabaseFailure(t *testing.T) {
	e, _, c, sc := logicEnv(t)
	ctx := context.Background()
	sites, _ := e.st.Sites(ctx, c.ID)
	live := wpOn(t, e, sites[0].ID, "sites/shop.example.com/public", nil)
	stgSite, err := e.srv.addSite(ctx, "test", c, "staging.shop.example.com", false)
	if err != nil {
		t.Fatal(err)
	}
	stg := wpOn(t, e, stgSite.ID, stgSite.DocRoot, &live.ID)
	sc.fail = func(op, args string) error {
		if op == "wp" && strings.Contains(args, `"import"`) {
			return errors.New("ERROR 1114: The table is full")
		}
		return nil
	}
	err = e.srv.pushStaging(ctx, "test", c, stg)
	if err == nil || !strings.Contains(err.Error(), "restored from the snapshot") {
		t.Fatalf("push: %v", err)
	}
	if sc.called("wp.restore") != 1 {
		t.Fatalf("restored %d times", sc.called("wp.restore"))
	}
	// the copy asks for the live wp-config.php to be kept
	if sc.called(`site.copy {"account":"shop","from":"sites/staging.shop.example.com/public","keep":["wp-config.php"]`) != 1 {
		t.Fatalf("site.copy call: %v", sc.calls)
	}
	// a good push restores nothing
	sc.fail = nil
	if err := e.srv.pushStaging(ctx, "test", c, stg); err != nil {
		t.Fatal(err)
	}
	if sc.called("wp.restore") != 1 {
		t.Fatal("restored after a good push")
	}
}

// L-B1: suspending stops the account's cron timers, unsuspending brings
// them back.
func TestSuspendAppliesCron(t *testing.T) {
	e, _, c, sc := logicEnv(t)
	ctx := context.Background()
	if err := e.st.AddCronJob(ctx, &store.CronJob{CustomerID: c.ID, Schedule: "*/15 * * * *", Command: "php ~/sites/shop.example.com/public/wp-cron.php", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	if err := e.srv.setStatus(ctx, "test", c, store.StatusSuspended, "unpaid"); err != nil {
		t.Fatal(err)
	}
	if sc.called(`cron.apply {"account":"shop","jobs":[{"id"`) != 1 || !strings.Contains(sc.calls[len(sc.calls)-1], `"enabled":false`) {
		t.Fatalf("suspend: %v", sc.calls)
	}
	if err := e.srv.setStatus(ctx, "test", c, store.StatusActive, ""); err != nil {
		t.Fatal(err)
	}
	if sc.called("cron.apply") != 2 || !strings.Contains(sc.calls[len(sc.calls)-1], `"enabled":true`) {
		t.Fatalf("unsuspend: %v", sc.calls)
	}
}

// L-B2: of the automatic snapshots only the newest 3 stay (file and row);
// snapshots made by hand are never deleted; a full disk is named.
func TestAutoSnapshotsPruned(t *testing.T) {
	e, _, c, sc := logicEnv(t)
	ctx := context.Background()
	sites, _ := e.st.Sites(ctx, c.ID)
	in := wpOn(t, e, sites[0].ID, "sites/shop.example.com/public", nil)
	clock := time.Date(2026, 12, 1, 3, 0, 0, 0, time.UTC)
	e.srv.SetClock(func() time.Time { clock = clock.Add(time.Minute); return clock })

	if _, err := e.srv.snapshotWP(ctx, "test", c, in, noteByHand); err != nil {
		t.Fatal(err)
	}
	for range 5 {
		if _, err := e.srv.snapshotWP(ctx, "test", c, in, noteBeforeUpdate); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := e.srv.snapshotWP(ctx, "test", c, in, noteBeforePush); err != nil {
		t.Fatal(err)
	}
	list, _ := e.st.WPSnapshots(ctx, in.ID)
	var auto, hand int
	for _, x := range list {
		if x.Auto {
			auto++
		} else {
			hand++
		}
	}
	if auto != keepAutoSnapshots || hand != 1 {
		t.Fatalf("%d automatic and %d own snapshots left", auto, hand)
	}
	if list[0].Note != noteBeforePush {
		t.Fatalf("newest snapshot: %q", list[0].Note)
	}
	// the files of the dropped snapshots were deleted (one per dropped)
	if n := sc.called(`files {"account":"shop","req":{"op":"delete","path":"backups/wp-`); n != 3 {
		t.Fatalf("%d snapshot files deleted, want 3", n)
	}
	// before a new automatic snapshot the older ones are pruned to one
	// fewer than kept: at the disk limit that frees room for it
	seen := -1
	sc.fail = func(op, _ string) error {
		if op == "wp.snapshot" {
			l, _ := e.st.WPSnapshots(ctx, in.ID)
			seen = 0
			for _, x := range l {
				if x.Auto {
					seen++
				}
			}
		}
		return nil
	}
	if _, err := e.srv.snapshotWP(ctx, "test", c, in, noteBeforeUpdate); err != nil {
		t.Fatal(err)
	}
	if seen != keepAutoSnapshots-1 {
		t.Fatalf("%d automatic snapshots while the next was made, want %d", seen, keepAutoSnapshots-1)
	}
	// a full disk gives a clear message
	sc.fail = func(op, _ string) error {
		if op == "wp.snapshot" {
			return errors.New("archive failed: tar: backups/wp-1.tar.gz: Disk quota exceeded")
		}
		return nil
	}
	if _, err := e.srv.snapshotWP(ctx, "test", c, in, noteBeforeUpdate); !errors.Is(err, errSnapshotQuota) {
		t.Fatalf("quota: %v", err)
	}
}

// L-B4: "Delete website" with its files keeps the folder when another
// website of the account serves a folder inside it.
func TestSiteDeleteKeepsSharedFolder(t *testing.T) {
	e, _, c, sc := logicEnv(t)
	ctx := context.Background()
	sites, _ := e.st.Sites(ctx, c.ID)
	main := sites[0]
	blog, err := e.srv.addSite(ctx, "test", c, "blog.example.com", false)
	if err != nil {
		t.Fatal(err)
	}
	blog.DocRoot = "sites/shop.example.com/public/blog"
	if err := e.st.SaveSite(ctx, blog); err != nil {
		t.Fatal(err)
	}
	cl := e.client(e.panel.URL)
	cl.ok("/login", url.Values{"username": {"shop"}, "password": {"shop password 123"}})
	st, _, loc := cl.post("/sites/"+itoa(main.ID)+"/delete", url.Values{"confirm": {main.Domain}, "files": {"1"}})
	if st != http.StatusSeeOther || loc != "/sites" {
		t.Fatalf("delete: %d %s", st, loc)
	}
	if pg := cl.page("/sites"); !strings.Contains(pg, "was kept because the website blog.example.com") {
		t.Fatal("the message does not say why the folder was kept")
	}
	if _, err := e.st.SiteByID(ctx, main.ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatal("the site row stayed")
	}
	if sc.called(`site.delete {"account":"shop","id":`+itoa(main.ID)+`}`) != 1 || strings.Contains(strings.Join(sc.calls, "\n"), "remove_files") {
		t.Fatalf("delete call: %v", sc.calls)
	}
	// the blog alone: its folder goes
	st, _, _ = cl.post("/sites/"+itoa(blog.ID)+"/delete", url.Values{"confirm": {blog.Domain}, "files": {"1"}})
	if st != http.StatusSeeOther || sc.called(`site.delete {"account":"shop","id":`+itoa(blog.ID)+`,"remove_files":"sites/blog.example.com"}`) != 1 {
		t.Fatalf("blog delete: %d %v", st, sc.calls)
	}
}

// L-C3: one bad answer right after an update does not roll it back; a
// site that stays broken through all checks does.
func TestWPUpdateRechecks(t *testing.T) {
	var answers atomic.Int32 // bad answers still to give
	var mu sync.Mutex
	var log []string // every check: "<query> <status>"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		st := http.StatusOK
		if answers.Load() > 0 {
			answers.Add(-1)
			st = http.StatusBadGateway
		}
		mu.Lock()
		log = append(log, fmt.Sprintf("%s %d", r.URL.RawQuery, st))
		mu.Unlock()
		if st != http.StatusOK {
			http.Error(w, "warming up", st)
			return
		}
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()
	old := siteProbes
	siteProbes = []string{srv.URL}
	t.Cleanup(func() { siteProbes = old })
	checks := func() (before int, after []string) {
		mu.Lock()
		defer mu.Unlock()
		seen := map[string]bool{}
		for _, l := range log {
			q, st, _ := strings.Cut(l, " ")
			switch {
			case q == "":
				before++
			case strings.HasPrefix(q, "hz-check="):
				if seen[q] {
					t.Errorf("check %q repeated: the page cache could answer it", q)
				}
				seen[q] = true
				after = append(after, st)
			default:
				t.Errorf("unexpected check %q", q)
			}
		}
		log = nil
		return before, after
	}

	e, _, c, sc := logicEnv(t)
	e.srv.wpRecheckDelay = time.Millisecond
	ctx := context.Background()
	sites, _ := e.st.Sites(ctx, c.ID)
	in := wpOn(t, e, sites[0].ID, "sites/shop.example.com/public", nil)

	// two bad answers, then fine: three checks, the third healthy, no rollback
	e.srv.wpAfterUpdate = func() { answers.Store(2) }
	if err := e.srv.updateWP(ctx, "test", c, in, false); err != nil {
		t.Fatalf("update after a short hiccup: %v", err)
	}
	if before, after := checks(); before != 1 || strings.Join(after, ",") != "502,502,200" {
		t.Fatalf("checks: %d before, after %v", before, after)
	}
	if sc.called("wp.restore") != 0 {
		t.Fatal("rolled back after a short hiccup")
	}
	// broken through all checks: exactly wpRechecks bad checks, then one rollback
	e.srv.wpAfterUpdate = func() { answers.Store(wpRechecks) }
	err := e.srv.updateWP(ctx, "test", c, in, false)
	if err == nil || err.Error() != "the website showed an error after the update, so the snapshot from before was restored" {
		t.Fatalf("broken update: %v", err)
	}
	if before, after := checks(); before != 1 || strings.Join(after, ",") != "502,502,502" {
		t.Fatalf("checks: %d before, after %v", before, after)
	}
	if sc.called("wp.restore") != 1 {
		t.Fatal("not rolled back")
	}
	// a site that was already broken before the update is not rolled back
	answers.Store(100)
	e.srv.wpAfterUpdate = nil
	if err := e.srv.updateWP(ctx, "test", c, in, false); err != nil {
		t.Fatalf("update of a broken site: %v", err)
	}
	if before, after := checks(); before != 1 || len(after) != 0 || sc.called("wp.restore") != 1 {
		t.Fatalf("broken before: %d before, %v after, %d restores", before, after, sc.called("wp.restore"))
	}
}

// L-B6 + L-C1: lowering a limit below what customers use asks first;
// saving re-applies the customers' websites (upload size) as jobs.
func TestPackageLowerLimitsConfirm(t *testing.T) {
	e, a, c, sc := logicEnv(t)
	ctx := context.Background()
	if err := e.st.AddUsage(ctx, c.ID, store.UsageSample{At: time.Now(), DiskKB: 600 * 1024}); err != nil {
		t.Fatal(err)
	}
	form := url.Values{"name": {"P"}, "slug": {"p"}, "max_sites": {"5"}, "max_dbs": {"5"}, "max_zones": {"5"}, "disk_mb": {"500"}, "inodes": {"0"},
		"cpu_percent": {"100"}, "memory_mb": {"512"}, "processes": {"50"}, "io_weight": {"100"}, "php_workers": {"2"}, "php_memory_mb": {"128"}, "upload_mb": {"8"}}
	st, body, _ := a.post("/packages/1", form)
	if st != http.StatusConflict || !strings.Contains(body, "shop") || !strings.Contains(body, "disk space 600 MB (new limit 500 MB)") || !strings.Contains(body, `name="confirm_over"`) {
		t.Fatalf("no confirmation asked: %d %s", st, firstLine(body))
	}
	if p, _ := e.st.PackageByID(ctx, 1); p.Limits.DiskMB != 1000 {
		t.Fatal("saved without confirmation")
	}
	form.Set("confirm_over", "1")
	a.ok("/packages/1", form)
	e.srv.Wait()
	if p, _ := e.st.PackageByID(ctx, 1); p.Limits.DiskMB != 500 {
		t.Fatal("not saved after the confirmation")
	}
	if sc.called(`site.apply {"site":{`) == 0 || !strings.Contains(strings.Join(sc.calls, "\n"), `"upload_mb":8`) {
		t.Fatalf("websites not re-applied with the new upload size: %v", sc.calls)
	}
	// a raised limit asks nothing
	form.Del("confirm_over")
	form.Set("disk_mb", "2000")
	a.ok("/packages/1", form)
	e.srv.Wait()
}

// A failed staging copy removes only what this call made: the folder only
// when mkdir-new made it now, the database user only when it was not the
// customer's already.
func TestStagingFailureRemovesOnlyItsOwn(t *testing.T) {
	e, _, c, sc := logicEnv(t)
	ctx := context.Background()
	sites, _ := e.st.Sites(ctx, c.ID)
	live := wpOn(t, e, sites[0].ID, "sites/shop.example.com/public", nil)
	failOn := func(op string) {
		sc.fail = func(o, _ string) error {
			if o == op {
				return errors.New("failed: " + op)
			}
			return nil
		}
	}
	lastDelete := func() string {
		sc.mu.Lock()
		defer sc.mu.Unlock()
		for i := len(sc.calls) - 1; i >= 0; i-- {
			if strings.HasPrefix(sc.calls[i], "site.delete ") {
				return sc.calls[i]
			}
		}
		return ""
	}
	// a folder that was there before stays
	folder := filepath.Join(e.root, "home", "shop", "sites", "staging.shop.example.com")
	_ = os.MkdirAll(folder, 0o755)
	_ = os.WriteFile(filepath.Join(folder, "mine.txt"), []byte("x"), 0o644)
	failOn("site.copy")
	if _, err := e.srv.createStaging(ctx, "test", c, live); err == nil {
		t.Fatal("no error")
	}
	if d := lastDelete(); d == "" || strings.Contains(d, "remove_files") {
		t.Fatalf("older folder removed: %q", d)
	}
	if _, err := os.Stat(filepath.Join(folder, "mine.txt")); err != nil {
		t.Fatalf("the customer's file is gone: %v", err)
	}
	// a folder made by this call goes
	_ = os.RemoveAll(folder)
	if _, err := e.srv.createStaging(ctx, "test", c, live); err == nil {
		t.Fatal("no error")
	}
	if d := lastDelete(); !strings.Contains(d, `"remove_files":"sites/staging.shop.example.com"`) {
		t.Fatalf("new folder kept: %q", d)
	}
	// the customer's own database user of that name is not dropped
	dbName := "shop_stg" + strconv.FormatInt(live.ID, 10)
	if err := e.st.SaveDBUser(ctx, c.ID, dbName, nil); err != nil {
		t.Fatal(err)
	}
	failOn("db.user")
	if _, err := e.srv.createStaging(ctx, "test", c, live); err == nil {
		t.Fatal("no error")
	}
	if sc.called(`db.drop {"account":"shop","name":"`+dbName+`"}`) == 0 || sc.called("db.user.drop") != 0 {
		t.Fatalf("clean-up: %v", sc.calls)
	}
	users, _ := e.st.DBUsers(ctx, c.ID)
	if len(users) != 1 || users[0].Name != dbName {
		t.Fatalf("users %+v", users)
	}
	// a database user this call made is dropped
	_ = e.st.DeleteDBUser(ctx, c.ID, dbName)
	if _, err := e.srv.createStaging(ctx, "test", c, live); err == nil {
		t.Fatal("no error")
	}
	if sc.called("db.user.drop") != 1 {
		t.Fatalf("own user kept: %v", sc.calls)
	}
}
