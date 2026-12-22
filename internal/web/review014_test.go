package web

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/max-zit/hostzit/internal/hosting"
	"github.com/max-zit/hostzit/internal/store"
)

// flashErr follows a redirect and returns the error message shown there.
func flashErr(c *client, loc string) string {
	_, body, _ := c.get(loc)
	m := regexp.MustCompile(`(?s)class="flash err" role="alert">.*?<span>(.*?)</span>`).FindAllStringSubmatch(body, -1)
	var out []string
	for _, x := range m {
		if !strings.Contains(x[1], "Development mode") {
			out = append(out, x[1])
		}
	}
	return strings.Join(out, " | ")
}

// One account backup at a time per account, a short pause between the
// customer's own starts, and names that never collide.
func TestBackupOneAtATime(t *testing.T) {
	e, _, c, sc := logicEnv(t)
	cl := e.client(e.panel.URL)
	cl.ok("/login", url.Values{"username": {"shop"}, "password": {"shop password 123"}})

	// a backup is running (panel or API): a new one is refused
	release := make(chan struct{})
	sc.mu.Lock()
	sc.fail = func(op, _ string) error {
		if op == "backup.create" {
			<-release
		}
		return nil
	}
	sc.mu.Unlock()
	if _, err := e.srv.startBackup("test", "api", c); err != nil {
		t.Fatal(err)
	}
	if _, err := e.srv.startBackup("test", "api", c); !errors.Is(err, errBackupRunning) {
		t.Fatalf("second backup while one runs: %v", err)
	}
	_, _, loc := cl.post("/backups", url.Values{})
	if msg := flashErr(cl, loc); !strings.Contains(msg, "being made") {
		t.Fatalf("panel while a backup runs: %q", msg)
	}
	close(release)
	for i := 0; ; i++ {
		if _, busy := e.srv.backupBusy.Load(c.ID); !busy {
			break
		}
		if i > 200 {
			t.Fatal("the backup never finished")
		}
		time.Sleep(20 * time.Millisecond)
	}
	// finished: the panel starts one, a second within two minutes waits
	_, _, loc = cl.post("/backups", url.Values{})
	if msg := flashErr(cl, loc); msg != "" {
		t.Fatalf("panel backup refused: %q", msg)
	}
	_, _, loc = cl.post("/backups", url.Values{})
	if msg := flashErr(cl, loc); !strings.Contains(msg, "less than two minutes") && !strings.Contains(msg, "being made") {
		t.Fatalf("second panel backup at once: %q", msg)
	}

	// names: time plus a random part the helper accepts
	n1, _, _ := e.srv.backupRequest(context.Background(), c)
	n2, _, _ := e.srv.backupRequest(context.Background(), c)
	re := regexp.MustCompile(`^hostzit-\d{8}-\d{6}-[0-9a-f]{6}$`)
	if !re.MatchString(n1) || !re.MatchString(n2) || n1 == n2 {
		t.Fatalf("backup names %q %q", n1, n2)
	}
}

// Package limits hold for requests that arrive at the same moment.
func TestPackageLimitsParallel(t *testing.T) {
	e, _, c, _ := logicEnv(t) // the package allows 5 websites, databases and zones
	ctx := context.Background()
	sec := DefaultSecurity
	sec.DomainCheck = false // the zones are made without DNS proof here
	if err := e.st.SetSetting(ctx, settingSecurity, sec); err != nil {
		t.Fatal(err)
	}
	cl := e.client(e.panel.URL)
	cl.ok("/login", url.Values{"username": {"shop"}, "password": {"shop password 123"}})

	var wg sync.WaitGroup
	for i := range 12 {
		wg.Add(3)
		go func() {
			defer wg.Done()
			_, _ = e.srv.addSite(ctx, "test", c, fmt.Sprintf("s%d.example.com", i), false)
		}()
		go func() {
			defer wg.Done()
			_, _, _ = cl.post("/databases", url.Values{"name": {"d" + strconv.Itoa(i)}})
		}()
		go func() {
			defer wg.Done()
			_, _, _ = cl.post("/dns", url.Values{"zone": {fmt.Sprintf("z%d.example.com", i)}})
		}()
	}
	wg.Wait()
	sites, dbs, zones, err := e.st.CountFor(ctx, c.ID)
	if err != nil {
		t.Fatal(err)
	}
	if sites > 5 || dbs > 5 || zones > 5 {
		t.Fatalf("over the package: %d sites, %d databases, %d zones", sites, dbs, zones)
	}
	if dbs != 5 || zones != 5 || sites != 5 {
		t.Fatalf("expected the package full: %d sites, %d databases, %d zones", sites, dbs, zones)
	}
}

// A protected folder is removed by its path; an unknown path changes nothing.
func TestUnprotectByPath(t *testing.T) {
	htHash := "$2a$10$" + strings.Repeat("a", 53)
	e, _, c, _ := logicEnv(t)
	ctx := context.Background()
	sites, _ := e.st.Sites(ctx, c.ID)
	x := sites[0]
	x.Protected = []hosting.Protected{{Path: "/a", Users: []hosting.HTUser{{Name: "u", Hash: htHash}}},
		{Path: "/b", Users: []hosting.HTUser{{Name: "u", Hash: htHash}}}}
	if err := e.st.SaveSite(ctx, x); err != nil {
		t.Fatal(err)
	}
	cl := e.client(e.panel.URL)
	cl.ok("/login", url.Values{"username": {"shop"}, "password": {"shop password 123"}})
	path := "/sites/" + strconv.FormatInt(x.ID, 10) + "/protect/delete"
	_, _, loc := cl.post(path, url.Values{"path": {"/nope"}})
	if msg := flashErr(cl, loc); !strings.Contains(msg, "not protected") {
		t.Fatalf("unknown folder: %q", msg)
	}
	_, _, loc = cl.post(path, url.Values{})
	if msg := flashErr(cl, loc); !strings.Contains(msg, "not protected") {
		t.Fatalf("no folder: %q", msg)
	}
	cl.ok(path, url.Values{"path": {"/b"}})
	got, _ := e.st.SiteByID(ctx, x.ID)
	if len(got.Protected) != 1 || got.Protected[0].Path != "/a" {
		t.Fatalf("protected after removing /b: %+v", got.Protected)
	}
}

// manifestHelper answers import.manifest with a manifest of its own (what a
// customer could have put into the archive in its tmp).
type manifestHelper struct {
	next     Helper
	manifest string
}

func (m *manifestHelper) CallAs(ctx context.Context, by, reqID, op string, args, result any) error {
	if op == "import.manifest" {
		b, _ := json.Marshal(map[string]string{"manifest": m.manifest})
		return json.Unmarshal(b, result)
	}
	return m.next.CallAs(ctx, by, reqID, op, args, result)
}

// A move takes the account's settings from the source panel's request,
// never from the manifest inside the archive; an older source that sends
// none is refused.
func TestTransferImportTrustsRequestManifest(t *testing.T) {
	e := newEnv(t)
	a := e.setupAdmin()
	a.ok("/settings/hosting", url.Values{"mode": {"shared"}, "ipv4": {"192.0.2.10"}, "nameservers": {"ns1.hostzit.test"}, "default_php": {"8.4"}, "grace_days": {"0"}})
	for _, slug := range []string{"small", "big"} {
		a.ok("/packages/new", url.Values{"name": {slug}, "slug": {slug}, "max_sites": {"5"}, "max_dbs": {"5"}, "max_zones": {"5"}, "disk_mb": {"5000"}, "inodes": {"0"},
			"cpu_percent": {"100"}, "memory_mb": {"512"}, "processes": {"50"}, "io_weight": {"100"}, "php_workers": {"2"}, "php_memory_mb": {"128"}, "upload_mb": {"16"}})
	}
	body := a.ok("/account/tokens", url.Values{"name": {"mover"}, "days": {"30"}, "scope_customers:read": {"1"}, "scope_customers:write": {"1"}})
	tok := regexp.MustCompile(`hzt_[A-Za-z0-9_-]+`).FindString(body)
	if tok == "" {
		t.Fatal("no token shown")
	}
	tampered, _ := json.Marshal(Manifest{Product: "hostzit", Package: "big", Customer: map[string]string{"username": "moved"}})
	e.srv.help = &manifestHelper{next: e.hp, manifest: string(tampered)}
	post := func(in any) (int, map[string]any) {
		b, _ := json.Marshal(in)
		req, _ := http.NewRequest(http.MethodPost, e.admin.URL+"/api/v1/transfers/hostzit-20261222-101010-abcdef.tar.gz/import", bytes.NewReader(b))
		req.Header.Set("Authorization", "Bearer "+tok)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var out map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&out)
		return resp.StatusCode, out
	}
	// a 0.13 source: username only
	if st, out := post(map[string]string{"username": "moved"}); st != http.StatusBadRequest || !strings.Contains(fmt.Sprint(out), "source_too_old") {
		t.Fatalf("old source: %d %v", st, out)
	}
	if _, err := e.st.CustomerByRef(context.Background(), "moved"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("an account was made for an old source: %v", err)
	}
	// a 0.14 source: its manifest and package count, not the archive's
	sent, _ := json.Marshal(Manifest{Product: "hostzit", Package: "small", Customer: map[string]string{"username": "moved"}})
	st, out := post(map[string]string{"username": "moved", "package": "small", "manifest": string(sent)})
	if st != http.StatusAccepted {
		t.Fatalf("import: %d %v", st, out)
	}
	var c *store.Customer
	for range 200 {
		if x, err := e.st.CustomerByRef(context.Background(), "moved"); err == nil {
			c = x
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if c == nil {
		t.Fatal("no account made")
	}
	if c.PackageSlug != "small" {
		t.Fatalf("package %q: taken from the archive", c.PackageSlug)
	}
	// a manifest that is not one is refused
	if st, _ := post(map[string]string{"username": "other", "manifest": `{"product":"x"}`}); st != http.StatusBadRequest {
		t.Fatalf("bad manifest: %d", st)
	}
}
