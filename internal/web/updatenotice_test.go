package web

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestShowUpdateNotice(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	later := now.Add(time.Hour)
	earlier := now.Add(-time.Hour)
	for _, c := range []struct {
		avail, hidden string
		until         *time.Time
		want          bool
	}{
		{"", "", nil, false},
		{"0.11.0", "", nil, true},
		{"0.11.0", "0.11.0", &later, false},  // hidden, still within five days
		{"0.11.0", "0.11.0", &earlier, true}, // the five days are over
		{"0.11.1", "0.11.0", &later, true},   // a newer version shows at once
	} {
		if got := showUpdateNotice(c.avail, c.hidden, c.until, now); got != c.want {
			t.Errorf("%+v: got %v", c, got)
		}
	}
}

func TestUpdateNotice(t *testing.T) {
	e := newEnv(t)
	e.srv.Version = "0.10.4"
	var checks atomic.Int32
	newest := "0.11.0"
	fail := false
	e.srv.releaseCheck = func(_ context.Context, u UpdateSettings, current string) (map[string]any, error) {
		checks.Add(1)
		if fail {
			return nil, errors.New("no release information: offline")
		}
		return map[string]any{"version": newest, "notes": "notes of " + newest, "newer": true}, nil
	}
	now := time.Now()
	e.srv.SetClock(func() time.Time { return now })
	ctx := context.Background()
	a := e.setupAdmin()
	const notice = `class="flash upd"`

	// no check yet: no notice
	if strings.Contains(a.page("/customers"), notice) {
		t.Fatal("notice before any check")
	}
	// the automatic check runs once, then waits six hours, also across a restart
	e.srv.autoCheckRelease(ctx)
	e.srv.autoCheckRelease(ctx)
	if checks.Load() != 1 {
		t.Fatalf("checks: %d", checks.Load())
	}
	now = now.Add(6*time.Hour + time.Minute)
	e.srv.autoCheckRelease(ctx)
	if checks.Load() != 2 {
		t.Fatalf("checks after six hours: %d", checks.Load())
	}

	body := a.page("/customers")
	if !strings.Contains(body, notice) || !strings.Contains(body, "HostZit 0.11.0 is available (installed: 0.10.4).") ||
		!strings.Contains(body, `href="/settings/updates"`) || !strings.Contains(body, "releases/tag/v0.11.0") {
		t.Fatalf("no notice for the administrator:\n%s", body)
	}
	// not on the Updates page, which shows the release to install instead
	up := a.page("/settings/updates")
	if strings.Contains(up, notice) || !strings.Contains(up, "notes of 0.11.0") || !strings.Contains(up, `action="/settings/updates/install"`) {
		t.Fatalf("updates page:\n%s", up)
	}

	// other roles and the customer panel never see it, and may not hide it
	a.ok("/users", url.Values{"username": {"viewer1"}, "password": {"viewer password 1"}, "role": {"viewer"}})
	a.ok("/users", url.Values{"username": {"operator1"}, "password": {"operator password 1"}, "role": {"operator"}})
	users, err := e.st.Users(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, u := range users { // skip the forced first password change
		if u.Username != "root1" {
			if err := e.st.SetPassword(ctx, u.ID, strings.TrimSuffix(u.Username, "1")+" password 1", false, ""); err != nil {
				t.Fatal(err)
			}
		}
	}
	for _, n := range []string{"viewer1", "operator1"} {
		v := e.client(e.admin.URL)
		v.ok("/login", url.Values{"username": {n}, "password": {strings.TrimSuffix(n, "1") + " password 1"}})
		if strings.Contains(v.page("/customers"), notice) {
			t.Fatalf("%s sees the notice", n)
		}
		if st, _, _ := v.post("/settings/updates/hide-notice", url.Values{}); st != http.StatusForbidden {
			t.Fatalf("%s hides the notice: %d", n, st)
		}
	}

	// × hides it for five days, in every browser, and returns to the page
	req, _ := http.NewRequest(http.MethodPost, a.base+"/settings/updates/hide-notice", nil)
	req.Header.Set("Origin", a.base)
	req.Header.Set("Referer", a.base+"/customers?q=x")
	resp, err := a.c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/customers?q=x" {
		t.Fatalf("hide: %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
	other := e.client(e.admin.URL)
	other.ok("/login", url.Values{"username": {"root1"}, "password": {"correct horse battery"}})
	if strings.Contains(a.page("/customers"), notice) || strings.Contains(other.page("/"), notice) {
		t.Fatal("hidden notice still shown")
	}
	// a foreign Referer never leads away from the panel
	req, _ = http.NewRequest(http.MethodPost, a.base+"/settings/updates/hide-notice", nil)
	req.Header.Set("Origin", a.base)
	req.Header.Set("Referer", "https://evil.example//x")
	if resp, err = a.c.Do(req); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if loc := resp.Header.Get("Location"); !strings.HasPrefix(loc, "/") || strings.HasPrefix(loc, "//") {
		t.Fatalf("redirect to %q", loc)
	}

	// back after five days
	now = now.Add(updateNoticePause + time.Minute)
	if !strings.Contains(a.page("/customers"), notice) {
		t.Fatal("notice not back after five days")
	}
	// hidden again, then a newer version shows it at once
	a.ok("/settings/updates/hide-notice", url.Values{})
	newest = "0.11.1"
	now = now.Add(updateCheckEvery)
	e.srv.autoCheckRelease(ctx)
	if !strings.Contains(a.page("/customers"), "HostZit 0.11.1 is available") {
		t.Fatal("newer version hidden")
	}
	// a failed check keeps the release found before
	fail = true
	now = now.Add(updateCheckEvery)
	e.srv.autoCheckRelease(ctx)
	if !strings.Contains(a.page("/customers"), "HostZit 0.11.1 is available") {
		t.Fatal("failed check hid the release")
	}
	if !strings.Contains(a.page("/settings/updates"), "offline") {
		t.Fatal("failed check not shown on the Updates page")
	}
	fail = false

	// switched off: no automatic check any more, the manual one still works
	n := checks.Load()
	a.ok("/settings/updates", url.Values{"channel": {"official"}}) // saving checks once (?check=1)
	now = now.Add(2 * updateCheckEvery)
	e.srv.autoCheckRelease(ctx)
	if checks.Load() > n+1 {
		t.Fatalf("automatic check while switched off: %d → %d", n, checks.Load())
	}
	if !strings.Contains(a.page("/settings/updates?check=1"), "notes of 0.11.1") || checks.Load() != n+2 {
		t.Fatal("manual check while the automatic one is off")
	}
	// installed: no notice once the panel runs the new version
	e.srv.Version = "0.11.1"
	if strings.Contains(a.page("/customers"), notice) {
		t.Fatal("notice for the installed version")
	}
}
