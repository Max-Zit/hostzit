package web

import (
	"context"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// After an update that raised confGen every account and site is written
// once (account first, then its sites); later starts write nothing.
func TestUpgradeConfigs(t *testing.T) {
	e := newEnv(t)
	a := e.setupAdmin()
	a.ok("/settings/hosting", url.Values{"mode": {"shared"}, "server_name": {"host1.hostzit.test"}, "ipv4": {"192.0.2.10"}, "nameservers": {"ns1.hostzit.test\nns2.hostzit.test"},
		"default_php": {"8.4"}, "grace_days": {"14"}, "spf": {"v=spf1 a mx ~all"}})
	a.ok("/packages/new", url.Values{"name": {"Basic"}, "slug": {"basic"}, "max_sites": {"3"}, "max_dbs": {"3"}, "max_zones": {"3"}, "disk_mb": {"5000"}, "inodes": {"100000"},
		"cpu_percent": {"100"}, "memory_mb": {"1024"}, "processes": {"80"}, "io_weight": {"100"}, "php_workers": {"6"}, "php_memory_mb": {"256"}, "upload_mb": {"64"}, "mail_per_hour": {"100"}})
	a.ok("/customers/new", url.Values{"username": {"shop"}, "package": {"1"}, "domain": {"shop.example.com"}, "password": {"shop password 123"}, "email": {"s@example.com"}})
	e.srv.Wait()
	ctx := context.Background()
	reset := func() {
		e.hp.mu.Lock()
		e.hp.calls = nil
		e.hp.mu.Unlock()
	}

	// an installation from before 0.14.0: no generation stored
	reset()
	e.srv.upgradeConfigs(ctx)
	e.srv.Wait()
	e.hp.mu.Lock()
	calls := append([]string(nil), e.hp.calls...)
	e.hp.mu.Unlock()
	acc, site := -1, -1
	for i, c := range calls {
		if strings.HasPrefix(c, "account.apply ") && acc < 0 {
			acc = i
		}
		if strings.HasPrefix(c, "site.apply ") && strings.Contains(c, "shop.example.com") && site < 0 {
			site = i
		}
	}
	if acc < 0 || site < 0 || site < acc {
		t.Fatalf("account then site expected: %v", calls)
	}
	var gen int
	if err := e.st.GetSetting(ctx, settingConfGen, &gen); err != nil || gen != confGen {
		t.Fatalf("generation %d, %v", gen, err)
	}
	// the site file is the new one: whole-path symlink checks
	files, _ := filepath.Glob(filepath.Join(e.root, "etc", "nginx", "zit.d", "hostzit", "sites", "shop", "*.conf"))
	if len(files) == 0 {
		t.Fatal("no site file")
	}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil || strings.Contains(string(b), "from=") || !strings.Contains(string(b), "disable_symlinks if_not_owner;") {
			t.Fatalf("%s: %v\n%s", f, err, b)
		}
	}

	// the next start: nothing to do
	reset()
	e.srv.upgradeConfigs(ctx)
	e.srv.Wait()
	if e.hp.called("account.apply") || e.hp.called("site.apply") {
		t.Fatalf("written again: %v", e.hp.calls)
	}
}

// A customer whose account apply fails still gets its sites written; the
// generation is recorded only when everything worked, and the next start
// writes only the customers that failed.
func TestUpgradeConfigsRetriesFailed(t *testing.T) {
	e, a, shop, sc := logicEnv(t)
	a.ok("/customers/new", url.Values{"username": {"blog"}, "package": {"1"}, "domain": {"blog.example.com"}, "password": {"blog password 123"}})
	e.srv.Wait()
	ctx := context.Background()
	_ = e.st.DeleteSetting(ctx, settingConfGen)
	reset := func(fail func(op, args string) error) {
		sc.mu.Lock()
		sc.calls, sc.fail = nil, fail
		sc.mu.Unlock()
	}
	reset(func(op, args string) error {
		if op == "account.apply" && strings.Contains(args, `"name":"shop"`) {
			return errors.New("broken")
		}
		return nil
	})
	e.srv.upgradeConfigs(ctx)
	e.srv.Wait()
	if !sc.has("site.apply", "shop.example.com") || !sc.has("site.apply", "blog.example.com") {
		t.Fatalf("sites of the failed account not written: %v", sc.calls)
	}
	var gen int
	_ = e.st.GetSetting(ctx, settingConfGen, &gen)
	var pending confPending
	_ = e.st.GetSetting(ctx, settingConfGenPending, &pending)
	if gen != 0 || pending.Gen != confGen || len(pending.Customers) != 1 || pending.Customers[0] != shop.ID {
		t.Fatalf("generation %d, pending %+v", gen, pending)
	}
	// next start: only shop, and now it works
	reset(nil)
	e.srv.upgradeConfigs(ctx)
	e.srv.Wait()
	sc.mu.Lock()
	for _, c := range sc.calls {
		if strings.HasPrefix(c, "account.apply") && !strings.Contains(c, `"name":"shop"`) {
			t.Errorf("another account written again: %s", c)
		}
	}
	sc.mu.Unlock()
	if sc.called("account.apply") != 1 {
		t.Fatalf("shop not tried again: %v", sc.calls)
	}
	_ = e.st.GetSetting(ctx, settingConfGen, &gen)
	pending = confPending{}
	_ = e.st.GetSetting(ctx, settingConfGenPending, &pending)
	if gen != confGen || len(pending.Customers) != 0 {
		t.Fatalf("generation %d, pending %+v", gen, pending)
	}
}

func (s *scripted) has(prefix, sub string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, c := range s.calls {
		if strings.HasPrefix(c, prefix) && strings.Contains(c, sub) {
			return true
		}
	}
	return false
}
