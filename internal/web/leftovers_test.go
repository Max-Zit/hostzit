package web

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/max-zit/hostzit/internal/helper"
	"github.com/max-zit/hostzit/internal/store"
)

// opHook answers some helper operations itself and records all of them.
type opHook struct {
	next  Helper
	mu    sync.Mutex
	calls []string
	// answer: handled ops return their error and fill result from out
	answer func(op string) (out any, err error, handled bool)
}

func (o *opHook) CallAs(ctx context.Context, by, reqID, op string, args, result any) error {
	b, _ := json.Marshal(args)
	o.mu.Lock()
	o.calls = append(o.calls, op+" "+string(b))
	answer := o.answer
	o.mu.Unlock()
	if answer != nil {
		if out, err, ok := answer(op); ok {
			if err == nil && out != nil && result != nil {
				raw, _ := json.Marshal(out)
				err = json.Unmarshal(raw, result)
			}
			return err
		}
	}
	return o.next.CallAs(ctx, by, reqID, op, args, result)
}

func (o *opHook) set(f func(op string) (any, error, bool)) {
	o.mu.Lock()
	o.answer = f
	o.mu.Unlock()
}

func (o *opHook) called(prefix string) []string {
	o.mu.Lock()
	defer o.mu.Unlock()
	var out []string
	for _, c := range o.calls {
		if strings.HasPrefix(c, prefix) {
			out = append(out, c)
		}
	}
	return out
}

func leftoverEnv(t *testing.T) (*env, *client, *opHook) {
	t.Helper()
	e := newEnv(t)
	a := e.setupAdmin()
	a.ok("/settings/hosting", url.Values{"mode": {"shared"}, "ipv4": {"192.0.2.10"}, "nameservers": {"ns1.hostzit.test"}, "default_php": {"8.4"}, "grace_days": {"0"}})
	a.ok("/packages/new", url.Values{"name": {"P"}, "slug": {"p"}, "max_sites": {"3"}, "max_dbs": {"3"}, "max_zones": {"3"}, "disk_mb": {"100"}, "inodes": {"0"},
		"cpu_percent": {"0"}, "memory_mb": {"0"}, "processes": {"0"}, "io_weight": {"100"}, "php_workers": {"2"}, "php_memory_mb": {"128"}, "upload_mb": {"8"}, "mail_per_hour": {"0"}})
	hook := &opHook{next: e.hp}
	e.srv.help = hook
	return e, a, hook
}

func (e *env) customer(name string) *store.Customer {
	e.t.Helper()
	c, err := e.st.CustomerByRef(context.Background(), name)
	if err != nil {
		e.t.Fatal(err)
	}
	return c
}

// R-c: a zone the DNS server did not remove at the delete is tried again;
// zones HostZit does not know are only reported.
func TestLeftoverZones(t *testing.T) {
	e, a, hook := leftoverEnv(t)
	ctx := context.Background()
	a.ok("/customers/new", url.Values{"username": {"zonegone"}, "package": {"1"}, "password": {"zone gone 12345"}})
	a.ok("/customers/new", url.Values{"username": {"zonekept"}, "package": {"1"}, "password": {"zone kept 12345"}})
	gone, kept := e.customer("zonegone"), e.customer("zonekept")
	for c, z := range map[*store.Customer]string{gone: "gone.test", kept: "kept.test"} {
		if _, err := e.st.CreateZone(ctx, c.ID, z, nil); err != nil {
			t.Fatal(err)
		}
	}
	dnsDown := errors.New("DNS server: connection refused")
	hook.set(func(op string) (any, error, bool) {
		if op == "dns.delete" {
			return nil, dnsDown, true
		}
		return nil, nil, false
	})
	if err := e.srv.deleteAccount(ctx, "test", gone); err != nil {
		t.Fatal(err)
	}
	var q []queuedZone
	_ = e.st.GetSetting(ctx, settingZoneDeletes, &q)
	if len(q) != 1 || q[0].Name != "gone.test" {
		t.Fatalf("queue: %+v", q)
	}
	// the DNS server's zones: one left by the delete (queued), one made by
	// hand, the catalog, another customer's
	hook.set(func(op string) (any, error, bool) {
		switch op {
		case "dns.zones":
			return []helper.DNSZone{{Name: "gone.test", Kind: "Master"}, {Name: "manual.test", Kind: "Native"}, {Name: "catalog.hostzit.test", Kind: "Producer", Catalog: true},
				{Name: "kept.test", Kind: "Master"}, {Name: "sec.test", Kind: "Slave"}}, nil, true
		case "dns.delete":
			return nil, dnsDown, true
		}
		return nil, nil, false
	})
	e.srv.leftoverRound(ctx)
	if got := e.srv.orphanZones(ctx); strings.Join(got, ",") != "manual.test" {
		t.Fatalf("orphans: %v", got)
	}
	_ = e.st.GetSetting(ctx, settingZoneDeletes, &q)
	if len(q) != 1 || q[0].Tries != 1 || !strings.Contains(q[0].Error, "connection refused") {
		t.Fatalf("queue after a failed retry: %+v", q)
	}
	if p := a.page("/"); !strings.Contains(p, "manual.test") || !strings.Contains(p, "pdnsutil delete-zone") {
		t.Fatal("the overview does not list the unknown zone")
	}
	// the DNS server answers again: the left-over zone goes, nothing else
	hook.set(nil)
	n := len(hook.called("dns.delete "))
	e.srv.retryZoneDeletes(ctx)
	_ = e.st.GetSetting(ctx, settingZoneDeletes, &q)
	dels := hook.called("dns.delete ")[n:]
	if len(q) != 0 || len(dels) != 1 || !strings.Contains(dels[0], `"gone.test"`) {
		t.Fatalf("retry: queue %+v, deletes %v", q, dels)
	}
	// a queued name that is HostZit's again is never deleted
	e.srv.queueZoneDelete(ctx, "kept.test")
	e.srv.retryZoneDeletes(ctx)
	_ = e.st.GetSetting(ctx, settingZoneDeletes, &q)
	if len(q) != 0 || len(hook.called("dns.delete ")) != n+1 {
		t.Fatalf("a zone in use was deleted: %v", hook.called("dns.delete "))
	}
}

// R-V6: the restore point operations carry the customer, and deleting a
// customer removes its restore points.
func TestRestorePointsCarryTheCustomer(t *testing.T) {
	e, a, hook := leftoverEnv(t)
	ctx := context.Background()
	if err := e.st.SetSetting(ctx, settingRemoteBackup, RemoteBackup{Enabled: true, Dest: helper.RemoteDest{Type: "local", Path: "/var/backups/hostzit"}}); err != nil {
		t.Fatal(err)
	}
	a.ok("/customers/new", url.Values{"username": {"rpowner"}, "package": {"1"}, "password": {"rp owner 123456"}})
	c := e.customer("rpowner")
	hook.set(func(op string) (any, error, bool) {
		if strings.HasPrefix(op, "rbackup.") {
			return []helper.RestorePoint{}, nil, true
		}
		return nil, nil, false
	})
	if _, _, err := e.srv.restorePoints(ctx, c); err != nil {
		t.Fatal(err)
	}
	if err := e.srv.backupPoint(ctx, "test", helper.RemoteDest{Type: "local", Path: "/var/backups/hostzit"}, c); err != nil {
		t.Fatal(err)
	}
	for _, op := range []string{"rbackup.points ", "rbackup.run "} {
		calls := hook.called(op)
		if len(calls) != 1 {
			t.Fatalf("%s: %v", op, calls)
		}
		var args struct {
			Account, Customer string
			Since             time.Time
		}
		_ = json.Unmarshal([]byte(strings.TrimPrefix(calls[0], op)), &args)
		if args.Account != "rpowner" || args.Customer != c.UUID || args.Since.IsZero() || args.Since.After(time.Now()) {
			t.Fatalf("%s without the customer: %s", op, calls[0])
		}
	}
	if err := e.srv.deleteAccount(ctx, "test", c); err != nil {
		t.Fatal(err)
	}
	e.srv.Wait()
	drop := hook.called("rbackup.drop ")
	if len(drop) != 1 || !strings.Contains(drop[0], `"account":"rpowner"`) || !strings.Contains(drop[0], `"customer":"`+c.UUID+`"`) {
		t.Fatalf("drop: %v", drop)
	}
}

// R-N10: the delete button of the import page; R-V5: a HostZit import that
// fails while unpacking removes the account it made, so it can run again.
func TestImportArchiveDeleteAndRetry(t *testing.T) {
	e, a, hook := leftoverEnv(t)
	dir := filepath.Join(e.root, "var/lib/hostzit/import")
	_ = os.MkdirAll(dir, 0o700)
	p := filepath.Join(dir, "hostzit-shop-20261224.tar.gz")
	_ = os.WriteFile(p, []byte("x"), 0o600)
	a.ok("/import/delete", url.Values{"file": {"hostzit-shop-20261224.tar.gz"}})
	if _, err := os.Stat(p); !os.IsNotExist(err) {
		t.Fatal("the archive is still there")
	}
	if st, _, _ := a.post("/import/delete", url.Values{"file": {"../../../etc/passwd"}}); st != 303 {
		t.Fatalf("bad name: %d", st)
	}

	hook.set(func(op string) (any, error, bool) {
		if op == "import.stage" {
			return nil, &helper.UserError{Msg: "the archive could not be unpacked: disk quota exceeded"}, true
		}
		return nil, nil, false
	})
	ctx := context.Background()
	m := &Manifest{Product: "hostzit", Package: "p", Customer: map[string]string{"username": "redo"}}
	_, _, err := e.srv.importHostZit(ctx, "test", "hostzit-redo.tar.gz", "redo", 0, m, true)
	if err == nil || !strings.Contains(err.Error(), "removed again") || !strings.Contains(err.Error(), "disk quota") {
		t.Fatalf("failed import: %v", err)
	}
	if _, err := e.st.CustomerByRef(ctx, "redo"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("the account of the failed import stayed: %v", err)
	}
	// the next try makes the account again (and stops at the missing archive)
	hook.set(nil)
	if _, _, err := e.srv.importHostZit(ctx, "test", "hostzit-redo.tar.gz", "redo", 0, m, true); err == nil || !strings.Contains(err.Error(), "archive not found") {
		t.Fatalf("second try: %v", err)
	}
	if !slices.ContainsFunc(hook.called("account.delete "), func(s string) bool { return strings.Contains(s, `"redo"`) }) {
		t.Fatal("the account was not removed on the system")
	}
}
