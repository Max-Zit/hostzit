package helper

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/max-zit/hostzit/internal/hosting"
)

func touch(t *testing.T, root, p string) {
	t.Helper()
	full := filepath.Join(root, filepath.FromSlash(p))
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
}

func callIndex(fr *fakeRun, sub string) int {
	fr.mu.Lock()
	defer fr.mu.Unlock()
	for i, c := range fr.calls {
		if strings.Contains(c, sub) {
			return i
		}
	}
	return -1
}

// R-V3: a home folder that cannot be made is a warning; the account's
// limits, PHP and quota are still applied.
func TestAccountApplyHomeErrorIsWarning(t *testing.T) {
	h, fr, root, _ := newTest(t)
	touch(t, root, "/usr/sbin/setquota")
	touch(t, root, hosting.HomeDir("shop")+"/logs") // a file where a folder belongs
	r := call(t, h, "account.apply", testAccount())
	if !r.OK {
		t.Fatal(r.Error)
	}
	if !strings.Contains(string(r.Result), "warnings") || !strings.Contains(string(r.Result), "logs") {
		t.Fatalf("no warning: %s", r.Result)
	}
	for _, want := range []string{"setquota -u shop", "systemctl restart hz-php-shop-84.service", "systemctl enable --now hz-cage-shop.service"} {
		if !fr.has(want) {
			t.Errorf("missing %q", want)
		}
	}
}

// R-V3: a suspension writes the mailer's marker and stops timers, units
// and the slice before anything else can fail; a lowered package still
// gets its limits when a later step fails.
func TestAccountApplySuspendFirst(t *testing.T) {
	h, fr, root, _ := newTest(t)
	touch(t, root, "/usr/sbin/setquota")
	if r := call(t, h, "account.apply", testAccount()); !r.OK {
		t.Fatal(r.Error)
	}
	for _, u := range []string{"hz-cron-shop-1.timer", "hz-cron-shop-1.service", "hz-redis-shop.service", "hz-app-shop-api.service", "hz-appsock-shop-api.socket", "hz-cron-shopx-1.timer"} {
		touch(t, root, systemdDir+u)
	}
	fr.calls = nil
	a := testAccount()
	a.Suspended = true
	a.PHPVersions = []string{"8.3"} // not installed: the apply fails later
	a.Limits.MemoryMB = 256
	a.Limits.DiskMB = 500
	r := call(t, h, "account.apply", a)
	if r.OK || !strings.Contains(r.Error, "8.3") {
		t.Fatalf("want the PHP error, got %+v", r)
	}
	if m := read(t, root, accountsDir+"/shop.json"); !strings.Contains(m, `"suspended":true`) {
		t.Fatalf("marker: %s", m)
	}
	lock := callIndex(fr, "usermod -L -e 1 shop")
	timers := callIndex(fr, "systemctl disable --now hz-cron-shop-1.timer")
	units := callIndex(fr, "systemctl stop hz-app-shop-api.service hz-appsock-shop-api.socket hz-php-shop-84.service hz-redis-shop.service")
	slice := callIndex(fr, "systemctl stop hz-shop.slice")
	kill := callIndex(fr, "pkill -KILL -u shop")
	if lock < 0 || timers < 0 || units < 0 || slice < 0 || kill < 0 || !(lock < timers && timers < units && units < slice && slice < kill) {
		t.Fatalf("order lock %d timers %d units %d slice %d kill %d: %v", lock, timers, units, slice, kill, fr.calls)
	}
	if fr.has("hz-cron-shopx-1.timer") {
		t.Fatal("another account's timer touched")
	}
	if !strings.Contains(read(t, root, systemdDir+"hz-shop.slice"), "MemoryMax=256M") {
		t.Fatal("lower limits not written")
	}
	if !fr.has("setquota -u shop 512000 512000") {
		t.Fatalf("quota not applied: %v", fr.calls)
	}
}

// R-V3: timers that are to stop are disabled before the scripts are
// written, so a failed write leaves no job of a suspended account running.
func TestCronApplyStopsTimersFirst(t *testing.T) {
	h, fr, root, _ := newTest(t)
	if r := call(t, h, "account.apply", testAccount()); !r.OK {
		t.Fatal(r.Error)
	}
	jobs := []hosting.CronJob{{ID: 1, Schedule: "*/5 * * * *", Command: "php -v", Enabled: true}, {ID: 2, Schedule: "*/5 * * * *", Command: "php -v", Enabled: true}}
	if r := call(t, h, "cron.apply", cronArgs{Account: "shop", Jobs: jobs}); !r.OK {
		t.Fatal(r.Error)
	}
	touch(t, root, systemdDir+"hz-cron-shop-9.timer") // a removed job
	fr.calls = nil
	fr.fail["systemd-run"] = true
	jobs[0].Enabled, jobs[1].Enabled = false, false
	if r := call(t, h, "cron.apply", cronArgs{Account: "shop", Jobs: jobs}); r.OK {
		t.Fatal("the failed script write was not reported")
	}
	if !fr.has("systemctl disable --now hz-cron-shop-1.timer hz-cron-shop-2.timer hz-cron-shop-9.timer") {
		t.Fatalf("timers not stopped first: %v", fr.calls)
	}
	// a normal run disables each timer once
	delete(fr.fail, "systemd-run")
	fr.calls = nil
	if r := call(t, h, "cron.apply", cronArgs{Account: "shop", Jobs: jobs}); !r.OK {
		t.Fatal(r.Error)
	}
	n := 0
	for _, c := range fr.calls {
		n += strings.Count(c, "hz-cron-shop-1.timer")
	}
	if n != 1 {
		t.Fatalf("timer 1 handled %d times: %v", n, fr.calls)
	}
}

// db.import (moves, cPanel and HostZit imports) loads customer-written SQL:
// a dump with owners (DEFINER) of anyone, also the account's own users, is
// not loaded (a note says to make those objects by hand), and the loader
// never gets SET USER: a dump that builds its CREATE DEFINER at run time
// (no DEFINER word to find) still meets only the plain one-database user.
func TestDBImportDefiners(t *testing.T) {
	setup := func(dump string) (*Helper, *fakeRun) {
		h, fr, root, _ := newTest(t)
		fr.users["passwd:shop"] = "shop:x:1000005:1000005::/home/shop:/bin/bash"
		_ = os.MkdirAll(filepath.Join(root, "var/lib/hostzit/cages/shop/.hz"), 0o755)
		fr.out = map[string]string{"/usr/bin/cat -- /home/shop/.hz-import/mysql-shop_wp.sql": dump}
		return h, fr
	}
	args := dbImportArgs{Account: "shop", DB: "shop_wp", File: ".hz-import/mysql-shop_wp.sql"}

	// own owners, root as an owner, another database: refused, no user made
	for _, dump := range []string{
		definerDump,
		strings.Replace(definerDump, "`shop_app`@`localhost`*/ /*!50003 TRIGGER", "`root`@`localhost`*/ /*!50003 TRIGGER", 1),
		"CREATE TABLE t (a int);\nUSE `other_wp`;\n",
	} {
		h, fr := setup(dump)
		if r := call(t, h, "db.import", args); r.OK || !strings.Contains(r.Error, "not imported") {
			t.Fatalf("refused dump: %+v", r)
		}
		if fr.has("CREATE USER") || fr.has("/usr/bin/mariadb") || fr.has("SET USER") {
			t.Fatalf("something done: %v", fr.calls)
		}
	}
	h, _ := setup(definerDump)
	if r := call(t, h, "db.import", args); !strings.Contains(r.Error, DumpOwnersNote) {
		t.Fatalf("no owners note: %+v", r)
	}

	// dynamic SQL hides the clause from the scan: loaded, but only by the
	// plain user in the cage, never with SET USER
	dyn := "CREATE TABLE t (a int);\n" +
		"EXECUTE IMMEDIATE CONCAT('CREATE DEF','INER=`root`@`localhost` PROCEDURE p() GRANT ALL ON *.* TO shop_app@localhost');\n" +
		"CALL p();\n"
	for _, dump := range []string{dyn, "CREATE TABLE t (a int);\n"} {
		h, fr := setup(dump)
		if r := call(t, h, "db.import", args); !r.OK {
			t.Fatalf("plain: %+v", r)
		}
		if fr.has("SET USER") || !fr.has("-- /usr/bin/mariadb --defaults-file=/tmp/.hzq-") || fr.has("/var/lib/hostzit/private/.hzq-") {
			t.Fatalf("loader: %v", fr.calls)
		}
		// D18: the dump reaches the sandboxed client on stdin, never through
		// `-e "source <file>"` (which ran \! and source lines of the file)
		if !importLoaderSandboxed(fr) || fr.has("source ") || loaderStdin(fr) != dump {
			t.Fatalf("loader not fed on stdin in sandbox mode: %v", fr.calls)
		}
	}
}

// importLoaderSandboxed: every mariadb client of a db.import ran in sandbox
// mode without LOAD DATA LOCAL and without -e.
func importLoaderSandboxed(fr *fakeRun) bool {
	fr.mu.Lock()
	defer fr.mu.Unlock()
	seen := false
	for _, c := range fr.argv {
		if !strings.Contains(c, "-- /usr/bin/mariadb --defaults-file=/tmp/.hzq-") {
			continue
		}
		seen = true
		if !strings.Contains(c, " --sandbox --local-infile=0 ") || strings.Contains(c, " -e ") || !strings.Contains(c, "--database=shop_wp") {
			return false
		}
	}
	return seen
}

// loaderStdin is what the (last) caged mariadb client got on stdin.
func loaderStdin(fr *fakeRun) string {
	fr.mu.Lock()
	defer fr.mu.Unlock()
	in := ""
	for i, c := range fr.argv {
		if strings.Contains(c, "-- /usr/bin/mariadb --defaults-file=/tmp/.hzq-") {
			in = fr.stdin[i]
		}
	}
	return in
}

// A real mariadb-dump with a view, triggers, routines and an event: the
// tables and their data are loaded from a copy without those objects (by
// the plain one-database user, never SET USER), the objects are named in
// the answer and their statements are moved into the home as the account.
func TestDBImportLeavesOutObjectsWithOwners(t *testing.T) {
	dump, err := os.ReadFile("testdata/dump-mariadb-10.11.sql")
	if err != nil {
		t.Fatal(err)
	}
	h, fr, root, _ := newTest(t)
	fr.users["passwd:shop"] = "shop:x:1000005:1000005::/home/shop:/bin/bash"
	_ = os.MkdirAll(filepath.Join(root, "var/lib/hostzit/cages/shop/.hz"), 0o755)
	fr.out = map[string]string{"/usr/bin/cat -- /home/shop/.hz-import/mysql-shop_wp.sql": string(dump)}
	r := call(t, h, "db.import", dbImportArgs{Account: "shop", DB: "shop_wp", File: ".hz-import/mysql-shop_wp.sql"})
	if !r.OK {
		t.Fatalf("import: %+v", r)
	}
	var res DBImportResult
	if err := json.Unmarshal(r.Result, &res); err != nil {
		t.Fatal(err)
	}
	if strings.Join(res.LeftOut, ", ") != "trigger orders_bi, trigger orders_au, view big_orders, event purge_log, function order_total, procedure touch_order" || res.File != "hostzit-left-out-shop_wp.sql" {
		t.Fatalf("answer %+v", res)
	}
	if fr.has("SET USER") || !fr.has("-- /usr/bin/mariadb --defaults-file=/tmp/.hzq-") || !fr.has("-- /usr/bin/cat -- /tmp/import-") || fr.has("source ") || !importLoaderSandboxed(fr) {
		t.Fatalf("loader: %v", fr.calls)
	}
	if !fr.has("-- /usr/bin/mv -f -T -- /tmp/left-out-") || !fr.has("/home/shop/hostzit-left-out-shop_wp.sql") {
		t.Fatalf("the left-out statements were not moved into the home as the account: %v", fr.calls)
	}
	// the copy and the statements are gone from the tmp afterwards
	left, _ := filepath.Glob(filepath.Join(root, "var/lib/hostzit/tmp/shop", "*.sql"))
	if len(left) != 0 {
		t.Fatalf("left in the tmp: %v", left)
	}
}
