package helper

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// restoreTest is a helper with one restore point of account shop.
func restoreTest(t *testing.T) (*Helper, *fakeRun) {
	t.Helper()
	h, fr, root, _ := newTest(t)
	fr.users["passwd:shop"] = "shop:x:1000005:1000005::/home/shop:/bin/bash"
	for _, d := range []string{"var/lib/hostzit/cages/shop/.hz", "usr/bin"} {
		_ = os.MkdirAll(filepath.Join(root, d), 0o755)
	}
	_ = os.WriteFile(filepath.Join(root, "usr/bin/restic"), []byte("x"), 0o755)
	fr.out = map[string]string{
		"snapshots --json": `[{"id":"abcdef0123456789","time":"2026-12-01T00:00:00Z","tags":["hz","acct:shop"]}]`,
		"ls --json":        `{"path":"/home/shop/sites/a/wp-config.php","type":"file"}`,
		"dump abcdef0123456789 /var/lib/hostzit/backup-stage/shop/db/shop_wp.sql": "CREATE TABLE t (a int);\n",
	}
	return h, fr
}

func restoreArgs(extra map[string]any) map[string]any {
	a := map[string]any{"dest": RemoteDest{Type: "local", Path: "/var/backups/hostzit"}, "account": "shop", "snapshot": "abcdef0123456789"}
	for k, v := range extra {
		a[k] = v
	}
	return a
}

// A database of a restore point is loaded like db.import: a user for that
// one database, the client as the account in its cage in sandbox mode
// (a dump with \! or source is refused by the client), never root's
// client; the database as it is now is saved into ~/backups first.
func TestRestorePointDatabase(t *testing.T) {
	h, fr := restoreTest(t)
	r := call(t, h, "rbackup.restore.db", restoreArgs(map[string]any{"db": "shop_wp"}))
	if !r.OK {
		t.Fatalf("restore: %+v", r)
	}
	var res map[string]string
	_ = json.Unmarshal(r.Result, &res)
	if !strings.HasPrefix(res["saved"], "backups/shop_wp-before-restore-") || !strings.HasSuffix(res["saved"], ".sql.gz") {
		t.Fatalf("saved copy: %+v", res)
	}
	saved, client := -1, -1
	fr.mu.Lock()
	for i, c := range fr.argv {
		if strings.HasPrefix(c, "mariadb ") && strings.HasSuffix(c, " shop_wp") {
			t.Fatalf("root's client loads the dump: %q", c)
		}
		if strings.Contains(c, "/usr/bin/mv /tmp/export-") && strings.Contains(c, "/home/shop/backups/shop_wp-before-restore-") {
			saved = i
		}
		if strings.Contains(c, "-- /usr/bin/mariadb ") {
			client = i
			if !strings.HasPrefix(c, "systemd-run ") || !strings.Contains(c, "-p User=shop") || !strings.Contains(c, "RootDirectory=/var/lib/hostzit/cages/shop") ||
				!strings.Contains(c, "-- /usr/bin/mariadb --defaults-file=/tmp/.hzq-") || !strings.Contains(c, " --sandbox ") || !strings.HasSuffix(c, " --database=shop_wp") {
				t.Fatalf("client command %q", c)
			}
			if fr.stdin[i] != "CREATE TABLE t (a int);\n" {
				t.Fatalf("client input %q", fr.stdin[i])
			}
		}
	}
	fr.mu.Unlock()
	if saved < 0 || client < 0 || saved > client {
		t.Fatalf("no copy before the restore (copy %d, client %d): %v", saved, client, fr.argv)
	}
	if !fr.has("GRANT ALL PRIVILEGES ON `shop\\_wp`.* TO 'hzq_shop_") || !fr.has("DROP USER IF EXISTS 'hzq_shop_") {
		t.Fatalf("temporary user not made and dropped: %v", fr.calls)
	}
	// no copy, no restore
	h, fr = restoreTest(t)
	fr.fail["mariadb-dump"] = true
	if r := call(t, h, "rbackup.restore.db", restoreArgs(map[string]any{"db": "shop_wp"})); r.OK || !strings.Contains(r.Error, "nothing was restored") {
		t.Fatalf("restore without a copy: %+v", r)
	}
	if fr.has("/usr/bin/mariadb") || fr.has("CREATE USER") {
		t.Fatalf("restored without a copy: %v", fr.calls)
	}
	// another account's database
	if r := call(t, h, "rbackup.restore.db", restoreArgs(map[string]any{"db": "other_wp"})); r.OK {
		t.Fatal("database of another account restored")
	}
}

// A single file is written beside its place and renamed over it only when
// complete; a broken stream leaves the file as it was.
func TestRestorePointFile(t *testing.T) {
	h, fr := restoreTest(t)
	if r := call(t, h, "rbackup.restore.files", restoreArgs(map[string]any{"path": "sites/a/wp-config.php"})); !r.OK {
		t.Fatalf("restore: %+v", r)
	}
	dd, mv := -1, -1
	for i, c := range fr.argv {
		if strings.Contains(c, "-- /usr/bin/dd of=/home/shop/sites/a/wp-config.php.hz-restore conv=excl") {
			dd = i
		}
		if strings.Contains(c, "of=/home/shop/sites/a/wp-config.php ") {
			t.Fatalf("written in place: %q", c)
		}
		if strings.HasSuffix(c, "-- /usr/bin/mv -f -T -- /home/shop/sites/a/wp-config.php.hz-restore /home/shop/sites/a/wp-config.php") {
			mv = i
		}
	}
	if dd < 0 || mv < dd {
		t.Fatalf("not written beside and renamed (dd %d, mv %d): %v", dd, mv, fr.argv)
	}
	h, fr = restoreTest(t)
	fr.fail["of=/home/shop/sites/a/wp-config.php.hz-restore"] = true
	if r := call(t, h, "rbackup.restore.files", restoreArgs(map[string]any{"path": "sites/a/wp-config.php"})); r.OK {
		t.Fatal("broken stream reported as restored")
	}
	if fr.has("/usr/bin/mv -f -T") || !fr.has("/usr/bin/rm -f -- /home/shop/sites/a/wp-config.php.hz-restore") {
		t.Fatalf("broken restore: %v", fr.argv)
	}
}
