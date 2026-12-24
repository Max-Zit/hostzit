package helper

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

const (
	testCust  = "11111111-2222-4333-8444-555555555555"
	otherCust = "99999999-2222-4333-8444-555555555555"
)

// ownerTest: account shop has restore points of the customer now (A), of
// an earlier customer with the same name (B), two of older versions
// without a customer tag (C before the customer was created, D after) and
// one of another account that a wrong filter would let through (E).
func ownerTest(t *testing.T) (*Helper, *fakeRun) {
	t.Helper()
	h, fr := restoreTest(t)
	fr.out["snapshots --json"] = `[
 {"id":"aaaaaaaa00000001","time":"2026-12-10T00:00:00Z","tags":["hz","acct:shop","cust:` + testCust + `"]},
 {"id":"bbbbbbbb00000002","time":"2026-11-10T00:00:00Z","tags":["hz","acct:shop","cust:` + otherCust + `"]},
 {"id":"cccccccc00000003","time":"2026-11-01T00:00:00Z","tags":["hz","acct:shop"]},
 {"id":"dddddddd00000004","time":"2026-12-02T00:00:00Z","tags":["hz","acct:shop"]},
 {"id":"eeeeeeee00000005","time":"2026-12-03T00:00:00Z","tags":["hz","acct:blog"]}]`
	return h, fr
}

var testSince = time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)

func pointIDs(t *testing.T, r Response) []string {
	t.Helper()
	if !r.OK {
		t.Fatal(r.Error)
	}
	var pts []RestorePoint
	if err := json.Unmarshal(r.Result, &pts); err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, p := range pts {
		ids = append(ids, p.ID[:8])
	}
	return ids
}

// R-V6: a new customer with the name of a deleted one sees only its own
// restore points (and those of older versions made after it was created).
func TestRestorePointsOfTheCustomerOnly(t *testing.T) {
	h, fr := ownerTest(t)
	got := pointIDs(t, call(t, h, "rbackup.points", pointsArgs(map[string]any{"customer": testCust, "since": testSince})))
	if strings.Join(got, ",") != "aaaaaaaa,dddddddd" {
		t.Fatalf("points of the customer: %v", got)
	}
	// the filter goes to restic as ONE tag list (all tags must match)
	if !fr.has("snapshots --json --host hostzit --tag hz,acct:shop") {
		t.Fatalf("snapshots not filtered by both tags: %v", fr.calls)
	}
	// an older panel (no customer): everything of the account, never another account's
	got = pointIDs(t, call(t, h, "rbackup.points", pointsArgs(nil)))
	if strings.Join(got, ",") != "aaaaaaaa,dddddddd,bbbbbbbb,cccccccc" {
		t.Fatalf("points without a customer: %v", got)
	}
	// browsing or restoring a point of the earlier customer is refused
	for _, op := range []string{"rbackup.ls", "rbackup.manifest", "rbackup.dbs", "rbackup.restore.files"} {
		for _, snap := range []string{"bbbbbbbb00000002", "cccccccc00000003", "eeeeeeee00000005"} {
			r := call(t, h, op, restoreArgs(map[string]any{"customer": testCust, "since": testSince, "snapshot": snap}))
			if r.OK && op != "rbackup.dbs" || !r.OK && !strings.Contains(r.Error, "no such restore point") {
				t.Errorf("%s %s: %+v", op, snap, r)
			}
		}
	}
	if r := call(t, h, "rbackup.points", pointsArgs(map[string]any{"customer": "x;rm"})); r.OK {
		t.Fatal("invalid customer accepted")
	}
}

// R-V6: deleting a customer removes its restore points and the untagged
// ones of the name by id (never with a tag filter that could match other
// accounts); another customer's with the same name (B) stay.
func TestRestorePointsDroppedWithTheAccount(t *testing.T) {
	h, fr := ownerTest(t)
	if r := call(t, h, "rbackup.drop", map[string]any{"dest": RemoteDest{Type: "local", Path: "/var/backups/hostzit"}, "account": "shop"}); r.OK {
		t.Fatal("drop without the customer accepted")
	}
	r := call(t, h, "rbackup.drop", map[string]any{"dest": RemoteDest{Type: "local", Path: "/var/backups/hostzit"}, "account": "shop", "customer": testCust})
	if !r.OK {
		t.Fatal(r.Error)
	}
	var forget []string
	for _, c := range fr.calls {
		if strings.Contains(c, " forget") {
			forget = append(forget, c)
		}
	}
	if len(forget) != 1 {
		t.Fatalf("forget calls: %v", forget)
	}
	f := forget[0]
	for _, id := range []string{"aaaaaaaa00000001", "cccccccc00000003", "dddddddd00000004"} {
		if !strings.Contains(f, id) {
			t.Errorf("%s not removed: %s", id, f)
		}
	}
	if strings.Contains(f, "eeeeeeee") || strings.Contains(f, "bbbbbbbb") || strings.Contains(f, "--tag") || !strings.HasSuffix(f, "--prune") {
		t.Fatalf("wrong forget: %s", f)
	}
}

// The retention of one account: both tags in one list (two --tag options
// would match every account's restore points).
func TestForgetOfOneAccountAndsTheTags(t *testing.T) {
	h, fr := ownerTest(t)
	dest := RemoteDest{Type: "local", Path: "/var/backups/hostzit"}
	if r := call(t, h, "rbackup.forget", map[string]any{"dest": dest, "daily": 7, "account": "shop"}); !r.OK {
		t.Fatal(r.Error)
	}
	if r := call(t, h, "rbackup.forget", map[string]any{"dest": dest, "daily": 7}); !r.OK {
		t.Fatal(r.Error)
	}
	var lines []string
	for _, c := range fr.calls {
		if strings.Contains(c, " forget ") {
			lines = append(lines, c)
		}
	}
	if len(lines) != 2 || !strings.Contains(lines[0], "forget --tag hz,acct:shop --group-by") || strings.Count(lines[0], "--tag") != 1 ||
		!strings.Contains(lines[1], "forget --tag hz --group-by") {
		t.Fatalf("forget: %v", lines)
	}
}

// R-V1 + R-V6: restic reads the home through the read-only nosymfollow
// view, the restore point carries the customer, and older restore points
// made since the customer exists are tagged with it.
func TestRestorePointRun(t *testing.T) {
	h, fr := ownerTest(t)
	r := call(t, h, "rbackup.run", map[string]any{"dest": RemoteDest{Type: "local", Path: "/var/backups/hostzit"}, "account": "shop", "customer": testCust, "since": testSince})
	if !r.OK {
		t.Fatal(r.Error)
	}
	var backup, tag string
	for _, c := range fr.calls {
		if strings.Contains(c, " backup --json") {
			backup = c
		}
		if strings.Contains(c, " tag --add") {
			tag = c
		}
	}
	want := "nice -n 19 ionice -c 3 unshare --mount --propagation private -- /usr/lib/hostzit/hostzit-helper backup-ro-exec /home/shop -- env RESTIC_PASSWORD_FILE="
	if !strings.HasPrefix(backup, want) || !strings.Contains(backup, "--tag hz --tag acct:shop --tag cust:"+testCust) {
		t.Fatalf("backup: %s", backup)
	}
	if !strings.HasSuffix(tag, "tag --add cust:"+testCust+" dddddddd00000004") {
		t.Fatalf("adoption: %q", tag)
	}
}

// R-S7: two restore points of one account never run at once (they share
// the stage folder); another account is not held up.
func TestRestorePointOneAtATime(t *testing.T) {
	h, _ := ownerTest(t)
	old := backupLockWait
	backupLockWait = 50 * time.Millisecond
	defer func() { backupLockWait = old }()
	unlock, err := lockRBackup(context.Background(), "shop", false)
	if err != nil {
		t.Fatal(err)
	}
	dest := RemoteDest{Type: "local", Path: "/var/backups/hostzit"}
	if r := call(t, h, "rbackup.run", map[string]any{"dest": dest, "account": "shop"}); r.OK || !strings.Contains(r.Error, "being made") {
		t.Fatalf("second run of shop: %+v", r)
	}
	if r := call(t, h, "rbackup.run", map[string]any{"dest": dest, "account": "blog"}); !r.OK {
		t.Fatalf("blog: %+v", r)
	}
	unlock()
	if r := call(t, h, "rbackup.run", map[string]any{"dest": dest, "account": "shop"}); !r.OK {
		t.Fatalf("shop after the first: %+v", r)
	}
}

func TestReadOnlyHomeArgs(t *testing.T) {
	home, argv, err := roHomeParse([]string{"/home/shop", "--", "env", "A=1", "restic"})
	if err != nil || home != "/home/shop" || strings.Join(argv, " ") != "env A=1 restic" {
		t.Fatal(home, argv, err)
	}
	for _, bad := range [][]string{{"/home/shop", "env"}, {"/etc", "--", "env"}, {"/home/shop/../root", "--", "env"}, {"/home/Shop", "--", "env"}, {"/home/shop/", "--", "env"}, {"/home/shop"}} {
		if _, _, err := roHomeParse(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	if err := RunReadOnlyHome([]string{"/etc", "--", "sh"}); err == nil {
		t.Fatal("RunReadOnlyHome accepted /etc")
	}
}

// Fail closed: a kernel that ignores nosymfollow (before 5.10) gives no backup.
func TestReadOnlyHomeVerify(t *testing.T) {
	line := func(target, opts string) string {
		return "36 35 98:0 / " + target + " " + opts + " master:1 - ext4 /dev/root rw,errors=continue\n"
	}
	base := line("/", "rw,relatime") + line("/home/shop", "rw,relatime")
	if err := roHomeVerify(strings.NewReader(base+line("/home/shop", "ro,nosuid,nodev,noexec,nosymfollow,relatime")), "/home/shop"); err != nil {
		t.Fatal(err)
	}
	if err := roHomeVerify(strings.NewReader(base+line("/home/shop", "ro,nosuid,nodev,noexec,relatime")), "/home/shop"); err != errNoSymFollow {
		t.Fatalf("old kernel: %v", err)
	}
	if err := roHomeVerify(strings.NewReader(base+line("/home/shop", "rw,nosymfollow")), "/home/shop"); err == nil {
		t.Fatal("writable view accepted")
	}
	if err := roHomeVerify(strings.NewReader(line("/", "rw")), "/home/shop"); err == nil {
		t.Fatal("no mount accepted")
	}
	// the topmost mount counts, and escaped names are read
	if err := roHomeVerify(strings.NewReader(line("/home/shop", "ro,nosymfollow")+line("/home/shop", "rw")), "/home/shop"); err == nil {
		t.Fatal("lower mount counted")
	}
	if opts, ok := mountOptions(strings.NewReader(line(`/mnt/a\040b`, "ro")), "/mnt/a b"); !ok || opts[0] != "ro" {
		t.Fatal(opts, ok)
	}
}

// R-V5: whole-account work gets hours, everything else the usual 30 minutes.
func TestLongOpTimeouts(t *testing.T) {
	for _, op := range []string{"rbackup.run", "rbackup.forget", "rbackup.restore.files", "rbackup.restore.db", "rbackup.drop", "backup.create", "backup.transfer",
		"backup.point", "backup.restore", "transfer.send", "transfer.import", "db.import", "import.mail", "import.stage", "import.hostzit", "import.cpanel"} {
		if OpTimeout(op) != LongOpTimeout {
			t.Errorf("%s: %s", op, OpTimeout(op))
		}
	}
	for _, op := range []string{"site.apply", "rbackup.points", "rbackup.ls", "import.list", "db.query", "files"} {
		if OpTimeout(op) != 30*time.Minute {
			t.Errorf("%s: %s", op, OpTimeout(op))
		}
	}
}

func pointsArgs(extra map[string]any) map[string]any {
	a := restoreArgs(extra)
	delete(a, "snapshot")
	return a
}
