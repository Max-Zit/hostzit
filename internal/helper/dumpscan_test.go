package helper

import (
	"bytes"
	"compress/gzip"
	"encoding/hex"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"testing/iotest"
	"time"
)

// what mariadb-dump --routines --triggers writes for a trigger, a view and
// a procedure
const definerDump = "CREATE TABLE `t` (`a` int);\n" +
	"INSERT INTO `t` VALUES (1),(2);\n" +
	"/*!50003 CREATE*/ /*!50017 DEFINER=`shop_app`@`localhost`*/ /*!50003 TRIGGER t_ai AFTER INSERT ON t FOR EACH ROW SET @x = 1 */;;\n" +
	"/*!50001 CREATE ALGORITHM=UNDEFINED */\n/*!50013 DEFINER=`shop_app`@`localhost` SQL SECURITY DEFINER */\n/*!50001 VIEW `v` AS select `t`.`a` AS `a` from `t` */;\n" +
	"CREATE DEFINER=`hzq_shop_0a1b2c`@`localhost` PROCEDURE `p`()\nBEGIN\n  SELECT 1;\nEND ;;\n"

func TestDumpDefiners(t *testing.T) {
	res, err := dumpDefiners(strings.NewReader(definerDump))
	if err != nil || res.Refused != "" {
		t.Fatalf("%+v %v", res, err)
	}
	if len(res.Definers) != 2 || res.Definers[0] != (dumpDefiner{"shop_app", "localhost"}) || res.Definers[1] != (dumpDefiner{"hzq_shop_0a1b2c", "localhost"}) {
		t.Fatalf("definers %+v", res.Definers)
	}
	if why := ownDefiners("shop", res.Definers); why != "" {
		t.Fatalf("own users refused: %s", why)
	}
	// gzip is refused: the loader would get the compressed bytes
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	_, _ = zw.Write([]byte(definerDump))
	_ = zw.Close()
	if res2, err := dumpDefiners(&gz); err != nil || res2.Refused == "" {
		t.Fatalf("gzip: %+v %v", res2, err)
	}
	// owners of someone else
	for _, d := range []dumpDefiner{{"root", "localhost"}, {"other_app", "localhost"}, {"shop_app", "%"}, {"hzq_other_0a1b2c", "localhost"}, {"shopx_a", "localhost"}} {
		if ownDefiners("shop", []dumpDefiner{d}) == "" {
			t.Errorf("%+v accepted as an owner of shop", d)
		}
	}
	// other spellings of the clause
	for line, want := range map[string]dumpDefiner{
		"CREATE DEFINER = 'root'@'localhost' VIEW v AS SELECT 1;":      {"root", "localhost"},
		"CREATE DEFINER=root@localhost VIEW v AS SELECT 1;":            {"root", "localhost"},
		"/*!50017 definer=`ro``ot`@`%`*/":                              {"ro`ot", "%"},
		"CREATE DEFINER\n=\n`root`@`localhost` VIEW v AS SELECT 1;":    {"root", "localhost"},
		"CREATE DEFINER /* x */ = /* y */ 'root' @ 'localhost' VIEW v": {"root", "localhost"},
		"/*!50013 DEFINER*/ /*!50013 =root@localhost*/ VIEW v":         {"root", "localhost"},
		"/*M!100100 DEFINER -- c\n= \"root\"@\"localhost\" */":         {"root", "localhost"},
		"CREATE DEFINER # c\n=`root`@localhost VIEW v":                 {"root", "localhost"},
	} {
		res, _ := dumpDefiners(strings.NewReader(line + "\n"))
		if len(res.Definers) != 1 || res.Definers[0] != want {
			t.Errorf("%q: %+v", line, res)
		}
	}
	if res, _ := dumpDefiners(strings.NewReader("CREATE DEFINER=CURRENT_USER() VIEW v AS SELECT 1;\n")); len(res.Definers) != 0 || res.Refused != "" {
		t.Errorf("CURRENT_USER: %+v", res)
	}
	if res, _ := dumpDefiners(strings.NewReader("CREATE DEFINER=(select 1) VIEW v AS SELECT 1;\n")); res.Refused == "" {
		t.Error("an owner that cannot be read was accepted")
	}
	// SQL SECURITY DEFINER and a column named definer are no clause
	if res, _ := dumpDefiners(strings.NewReader("/*!50013 SQL SECURITY DEFINER */\nINSERT INTO `t` (`definer`) VALUES ('a');\n")); len(res.Definers) != 0 || res.Refused != "" {
		t.Errorf("no clause: %+v", res)
	}
	// every line is searched, INSERT data and long lines too
	long := "INSERT INTO `p` VALUES ('" + strings.Repeat("x", 3*dumpChunk) + "'), ('DEFINER=`root`@`localhost`');\nCREATE TABLE `u` (`a` int);\n"
	if res, _ := dumpDefiners(strings.NewReader(long)); len(res.Definers) != 1 || res.Definers[0] != (dumpDefiner{"root", "localhost"}) {
		t.Errorf("clause in INSERT data missed: %+v", res)
	}
	// a long line without a clause is fine (no line limit)
	if res, _ := dumpDefiners(strings.NewReader("INSERT INTO `p` VALUES ('" + strings.Repeat("y", 5*dumpChunk) + "');\n")); len(res.Definers) != 0 || res.Refused != "" {
		t.Errorf("long line: %+v", res)
	}
	// a clause cut by a chunk boundary anywhere (also in its comments) is found once
	for _, clause := range []string{"DEFINER=`root`@`localhost`", "DEFINER /* a comment */ =\n `root` @ `localhost`"} {
		for cut := dumpChunk - len(clause) - 2; cut <= dumpChunk+2; cut++ {
			pad := strings.Repeat("z", cut-1) + " "
			res, err := dumpDefiners(strings.NewReader(pad + clause + " VIEW v AS SELECT 1;\n"))
			if err != nil || len(res.Definers) != 1 || res.Definers[0] != (dumpDefiner{"root", "localhost"}) || res.Refused != "" {
				t.Fatalf("clause %q at %d: %+v %v", clause, cut, res, err)
			}
		}
	}
	// also when the overlap holds a clause that was already read
	two := strings.Repeat("z", dumpChunk-100) + " DEFINER=`shop_app`@`localhost` " + strings.Repeat("z", 200) + " DEFINER=`root`@`localhost`\n"
	if res, _ := dumpDefiners(strings.NewReader(two)); len(res.Definers) != 2 {
		t.Errorf("overlap: %+v", res)
	}
	// "XDEFINER=" cut right before DEFINER by the overlap is not a clause
	cutWord := strings.Repeat("z", 2*dumpChunk-dumpOverlap-1) + "XDEFINER=`root`@`localhost`\n" + strings.Repeat("z", dumpChunk)
	if res, _ := dumpDefiners(strings.NewReader(cutWord)); len(res.Definers) != 0 || res.Refused != "" {
		t.Errorf("word cut by the overlap: %+v", res)
	}
	// a comment between DEFINER and = that never ends: refused
	if res, _ := dumpDefiners(strings.NewReader("CREATE DEFINER /* " + strings.Repeat("c", 2*dumpClauseLimit+dumpChunk))); res.Refused == "" {
		t.Errorf("endless comment accepted: %+v", res)
	}
	// a clause after a long data line is still found
	if res, _ := dumpDefiners(strings.NewReader(strings.Replace(long, "DEFINER", "DEF", 1) + "CREATE DEFINER=`root`@`localhost` VIEW v AS SELECT 1;\n")); len(res.Definers) != 1 {
		t.Errorf("clause after long data: %+v", res)
	}
	// a USE line after a long line
	if res, _ := dumpDefiners(strings.NewReader(strings.Repeat("y", 2*dumpChunk+7) + "\n  USE `other`;\n")); res.Refused == "" {
		t.Error("USE after a long line not refused")
	}
	// switching to another database
	for _, l := range []string{"USE `other_wp`;", "use other_wp", `\u other_wp`, "connect other_wp", "CREATE DATABASE /*!32312 IF NOT EXISTS*/ `x`;", "/*!40000 USE `x`*/;"} {
		if res, _ := dumpDefiners(strings.NewReader("CREATE TABLE t (a int);\n" + l + "\n")); res.Refused == "" {
			t.Errorf("%q not refused", l)
		}
	}
}

// Restore of a dump with triggers and views of the account's own users:
// the one-database user may name them as owners (SET USER); its option
// file is root's and the client runs as root, outside the cage, in sandbox
// mode.
func TestRestorePointDatabaseDefiners(t *testing.T) {
	h, fr := restoreTest(t)
	fr.out["dump abcdef0123456789 /var/lib/hostzit/backup-stage/shop/db/shop_wp.sql"] = definerDump
	r := call(t, h, "rbackup.restore.db", restoreArgs(map[string]any{"db": "shop_wp"}))
	if !r.OK {
		t.Fatalf("restore: %+v", r)
	}
	if !fr.has("GRANT SET USER ON *.* TO 'hzq_shop_") || !fr.has("GRANT ALL PRIVILEGES ON `shop\\_wp`.* TO 'hzq_shop_") || !fr.has("DROP USER IF EXISTS 'hzq_shop_") {
		t.Fatalf("user: %v", fr.calls)
	}
	client := false
	fr.mu.Lock()
	for i, c := range fr.argv {
		if strings.Contains(c, "/usr/bin/mariadb") {
			if !strings.HasPrefix(c, "/usr/bin/mariadb --defaults-file=/var/lib/hostzit/private/.hzq-") || !strings.Contains(c, " --sandbox ") || !strings.HasSuffix(c, " --database=shop_wp") {
				t.Fatalf("client %q", c)
			}
			if fr.stdin[i] != definerDump {
				t.Fatalf("client input %q", fr.stdin[i])
			}
			client = true
		}
	}
	fr.mu.Unlock()
	if !client {
		t.Fatalf("no client: %v", fr.argv)
	}

	// without owners the user gets no SET USER
	h, fr = restoreTest(t)
	if r := call(t, h, "rbackup.restore.db", restoreArgs(map[string]any{"db": "shop_wp"})); !r.OK || fr.has("SET USER") {
		t.Fatalf("plain dump: %+v %v", r, fr.calls)
	}

	// an owner of someone else, or a USE line: refused before anything is
	// changed (no copy, no user, no client)
	for _, dump := range []string{
		strings.Replace(definerDump, "`shop_app`@`localhost`*/ /*!50003 TRIGGER", "`root`@`localhost`*/ /*!50003 TRIGGER", 1),
		strings.Replace(definerDump, "`shop_app`@`localhost` SQL", "`other_app`@`localhost` SQL", 1),
		"CREATE TABLE t (a int);\nUSE `other_wp`;\nDROP TABLE x;\n",
	} {
		h, fr = restoreTest(t)
		fr.out["dump abcdef0123456789 /var/lib/hostzit/backup-stage/shop/db/shop_wp.sql"] = dump
		r := call(t, h, "rbackup.restore.db", restoreArgs(map[string]any{"db": "shop_wp"}))
		if r.OK || !strings.Contains(r.Error, "nothing was changed") {
			t.Fatalf("dump %q: %+v", dump[:40], r)
		}
		if fr.has("CREATE USER") || fr.has("/usr/bin/mariadb") || fr.has("mariadb-dump") {
			t.Fatalf("something done for a refused dump: %v", fr.calls)
		}
	}

	// a failure after the copy names the copy
	h, fr = restoreTest(t)
	fr.fail["CREATE USER"] = true
	if r := call(t, h, "rbackup.restore.db", restoreArgs(map[string]any{"db": "shop_wp"})); r.OK || !strings.Contains(r.Error, "~/backups/shop_wp-before-restore-") {
		t.Fatalf("failure without the copy's place: %+v", r)
	}
}

// A dump gives the same answer however the reader hands it out, and a
// clause is never lost by where it stands.
func FuzzDumpDefiners(f *testing.F) {
	f.Add(definerDump, 3)
	f.Add("CREATE DEFINER /* x */ = 'root'@'localhost' VIEW v", 0)
	f.Add("/*!50013 DEFINER*/ /*!50013 =root@localhost*/", 100)
	f.Fuzz(func(t *testing.T, dump string, pad int) {
		if pad < 0 || pad > 2*dumpChunk {
			pad = 0
		}
		in := strings.Repeat(" ", pad) + dump
		a, err1 := dumpDefiners(strings.NewReader(in))
		b, err2 := dumpDefiners(iotest.OneByteReader(strings.NewReader(in)))
		if (err1 == nil) != (err2 == nil) || a.Refused != b.Refused || len(a.Definers) != len(b.Definers) {
			t.Fatalf("%+v %v / %+v %v", a, err1, b, err2)
		}
		if pad == 0 {
			// a clause found in the dump alone is found after padding too
			c, _ := dumpDefiners(strings.NewReader(strings.Repeat(" ", dumpChunk-5) + dump))
			if a.Refused == "" && c.Refused == "" && len(c.Definers) != len(a.Definers) {
				t.Fatalf("padding changed the owners: %+v / %+v", a, c)
			}
		}
	})
}

// After a load with owners, root reads the owners of everything in the
// database: objects of anyone else are dropped and the restore fails with
// the place of the copy from before.
func TestRestorePointDatabaseForeignOwners(t *testing.T) {
	hx := func(s string) string { return strings.ToUpper(hex.EncodeToString([]byte(s))) }
	own := "VIEW\t" + hx("v") + "\t" + hx("shop_app@localhost") + "\nPROCEDURE\t" + hx("p") + "\t" + hx("hzq_shop_0a1b2c@localhost") + "\n"

	h, fr := restoreTest(t)
	fr.out["dump abcdef0123456789 /var/lib/hostzit/backup-stage/shop/db/shop_wp.sql"] = definerDump
	fr.out["information_schema.VIEWS"] = own
	if r := call(t, h, "rbackup.restore.db", restoreArgs(map[string]any{"db": "shop_wp"})); !r.OK || fr.has("DROP VIEW") || fr.has("DROP PROCEDURE") {
		t.Fatalf("own owners: %+v %v", r, fr.calls)
	}
	if !fr.has("TRIGGER_SCHEMA='shop_wp'") || !fr.has("ROUTINE_SCHEMA='shop_wp'") || !fr.has("EVENT_SCHEMA='shop_wp'") {
		t.Fatalf("owners not read: %v", fr.calls)
	}
	if !fr.has("--local-infile=0") {
		t.Fatalf("client without --local-infile=0: %v", fr.argv)
	}

	// a trigger of root and a function of another account: dropped, failed
	h, fr = restoreTest(t)
	fr.out["dump abcdef0123456789 /var/lib/hostzit/backup-stage/shop/db/shop_wp.sql"] = definerDump
	fr.out["information_schema.VIEWS"] = own + "TRIGGER\t" + hx("t`x") + "\t" + hx("root@localhost") + "\nFUNCTION\t" + hx("f") + "\t" + hx("other_app@localhost") + "\n"
	r := call(t, h, "rbackup.restore.db", restoreArgs(map[string]any{"db": "shop_wp"}))
	if r.OK || !strings.Contains(r.Error, "~/backups/shop_wp-before-restore-") || !strings.Contains(r.Error, "root@localhost") || !strings.Contains(r.Error, "removed") {
		t.Fatalf("foreign owners: %+v", r)
	}
	if !fr.has("DROP TRIGGER IF EXISTS `shop_wp`.`t``x`") || !fr.has("DROP FUNCTION IF EXISTS `shop_wp`.`f`") || fr.has("DROP VIEW") {
		t.Fatalf("drops: %v", fr.calls)
	}
	if !fr.has("DROP USER IF EXISTS 'hzq_shop_") {
		t.Fatalf("temporary user left: %v", fr.calls)
	}

	// also when the load itself failed half-way
	h, fr = restoreTest(t)
	fr.out["dump abcdef0123456789 /var/lib/hostzit/backup-stage/shop/db/shop_wp.sql"] = definerDump
	fr.out["information_schema.VIEWS"] = "EVENT\t" + hx("e") + "\t" + hx("root@localhost") + "\n"
	fr.fail["/usr/bin/mariadb --defaults-file"] = true
	if r := call(t, h, "rbackup.restore.db", restoreArgs(map[string]any{"db": "shop_wp"})); r.OK || !fr.has("DROP EVENT IF EXISTS `shop_wp`.`e`") {
		t.Fatalf("failed load: %+v %v", r, fr.calls)
	}

	// owners that cannot be read: failed
	h, fr = restoreTest(t)
	fr.out["dump abcdef0123456789 /var/lib/hostzit/backup-stage/shop/db/shop_wp.sql"] = definerDump
	fr.fail["information_schema.VIEWS"] = true
	if r := call(t, h, "rbackup.restore.db", restoreArgs(map[string]any{"db": "shop_wp"})); r.OK || !strings.Contains(r.Error, "could not be checked") {
		t.Fatalf("unchecked: %+v", r)
	}

	// without owners in the dump (no SET USER) nothing is read
	h, fr = restoreTest(t)
	if r := call(t, h, "rbackup.restore.db", restoreArgs(map[string]any{"db": "shop_wp"})); !r.OK || fr.has("information_schema") {
		t.Fatalf("plain dump: %+v %v", r, fr.calls)
	}
}

// Leftover temporary database users (older than any operation runs) and
// their option files are removed; young ones (an operation of another
// helper process may use them) and other users stay.
func TestSweepTempDBUsers(t *testing.T) {
	h, fr, root, _ := newTest(t)
	old := strconv.Itoa(int(tempDBUserMaxAge/time.Second) + 60)
	fr.out = map[string]string{}
	fr.out["mysql.global_priv"] = "hzq_shop_0a1b2c\t" + old + "\nhzq_shop_ffffff\t30\nhzq_other_123abc\t-1\nshop_app\t" + old + "\nhzq_shop_x\t" + old + "\n"
	files := map[string]bool{ // path → removed
		"var/lib/hostzit/private/.hzq-old.cnf":   true,
		"var/lib/hostzit/private/.hzq-young.cnf": false,
		"var/lib/hostzit/private/restic.pass":    false,
		"var/lib/hostzit/tmp/shop/.hzq-old.cnf":  true,
		"var/lib/hostzit/tmp/shop/.hzq-new.cnf":  false,
		"var/lib/hostzit/tmp/shop/other.cnf":     false,
	}
	past := time.Now().Add(-tempDBUserMaxAge - time.Minute)
	for f := range files {
		p := filepath.Join(root, f)
		_ = os.MkdirAll(filepath.Dir(p), 0o700)
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(f, "young") && !strings.Contains(f, "new") {
			_ = os.Chtimes(p, past, past)
		}
	}
	h.SweepTempDBUsers(t.Context())
	for _, u := range []string{"hzq_shop_0a1b2c", "hzq_other_123abc"} {
		if !fr.has("DROP USER IF EXISTS '" + u + "'@'localhost'") {
			t.Errorf("%s not dropped: %v", u, fr.calls)
		}
	}
	for _, u := range []string{"hzq_shop_ffffff", "shop_app", "hzq_shop_x'"} {
		if fr.has("DROP USER IF EXISTS '" + u) {
			t.Errorf("%s dropped", u)
		}
	}
	for f, gone := range files {
		_, err := os.Stat(filepath.Join(root, f))
		if gone != os.IsNotExist(err) {
			t.Errorf("%s: removed %v, want %v", f, os.IsNotExist(err), gone)
		}
	}
}
