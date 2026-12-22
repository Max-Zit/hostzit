package helper

import (
	"bytes"
	"compress/gzip"
	"strings"
	"testing"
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
	// gzip gives the same
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	_, _ = zw.Write([]byte(definerDump))
	_ = zw.Close()
	if res2, err := dumpDefiners(&gz); err != nil || len(res2.Definers) != 2 {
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
		"CREATE DEFINER = 'root'@'localhost' VIEW v AS SELECT 1;": {"root", "localhost"},
		"CREATE DEFINER=root@localhost VIEW v AS SELECT 1;":        {"root", "localhost"},
		"/*!50017 definer=`ro``ot`@`%`*/":                          {"ro`ot", "%"},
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
	// the word in INSERT data is data, also across a long line
	long := "INSERT INTO `p` VALUES ('" + strings.Repeat("x", 200<<10) + " DEFINER=`root`@`localhost`');\nCREATE TABLE `u` (`a` int);\n"
	if res, _ := dumpDefiners(strings.NewReader(long)); len(res.Definers) != 0 || res.Refused != "" {
		t.Errorf("INSERT data read as a clause: %+v", res)
	}
	// a clause after a long data line is still found
	if res, _ := dumpDefiners(strings.NewReader(long + "CREATE DEFINER=`root`@`localhost` VIEW v AS SELECT 1;\n")); len(res.Definers) != 1 {
		t.Errorf("clause after long data: %+v", res)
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
