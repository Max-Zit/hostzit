package helper

import (
	"bytes"
	"os"
	"strings"
	"testing"
)

// isSubsequence: every line of out stands in in, in the same order (the
// filter only takes lines out, it never changes or adds one).
func isSubsequence(out, in string) bool {
	il := strings.Split(in, "\n")
	j := 0
	for _, l := range strings.Split(out, "\n") {
		for j < len(il) && il[j] != l {
			j++
		}
		if j == len(il) {
			return false
		}
		j++
	}
	return true
}

func TestFilterDumpObjects(t *testing.T) {
	for _, c := range []struct {
		file string
		want []string
		keep []string
		gone []string
	}{
		{"testdata/dump-mariadb-10.11.sql",
			[]string{"trigger orders_bi", "trigger orders_au", "view big_orders", "event purge_log", "function order_total", "procedure touch_order"},
			[]string{"CREATE TABLE `orders`", "CREATE TABLE `order_log`", "(3,'DELIMITER ;; is only text here',5.00,'2026-12-03 12:00:00');", "/*!50003 DROP FUNCTION IF EXISTS `order_total` */;", "-- Dump completed"},
			[]string{"TRIGGER", "CREATE VIEW", "VIEW `big_orders` AS", "EVENT `purge_log` ON", "FUNCTION `order_total`(", "\nDELIMITER ;;\n"}},
		{"testdata/dump-mariadb-11.8.sql",
			[]string{"trigger posts_words", "view post titles", "procedure count`posts"},
			[]string{"CREATE TABLE `posts`", "'A view is CREATE VIEW v AS SELECT ... in SQL'", "/*M!999999\\- enable the sandbox mode */", "commit;"},
			[]string{"TRIGGER `posts_words`", "CREATE VIEW `post titles`", "PROCEDURE `count``posts`(", "\nDELIMITER ;;\n"}},
	} {
		in, err := os.ReadFile(c.file)
		if err != nil {
			t.Fatal(err)
		}
		var out, left bytes.Buffer
		objs, err := filterDumpObjects(bytes.NewReader(in), &out, &left)
		if err != nil {
			t.Fatalf("%s: %v", c.file, err)
		}
		var got []string
		for _, o := range objs {
			got = append(got, o.String())
		}
		if strings.Join(got, ", ") != strings.Join(c.want, ", ") {
			t.Errorf("%s: left out %q, want %q", c.file, got, c.want)
		}
		// nothing with an owner is left, and the copy is a dump the check
		// takes
		scan, err := dumpDefiners(bytes.NewReader(out.Bytes()))
		if err != nil || scan.Refused != "" || len(scan.Definers) != 0 {
			t.Fatalf("%s: the copy still has owners or is refused: %+v %v\n%s", c.file, scan, err, out.String())
		}
		for _, k := range c.keep {
			if !strings.Contains(out.String(), k) {
				t.Errorf("%s: %q was lost", c.file, k)
			}
		}
		for _, g := range c.gone {
			if strings.Contains(out.String(), g) {
				t.Errorf("%s: %q is still in the copy", c.file, g)
			}
		}
		if !isSubsequence(out.String(), string(in)) {
			t.Errorf("%s: the copy has a line the dump does not have", c.file)
		}
		// what was left out is kept for the administrator, owners and all
		for _, g := range c.gone {
			if !strings.Contains(g, "DELIMITER") && !strings.HasPrefix(g, "CREATE VIEW") && !strings.Contains(left.String(), strings.TrimSuffix(g, "(")) {
				t.Errorf("%s: %q is not in the left-out statements", c.file, g)
			}
		}
	}
}

// What the filter does not know is copied as it is, so the check refuses
// the dump as before: owners in any other form are never let through.
func TestFilterDumpObjectsKeepsTheUnknown(t *testing.T) {
	trigger := "/*!50003 CREATE*/ /*!50017 DEFINER=`shop`@`localhost`*/ /*!50003 TRIGGER `t1` BEFORE INSERT ON `t` FOR EACH ROW SET NEW.a = 1 */;;\n"
	for name, dump := range map[string]string{
		"a block with a statement that is no object": "CREATE TABLE `t` (`a` int);\nDELIMITER ;;\n" + trigger + "INSERT INTO `t` VALUES (1);;\nDELIMITER ;\n",
		"a view on one line":                         "/*!50001 CREATE ALGORITHM=UNDEFINED DEFINER=`root`@`localhost` SQL SECURITY DEFINER VIEW `v` AS select 1 AS `1` */;\n",
		"a view whose owner line differs":            "/*!50001 CREATE ALGORITHM=UNDEFINED */\n/*!50013 DEFINER=`root`@`localhost` SQL SECURITY DEFINER WITH x */\n/*!50001 VIEW `v` AS select 1 AS `1` */;\n",
		"a plain CREATE DEFINER outside a block":     "CREATE DEFINER=`root`@`localhost` VIEW `v` AS SELECT 1;\n",
		"an owner in the data":                       "INSERT INTO `t` VALUES ('DEFINER=`root`@`localhost`');\n",
		"a block that never ends":                    "DELIMITER ;;\n" + trigger,
		"a package (not an object kind we know)":     "DELIMITER ;;\nCREATE DEFINER=`root`@`localhost` PACKAGE `p` AS PROCEDURE x(); END ;;\nDELIMITER ;\n",
	} {
		var out, left bytes.Buffer
		if _, err := filterDumpObjects(strings.NewReader(dump), &out, &left); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		scan, err := dumpDefiners(bytes.NewReader(out.Bytes()))
		if err != nil || (scan.Refused == "" && len(scan.Definers) == 0) {
			t.Errorf("%s: the owner went away: %q", name, out.String())
		}
		if out.String() != dump {
			t.Errorf("%s: changed:\n%s", name, out.String())
		}
	}
}

// A line longer than the filter's buffer (a big INSERT) goes through
// whole and unchanged, also next to objects that are left out.
func TestFilterDumpObjectsLongLines(t *testing.T) {
	long := "INSERT INTO `t` VALUES ('" + strings.Repeat("x", 300<<10) + "');\n"
	dump := "CREATE TABLE `t` (`a` longtext);\n" + long +
		"DELIMITER ;;\n/*!50003 CREATE*/ /*!50017 DEFINER=`shop`@`localhost`*/ /*!50003 TRIGGER `t1` BEFORE INSERT ON `t` FOR EACH ROW SET NEW.a = 1 */;;\nDELIMITER ;\n" + long
	var out, left bytes.Buffer
	objs, err := filterDumpObjects(strings.NewReader(dump), &out, &left)
	if err != nil || len(objs) != 1 {
		t.Fatalf("%v %v", objs, err)
	}
	if out.String() != "CREATE TABLE `t` (`a` longtext);\n"+long+long {
		t.Fatalf("the long lines changed (%d bytes)", out.Len())
	}
}
