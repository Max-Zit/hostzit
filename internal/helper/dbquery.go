package helper

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/max-zit/hostzit/internal/hosting"
)

// The database manager of the customer panel (like phpMyAdmin) runs SQL as
// a MariaDB user made for this one request: it may use only the account's
// own databases (ALL on each of them, no global rights such as FILE, no
// GRANT, no new databases) and is dropped afterwards. So even SQL typed by
// the customer cannot reach other accounts' data or the server.
//
// The SQL is the input of the mariadb client, which also knows client
// commands (\! and system run a shell, tee and source open files). The
// client therefore runs as the account inside its cage, never as root, and
// with --sandbox, which refuses those commands.

type dbQueryArgs struct {
	Account string `json:"account"`
	// DBs are the account's databases (from the panel); the request may use
	// only these.
	DBs []string `json:"dbs"`
	// DB is the default database of the statements ("" = none).
	DB  string `json:"db"`
	SQL string `json:"sql"`
}

// ResultSet is the answer of one statement.
type ResultSet struct {
	Statement string      `json:"statement"`
	Columns   []string    `json:"columns"`
	Rows      [][]*string `json:"rows"` // nil = NULL
	Truncated bool        `json:"truncated"`
}

const (
	queryRowLimit  = 1000
	queryTimeLimit = 30 // seconds per statement
	queryOutLimit  = 8 << 20
)

func (h *Helper) dbQuery(ctx context.Context, a dbQueryArgs) (any, error) {
	if err := hosting.ValidAccount(a.Account); err != nil {
		return nil, userErr(err.Error())
	}
	if len(a.DBs) == 0 {
		return nil, userErr("the account has no databases")
	}
	for _, d := range a.DBs {
		if !hosting.ValidDatabase(a.Account, d) {
			return nil, userErr("invalid database name")
		}
	}
	if a.DB != "" && !contains(a.DBs, a.DB) {
		return nil, userErr("not a database of this account")
	}
	if strings.TrimSpace(a.SQL) == "" || len(a.SQL) > 1<<20 {
		return nil, userErr("enter SQL (at most 1 MB)")
	}
	uid, ok := h.lookupID(ctx, "passwd", a.Account)
	if !ok {
		return nil, userErr("no such account")
	}
	user, cnf, cleanup, err := h.tempDBUser(ctx, a.Account, uid, a.DBs)
	if err != nil {
		return nil, err
	}
	defer cleanup()
	in := fmt.Sprintf("SET SESSION max_statement_time=%d; SET SESSION sql_select_limit=%d;\n%s\n", queryTimeLimit, queryRowLimit+1, a.SQL)
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	// the deadline ends only systemd-run; RuntimeMaxSec ends the caged
	// client too, and cleanup kills the user's connections
	out, runErr := h.inCageProps(ctx, a.Account, []byte(in), []string{"-p", "RuntimeMaxSec=150"}, dbQueryArgv(cnf, a.DB)...)
	if len(out) > queryOutLimit {
		out = out[:queryOutLimit]
	}
	sets, perr := parseResultSets(out)
	res := map[string]any{"sets": sets}
	if runErr != nil {
		msg := runErr.Error()
		if i := strings.Index(msg, "ERROR "); i >= 0 {
			msg = msg[i:]
		}
		res["error"] = strings.ReplaceAll(msg, user, "you")
	} else if perr != nil {
		res["error"] = "the answer could not be read: " + perr.Error()
	}
	return res, nil
}

// dbQueryArgv is the client command in the cage; cnf is the option file's
// name in the account's /tmp.
func dbQueryArgv(cnf, db string) []string {
	// --defaults-file must come first and is the only option file read: the
	// account's ~/.my.cnf must not set another user, a pager or a socket;
	// --sandbox makes the client refuse \!, system, tee, source and the
	// other commands that reach the file system or a shell
	args := []string{"/usr/bin/mariadb", "--defaults-file=/tmp/" + cnf, "--sandbox", "--xml", "--max-allowed-packet=64M"}
	if db != "" {
		args = append(args, "--database="+db)
	}
	return args
}

// tempDBUser makes the one-request MariaDB user and its option file. The
// file is created in the account's private tmp, because the client reads
// it in the cage as the account: a new file (never through a link), 0600,
// owned by the account. cnf is its name there.
func (h *Helper) tempDBUser(ctx context.Context, account string, uid int, dbs []string) (user, cnf string, cleanup func(), err error) {
	user, pw, err := h.createTempDBUser(ctx, account, dbs, false)
	if err != nil {
		return "", "", nil, err
	}
	cnf = randomName(".hzq-", ".cnf")
	full := h.realPath(hosting.TmpDir(account) + "/" + cnf)
	if err := h.writeAccountTmp(full, uid, tempDBCnf(user, pw)); err != nil {
		_, _ = h.sql(context.Background(), "DROP USER IF EXISTS '"+user+"'@'localhost'")
		return "", "", nil, err
	}
	cleanup = func() {
		_ = os.Remove(full)
		dropTempDBUser(h, user)
	}
	return user, cnf, cleanup, nil
}

// definerDBUser is tempDBUser for loading a dump whose views, triggers and
// routines are owned by other users of the account: the user may also name
// another user as the owner (DEFINER) of what it creates (MariaDB's SET
// USER right, 10.5.2 and newer). The caller has checked that every owner
// in the dump is a user of this account (ownDefiners), and the user itself
// still reaches no database but the account's. Because that right must
// not reach the customer, the option file is root's
// (/var/lib/hostzit/private, 0700) and the client runs as root, outside
// the cage, in sandbox mode; cnf is the file's full path.
func (h *Helper) definerDBUser(ctx context.Context, account string, dbs []string) (user, cnf string, cleanup func(), err error) {
	user, pw, err := h.createTempDBUser(ctx, account, dbs, true)
	if err != nil {
		return "", "", nil, err
	}
	_ = h.Sys.Mkdir(rootPrivateDir, 0o700, 0, 0)
	cnf = rootPrivateDir + "/" + randomName(".hzq-", ".cnf")
	full := h.realPath(cnf)
	if err := h.writeAccountTmp(full, 0, tempDBCnf(user, pw)); err != nil {
		_, _ = h.sql(context.Background(), "DROP USER IF EXISTS '"+user+"'@'localhost'")
		return "", "", nil, err
	}
	cleanup = func() {
		_ = os.Remove(full)
		dropTempDBUser(h, user)
	}
	return user, cnf, cleanup, nil
}

// rootPrivateDir: root's own files of the helper (0700).
const rootPrivateDir = "/var/lib/hostzit/private"

func tempDBCnf(user, pw string) []byte {
	return []byte("[client]\nuser=" + user + "\npassword=" + pw + "\nsocket=/run/mysqld/mysqld.sock\n")
}

// createTempDBUser makes the MariaDB user hzq_<account>_<random> with
// rights on dbs only (setUser: see definerDBUser) and answers its password.
func (h *Helper) createTempDBUser(ctx context.Context, account string, dbs []string, setUser bool) (user, pw string, err error) {
	b := make([]byte, 21)
	if _, err := rand.Read(b); err != nil {
		return "", "", err
	}
	user = "hzq_" + account + "_" + hex.EncodeToString(b[:3])
	pw = hex.EncodeToString(b[3:])
	q := "CREATE USER '" + user + "'@'localhost' IDENTIFIED BY PASSWORD '" + NativeHash(pw) + "' WITH MAX_USER_CONNECTIONS 2;"
	for _, d := range dbs {
		q += "GRANT ALL PRIVILEGES ON `" + grantName(d) + "`.* TO '" + user + "'@'localhost';"
	}
	if setUser {
		q += "GRANT SET USER ON *.* TO '" + user + "'@'localhost';"
	}
	if _, err := h.sql(ctx, q); err != nil {
		_, _ = h.sql(context.Background(), "DROP USER IF EXISTS '"+user+"'@'localhost'")
		return "", "", err
	}
	return user, pw, nil
}

// writeAccountTmp creates a new file in an account's private tmp with
// rootCreate (O_EXCL, no links, owned by the account). Tests (a temporary
// root, no root rights) only create it.
func (h *Helper) writeAccountTmp(full string, uid int, data []byte) error {
	f, err := h.createAccountTmp(full, uid)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(full)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(full)
		return err
	}
	return nil
}

// createAccountTmp is the rootCreate of writeAccountTmp (full: the real
// path, see realPath).
func (h *Helper) createAccountTmp(full string, uid int) (*os.File, error) {
	if o, ok := h.Sys.(*OS); ok && o.Root != "" {
		_ = os.MkdirAll(filepath.Dir(full), 0o700)
		return os.OpenFile(full, os.O_CREATE|os.O_EXCL|os.O_WRONLY|noFollowFile, 0o600) // #nosec G304 -- random name in the test root
	}
	return rootCreate(full, uid)
}

// parseResultSets reads the --xml output of the MariaDB client.
func parseResultSets(out []byte) ([]ResultSet, error) {
	var sets []ResultSet
	d := xml.NewDecoder(bytes.NewReader(out))
	var cur *ResultSet
	var row []*string
	var cols []string
	for {
		t, err := d.Token()
		if errors.Is(err, io.EOF) {
			return sets, nil
		}
		if err != nil {
			return sets, err
		}
		switch e := t.(type) {
		case xml.StartElement:
			switch e.Name.Local {
			case "resultset":
				sets = append(sets, ResultSet{Statement: attr(e, "statement")})
				cur = &sets[len(sets)-1]
			case "row":
				row, cols = nil, nil
			case "field":
				name := attr(e, "name")
				nilv := attr(e, "nil") == "true"
				var text string
				if err := d.DecodeElement(&text, &e); err != nil {
					return sets, err
				}
				cols = append(cols, name)
				if nilv {
					row = append(row, nil)
				} else {
					v := text
					row = append(row, &v)
				}
			}
		case xml.EndElement:
			if e.Name.Local == "row" && cur != nil {
				if cur.Columns == nil {
					cur.Columns = cols
				}
				if len(cur.Rows) >= queryRowLimit {
					cur.Truncated = true
				} else {
					cur.Rows = append(cur.Rows, row)
				}
			}
		}
	}
}

func attr(e xml.StartElement, name string) string {
	for _, a := range e.Attr {
		if a.Name.Local == name {
			return a.Value
		}
	}
	return ""
}

type dbExportArgs struct {
	Account string `json:"account"`
	Name    string `json:"name"`
}

// dbExport writes a dump of one database into ~/backups of the account
// (gzip), where the customer downloads it with the file manager. Root
// only creates the dump in the account's private tmp; compressing and
// moving it happen as the account in its cage (no root writes in the home).
func (h *Helper) dbExport(ctx context.Context, a dbExportArgs) (any, error) {
	if err := dbArgs(a).check(); err != nil {
		return nil, err
	}
	uid, ok := h.lookupID(ctx, "passwd", a.Account)
	if !ok {
		return nil, userErr("no such account")
	}
	file, err := h.dumpToHome(ctx, a.Account, uid, a.Name, a.Name+"-"+time.Now().UTC().Format("20060102-150405")+".sql.gz")
	if err != nil {
		return nil, err
	}
	return map[string]any{"file": file}, nil
}

// dumpToHome writes a gzip dump of a database as ~/backups/<final> and
// answers its path in the home ("backups/<final>").
func (h *Helper) dumpToHome(ctx context.Context, account string, uid int, db, final string) (string, error) {
	tmp := h.realPath(hosting.TmpDir(account))
	name := randomName("export-", ".sql")
	f, err := h.createAccountTmp(filepath.Join(tmp, name), uid)
	if err != nil {
		return "", err
	}
	defer func() {
		_ = os.Remove(filepath.Join(tmp, name))
		_ = os.Remove(filepath.Join(tmp, name+".gz"))
	}()
	out, err := h.dumpTo(ctx, db, f)
	_ = f.Close()
	if err != nil {
		return "", fmt.Errorf("dump: %v %s", err, tail(out, 200))
	}
	if out, err := h.inCage(ctx, account, nil, "/usr/bin/gzip", "-f", "/tmp/"+name); err != nil {
		return "", userErr("compressing failed: " + tail(string(out)+" "+err.Error(), 200))
	}
	backups := hosting.HomeDir(account) + "/backups"
	if out, err := h.inCage(ctx, account, nil, "/usr/bin/mkdir", "-p", backups); err != nil {
		return "", userErr("the folder backups could not be made: " + tail(string(out)+" "+err.Error(), 200))
	}
	if out, err := h.inCage(ctx, account, nil, "/usr/bin/mv", "/tmp/"+name+".gz", backups+"/"+final); err != nil {
		return "", userErr("moving the export failed: " + tail(string(out)+" "+err.Error(), 200))
	}
	return "backups/" + final, nil
}

func init() {
	moreOps = append(moreOps, func(h *Helper) {
		h.ops["db.query"] = op{handle(h.dbQuery), false}
		h.ops["db.export"] = op{handle(h.dbExport), false}
	})
}

// tempDBUserMaxAge: no operation that makes a temporary database user
// (db.query, db.import, rbackup.restore.db) runs longer than OpTimeout,
// so an older one is a leftover of a helper that was killed or crashed
// before its clean-up ran. Not "every one at start": `hostzit-helper call`
// runs operations in its own process, and one of them may be running
// while the service starts.
var tempDBUserMaxAge = OpTimeout("db.query") + 5*time.Minute

// SweepTempDBUsers drops leftover temporary database users
// (hzq_<account>_<6 hex>@localhost older than tempDBUserMaxAge, by the
// time their password was set) and their option files: in root's private
// folder and in the accounts' private tmp. It logs what it removed.
func (h *Helper) SweepTempDBUsers(ctx context.Context) {
	out, err := h.sql(ctx, `SELECT User, COALESCE(UNIX_TIMESTAMP() - CAST(JSON_VALUE(Priv, '$.password_last_changed') AS SIGNED), -1) FROM mysql.global_priv WHERE Host='localhost' AND User LIKE 'hzq\\_%';`)
	if err != nil {
		h.logf("temporary database users not checked: %v", err)
	} else {
		var dropped []string
		for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
			f := strings.Fields(line)
			if len(f) != 2 || !tempDBUserRE.MatchString(f[0]) {
				continue
			}
			// -1: no time known (should not happen): a leftover all the same
			if age, err := strconv.ParseInt(f[1], 10, 64); err != nil || (age >= 0 && time.Duration(age)*time.Second < tempDBUserMaxAge) {
				continue
			}
			dropTempDBUser(h, f[0])
			dropped = append(dropped, f[0])
		}
		if len(dropped) > 0 {
			h.logf("dropped %d leftover temporary database user(s): %s", len(dropped), strings.Join(dropped, ", "))
		}
	}
	var files []string
	for _, pattern := range []string{rootPrivateDir + "/.hzq-*.cnf", "/var/lib/hostzit/tmp/*/.hzq-*.cnf"} {
		matches, _ := filepath.Glob(h.realPath(pattern))
		for _, m := range matches {
			// Lstat: a link is removed itself, never followed; the account
			// folders' parent is root's, so the folder is the account's own
			fi, err := os.Lstat(m)
			if err != nil || time.Since(fi.ModTime()) < tempDBUserMaxAge {
				continue
			}
			if os.Remove(m) == nil {
				files = append(files, m)
			}
		}
	}
	if len(files) > 0 {
		h.logf("removed %d leftover option file(s) of temporary database users: %s", len(files), strings.Join(files, ", "))
	}
}

// RunTempDBUserSweep sweeps at start and then every 10 minutes.
func (h *Helper) RunTempDBUserSweep(ctx context.Context) {
	for {
		sctx, cancel := context.WithTimeout(ctx, time.Minute)
		h.SweepTempDBUsers(sctx)
		cancel()
		select {
		case <-ctx.Done():
			return
		case <-time.After(10 * time.Minute):
		}
	}
}

// dropTempDBUser ends a one-request user: DROP USER keeps its open
// sessions, so a client still running (its request timed out) is killed
// too: before the drop and once more after it, for a session that logged
// in between.
func dropTempDBUser(h *Helper, user string) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	kill := "KILL USER '" + user + "'@'localhost'"
	_, _ = h.sql(ctx, kill)
	_, _ = h.sql(ctx, "DROP USER IF EXISTS '"+user+"'@'localhost'")
	_, _ = h.sql(ctx, kill)
}
