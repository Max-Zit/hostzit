package helper

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/max-zit/hostzit/internal/auth"
	"github.com/max-zit/hostzit/internal/hosting"
)

// Account backups and imports. Whatever comes from outside (an archive,
// SQL dumps) is unpacked and loaded as the account, inside its cage; root
// only copies the archive into the account's private /tmp and dumps
// databases into files it creates itself.

// ImportDir holds archives the administrator copied to the server
// (cPanel cpmove-*.tar.gz, HostZit backups).
const ImportDir = "/var/lib/hostzit/import"

// rootCreate makes a new file in an account's private tmp without
// following links, owned by the account.
func rootCreate(path string, uid int) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY|noFollowFile, 0o600) // #nosec G304 -- random name in the account's tmp
	if err != nil {
		return nil, err
	}
	if err := f.Chown(uid, uid); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return nil, err
	}
	return f, nil
}

func randomName(prefix, ext string) string {
	return prefix + strconv.FormatInt(time.Now().UnixNano(), 36) + "-" + strings.ToLower(auth.RandomToken(6)) + ext
}

// ImportFile is an archive waiting in ImportDir.
type ImportFile struct {
	Name string    `json:"name"`
	Size int64     `json:"size"`
	Time time.Time `json:"time"`
}

// importSettle: an archive changed less than this ago is probably still
// being copied (SFTP/scp of several GB) and is neither listed nor
// imported (found on the first real import: a half-copied 6 GB archive
// was offered for import).
const importSettle = time.Minute

func (h *Helper) importList(_ context.Context, _ struct{}) (any, error) {
	if err := h.Sys.Mkdir(ImportDir, 0o700, 0, 0); err != nil {
		return nil, err
	}
	ents, _ := h.Sys.ReadDir(ImportDir)
	out := []ImportFile{}
	for _, e := range ents {
		if e.IsDir() || !importNameRE.MatchString(e.Name()) {
			continue
		}
		if fi, err := e.Info(); err == nil && time.Since(fi.ModTime()) >= importSettle {
			out = append(out, ImportFile{Name: e.Name(), Size: fi.Size(), Time: fi.ModTime().UTC()})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Time.After(out[j].Time) })
	return out, nil
}

var importNameRE = regexp.MustCompile(`^[A-Za-z0-9._-]{1,200}\.(tar\.gz|tgz|tar)$`)

// ImportKeepDays: archives (and leftovers of interrupted downloads) older
// than this are removed from the import folder by import.prune. They hold
// whole accounts, mail and database dumps, and were never deleted before.
const ImportKeepDays = 30

type importFileArgs struct {
	File string `json:"file"`
}

// importDelete removes an archive from the import folder (after a
// successful import, or the administrator's delete button).
func (h *Helper) importDelete(_ context.Context, a importFileArgs) (any, error) {
	if !importNameRE.MatchString(a.File) || strings.HasPrefix(a.File, ".") {
		return nil, userErr("invalid archive name")
	}
	p := filepath.Join(ImportDir, a.File)
	if fi, err := os.Lstat(h.realPath(p)); err != nil || !fi.Mode().IsRegular() {
		return nil, userErr("archive not found")
	}
	return nil, h.Sys.Remove(p)
}

// importFileTime: when an archive arrived in the import folder (a variable
// for tests, which cannot set a change time).
var importFileTime = func(fi os.FileInfo) time.Time {
	if c := changeTime(fi); c.After(fi.ModTime()) {
		return c
	}
	return fi.ModTime()
}

type importPruneArgs struct {
	Days int `json:"days"`
}

// importPrune removes archives older than Days from the import folder, and
// the .part files of downloads that never finished. The age counts from
// the later of the modification and the change time: a copy that keeps
// the original modification time (rsync -a, scp -p of an archive made
// months ago) is as new as the copy.
func (h *Helper) importPrune(_ context.Context, a importPruneArgs) (any, error) {
	if a.Days < 1 || a.Days > 3650 {
		return nil, userErr("invalid number of days")
	}
	ents, err := h.Sys.ReadDir(ImportDir)
	if err != nil {
		return map[string]int{"removed": 0}, nil // no import folder yet
	}
	limit := time.Now().Add(-time.Duration(a.Days) * 24 * time.Hour)
	var removed []string
	for _, e := range ents {
		name := e.Name()
		part := strings.HasPrefix(name, ".") && strings.HasSuffix(name, ".part")
		if !e.Type().IsRegular() || !importNameRE.MatchString(name) && !part {
			continue
		}
		fi, err := e.Info()
		if err != nil || !importFileTime(fi).Before(limit) {
			continue
		}
		if h.Sys.Remove(filepath.Join(ImportDir, name)) == nil {
			removed = append(removed, name)
		}
	}
	if len(removed) > 0 {
		h.logf("import folder: removed %d archives older than %d days: %s", len(removed), a.Days, strings.Join(removed, ", "))
	}
	return map[string]any{"removed": len(removed), "files": removed}, nil
}

type stageArgs struct {
	Account string `json:"account"`
	File    string `json:"file"` // a name in ImportDir
}

// importStage copies an archive into the account's tmp and unpacks it as
// the account into ~/.hz-import.
func (h *Helper) importStage(ctx context.Context, a stageArgs) (any, error) {
	if err := hosting.ValidAccount(a.Account); err != nil {
		return nil, userErr(err.Error())
	}
	if !importNameRE.MatchString(a.File) {
		return nil, userErr("invalid archive name")
	}
	uid, ok := h.lookupID(ctx, "passwd", a.Account)
	if !ok {
		return nil, userErr("no such account")
	}
	src, err := os.OpenFile(filepath.Join(ImportDir, a.File), os.O_RDONLY|noFollowFile, 0) // #nosec G304 -- checked name in the root-only import folder
	if err != nil {
		return nil, userErr("archive not found")
	}
	defer src.Close()
	if fi, err := src.Stat(); err != nil || !fi.Mode().IsRegular() || time.Since(fi.ModTime()) < importSettle {
		return nil, userErr("the archive is still being copied; try again in a minute")
	}
	name := randomName("import-", ".tar.gz")
	dst, err := rootCreate(filepath.Join(hosting.TmpDir(a.Account), name), uid)
	if err != nil {
		return nil, err
	}
	if _, err := io.Copy(dst, src); err != nil {
		_ = dst.Close()
		_ = os.Remove(dst.Name())
		return nil, userErr("the archive could not be copied into the account (is its disk space large enough?): " + err.Error())
	}
	if err := dst.Close(); err != nil {
		_ = os.Remove(dst.Name())
		return nil, userErr("the archive could not be copied into the account: " + err.Error())
	}
	home := hosting.HomeDir(a.Account)
	defer func() { _, _ = h.inCage(ctx, a.Account, nil, "/usr/bin/rm", "-f", "/tmp/"+name) }()
	_, _ = h.inCage(ctx, a.Account, nil, "/usr/bin/rm", "-rf", home+"/.hz-import")
	// the message used to be empty here (the first real import on a small
	// package): say what failed
	if out, err := h.inCage(ctx, a.Account, nil, "/usr/bin/mkdir", "-p", home+"/.hz-import"); err != nil {
		return nil, userErr("the import folder could not be made: " + tail(string(out)+" "+err.Error(), 300))
	}
	if out, err := h.inCage(ctx, a.Account, nil, "/usr/bin/tar", "-xzf", "/tmp/"+name, "-C", home+"/.hz-import", "--no-same-owner", "--no-same-permissions", "--warning=no-unknown-keyword"); err != nil {
		return nil, userErr("the archive could not be unpacked: " + tail(string(out)+" "+err.Error(), 300))
	}
	return nil, nil
}

type dbImportArgs struct {
	Account string `json:"account"`
	DB      string `json:"db"`
	File    string `json:"file"` // SQL file relative to the home
}

// dbImport loads an SQL file into a database of the account with a
// temporary database user that can reach only that database; the client
// runs as the account in its cage.
func (h *Helper) dbImport(ctx context.Context, a dbImportArgs) (any, error) {
	if err := hosting.ValidAccount(a.Account); err != nil {
		return nil, userErr(err.Error())
	}
	if !hosting.ValidDatabase(a.Account, a.DB) {
		return nil, userErr("invalid database")
	}
	rel, err := hosting.CleanRelPath(a.File)
	if err != nil || rel == "" || !strings.HasSuffix(rel, ".sql") {
		return nil, userErr("invalid SQL file")
	}
	uid, ok := h.lookupID(ctx, "passwd", a.Account)
	if !ok {
		return nil, userErr("no such account")
	}
	if !h.Sys.Exists(hosting.CageDir(a.Account) + "/.hz") {
		return nil, userErr("the account's file system view is not ready")
	}
	home := hosting.HomeDir(a.Account)
	// the dump is read as the account in its cage (never by root through a
	// link the account placed) and checked like a restore point's dump
	// (dumpscan.go). A dump that switches database is not loaded. Owners
	// (DEFINER) of views, triggers, routines and events, whoever they are,
	// are never loaded: the dump is written by the customer (an archive of
	// another server, or the customer's own), and a loader that may name
	// owners (SET USER) turns dynamic SQL or a trigger in it into rights
	// of another user. Those objects are left out of a copy that is loaded
	// instead (dumpfilter.go), and made by hand in the database manager,
	// where everything is owned by the customer's own user; a dump whose
	// owners stand anywhere else is refused as a whole.
	catArgv := append(append(append([]string{"systemd-run"}, h.cageArgs(a.Account)...), "--"), "/usr/bin/cat", "--", home+"/"+rel)
	scan, err := h.scanDump(ctx, catArgv)
	if err != nil {
		return nil, userErr("the database dump could not be read, nothing was imported: " + tail(err.Error(), 300))
	}
	if scan.Refused != "" {
		return nil, userErr("this database dump is not imported: " + scan.Refused)
	}
	// srcArgv prints the dump that is loaded: the customer's file or the
	// filtered copy in the account's tmp, read as the account in its cage
	srcArgv := catArgv
	var res DBImportResult
	if len(scan.Definers) > 0 {
		// views, triggers, routines and events with owners: a copy without
		// them is loaded (dumpfilter.go), checked again, and their
		// statements are kept in the home for the administrator
		copyName, objs, err := h.filterDumpForImport(ctx, a.Account, uid, a.DB, catArgv)
		if copyName != "" {
			defer func() { _ = os.Remove(filepath.Join(h.realPath(hosting.TmpDir(a.Account)), copyName)) }()
		}
		if err != nil {
			return nil, err
		}
		srcArgv = append(append(append([]string{"systemd-run"}, h.cageArgs(a.Account)...), "--"), "/usr/bin/cat", "--", "/tmp/"+copyName)
		for _, o := range objs {
			res.LeftOut = append(res.LeftOut, o.String())
		}
		res.File = leftOutFile(a.DB)
	}
	// the one-request user of the database manager (hzq_<account>_<random>,
	// made with CREATE USER): a fixed name such as <account>_hzimp could be
	// a user of the customer, which the import took over and then dropped.
	// It has no SET USER right and no right outside the database, so a dump
	// changed after the check (or one that builds its statements at run
	// time) still creates nothing owned by someone else.
	_, cnf, cleanup, err := h.tempDBUser(ctx, a.Account, uid, []string{a.DB})
	if err != nil {
		return nil, err
	}
	defer cleanup()
	// the dump goes to the client on stdin, like a restore point's
	// (dbRestoreArgv): in sandbox mode (\! system, source and the like in
	// the customer's SQL are refused) and without LOAD DATA LOCAL; never
	// `-e "source <file>"`, which ran the client commands of the file
	client := append(append(append([]string{"systemd-run"}, h.cageArgs(a.Account)...), "--"), dbRestoreArgv("/tmp/"+cnf, a.DB)...)
	out, err := h.pipeEnv(ctx, nil, srcArgv, client)
	if err != nil {
		return nil, userErr("import failed: " + tail(out+" "+err.Error(), 400))
	}
	if len(res.LeftOut) == 0 {
		return nil, nil
	}
	return res, nil
}

// DBImportResult is the answer of db.import when the dump had views,
// triggers, routines or events with owners: they were left out (LeftOut:
// "trigger name" and the like), and their statements are in File (in the
// home) for the administrator to recreate by hand.
type DBImportResult struct {
	LeftOut []string `json:"left_out,omitempty"`
	File    string   `json:"file,omitempty"`
}

// leftOutFile is the file in the home with the statements a database's
// import left out.
func leftOutFile(db string) string { return "hostzit-left-out-" + db + ".sql" }

// filterDumpForImport writes a copy of the dump without the objects that
// have owners into the account's tmp (its name is answered, also on an
// error, for the caller to remove) and checks the copy like any dump: an
// owner the filter did not know refuses the import as before. The
// statements left out go into the home (leftOutFile), written as the
// account.
func (h *Helper) filterDumpForImport(ctx context.Context, account string, uid int, db string, catArgv []string) (string, []dumpObject, error) {
	tmp := h.realPath(hosting.TmpDir(account))
	name := randomName("import-", ".sql")
	f, err := h.createAccountTmp(filepath.Join(tmp, name), uid)
	if err != nil {
		return "", nil, err
	}
	left := &cappedBuffer{max: leftOutMax}
	left.WriteString("-- Left out of the import of the database " + db + " by HostZit: these views, triggers,\n" +
		"-- routines and events name owners (DEFINER), which an import may not set.\n" +
		"-- Recreate them in the database manager (without the DEFINER part, so they\n" +
		"-- belong to the database user that creates them).\n\n")
	var objs []dumpObject
	var scan dumpScan
	err = h.streamCmd(ctx, catArgv, func(r io.Reader) (bool, error) {
		pr, pw := io.Pipe()
		done := make(chan error, 1)
		go func() {
			var serr error
			scan, serr = dumpDefiners(pr)
			_, _ = io.Copy(io.Discard, pr) // the rest, after an early answer
			done <- serr
		}()
		var ferr error
		objs, ferr = filterDumpObjects(r, io.MultiWriter(f, pw), left)
		_ = pw.CloseWithError(ferr)
		serr := <-done
		if ferr != nil {
			return true, ferr
		}
		return false, serr
	})
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return name, nil, userErr("the database dump could not be read, nothing was imported: " + tail(err.Error(), 300))
	}
	if scan.Refused != "" {
		return name, nil, userErr("this database dump is not imported: " + scan.Refused)
	}
	if len(scan.Definers) > 0 {
		return name, nil, userErr("this database dump is not imported: " + DumpOwnersNote)
	}
	// the statements for the administrator: written in tmp, moved into the
	// home as the account (root never writes into the home itself)
	lname := randomName("left-out-", ".sql")
	if err := h.writeAccountTmp(filepath.Join(tmp, lname), uid, left.bytes()); err != nil {
		return name, nil, err
	}
	defer func() { _ = os.Remove(filepath.Join(tmp, lname)) }()
	if out, err := h.inCage(ctx, account, nil, "/usr/bin/mv", "-f", "-T", "--", "/tmp/"+lname, hosting.HomeDir(account)+"/"+leftOutFile(db)); err != nil {
		return name, nil, userErr("the statements left out could not be saved: " + tail(string(out)+" "+err.Error(), 300))
	}
	return name, objs, nil
}

// DumpOwnersNote is the problem of an import whose dump has owners
// (DEFINER) that the import cannot leave out with certainty: anywhere but
// the views, triggers, routines and events as mariadb-dump and mysqldump
// write them (db.import).
const DumpOwnersNote = "it names owners (DEFINER) in a form the import cannot leave out safely (only the views, triggers, routines and events as mariadb-dump writes them are left out): import it by hand in the database manager"

type backupArgs struct {
	Account  string   `json:"account"`
	Name     string   `json:"name"`
	DBs      []string `json:"dbs"`
	Manifest string   `json:"manifest"` // JSON written into the archive
	// toTmp makes the archive in the account's private tmp (for the remote
	// backups) instead of ~/backups.
	toTmp bool
}

// backupLocks: one archive per account at a time. A backup, a remote backup
// and a move all write the dumps and hostzit-manifest.json under fixed
// names in the account's tmp: two at once would pack each other's files.
var backupLocks sync.Map // account → chan struct{} (capacity 1)

// backupLockWait: how long a second archive of the same account waits for
// the first before it is refused. The first may run for many minutes; the
// op's own timeout (30 minutes) would hold the caller (a panel job, the
// nightly run) that long for nothing.
var backupLockWait = 5 * time.Second

func lockBackup(ctx context.Context, account string) (func(), error) {
	v, _ := backupLocks.LoadOrStore(account, make(chan struct{}, 1))
	ch := v.(chan struct{})
	wait := time.NewTimer(backupLockWait)
	defer wait.Stop()
	select {
	case ch <- struct{}{}:
		return func() { <-ch }, nil
	case <-wait.C:
	case <-ctx.Done():
	}
	return nil, userErr("a backup of this account is still being made; try again when it is done")
}

// backupCreate makes ~/backups/<name>.tar.gz: the home (without backups),
// the database dumps and the manifest.
func (h *Helper) backupCreate(ctx context.Context, a backupArgs) (any, error) {
	if err := hosting.ValidAccount(a.Account); err != nil {
		return nil, userErr(err.Error())
	}
	if !snapNameRE.MatchString(a.Name) {
		return nil, userErr("invalid backup name")
	}
	if len(a.Manifest) > 1<<20 {
		return nil, userErr("manifest too large")
	}
	uid, ok := h.lookupID(ctx, "passwd", a.Account)
	if !ok {
		return nil, userErr("no such account")
	}
	unlock, err := lockBackup(ctx, a.Account)
	if err != nil {
		return nil, err
	}
	defer unlock()
	tmp := hosting.TmpDir(a.Account)
	var made []string
	defer func() {
		for _, f := range made {
			_ = os.Remove(filepath.Join(tmp, f))
		}
	}()
	archive := hosting.HomeDir(a.Account) + "/backups/" + a.Name + ".tar.gz"
	if a.toTmp {
		archive = "/tmp/" + a.Name + ".tar.gz"
	}
	tarArgs := []string{"/usr/bin/tar", "-czf", archive, "--exclude=./backups", "--exclude=./.hz-import", "--exclude=./.hz-keep", "--exclude=./.wp-cli/cache",
		"-C", hosting.HomeDir(a.Account), "."}
	var extra []string
	for _, db := range a.DBs {
		if !hosting.ValidDatabase(a.Account, db) {
			return nil, userErr("invalid database " + db)
		}
		name := randomName("dump-", ".sql")
		f, err := rootCreate(filepath.Join(tmp, name), uid)
		if err != nil {
			return nil, err
		}
		made = append(made, name)
		out, err := h.dumpTo(ctx, db, f)
		_ = f.Close()
		if err != nil {
			return nil, fmt.Errorf("dump of %s: %v %s", db, err, tail(out, 200))
		}
		// inside the archive the dump is called mysql/<db>.sql
		link := "mysql-" + db + ".sql"
		_, _ = h.inCage(ctx, a.Account, nil, "/usr/bin/mv", "/tmp/"+name, "/tmp/"+link)
		made = append(made, link)
		extra = append(extra, link)
	}
	mname := randomName("manifest-", ".json")
	mf, err := rootCreate(filepath.Join(tmp, mname), uid)
	if err != nil {
		return nil, err
	}
	_, _ = mf.WriteString(a.Manifest)
	_ = mf.Close()
	made = append(made, mname)
	_, _ = h.inCage(ctx, a.Account, nil, "/usr/bin/mv", "/tmp/"+mname, "/tmp/hostzit-manifest.json")
	made = append(made, "hostzit-manifest.json")
	extra = append(extra, "hostzit-manifest.json")
	tarArgs = append(tarArgs, "-C", "/tmp")
	tarArgs = append(tarArgs, extra...)
	if out, err := h.inCage(ctx, a.Account, nil, tarArgs...); err != nil {
		return nil, userErr("archive failed: " + tail(string(out)+" "+err.Error(), 300))
	}
	if a.toTmp {
		return map[string]any{"file": filepath.Join(tmp, a.Name+".tar.gz")}, nil
	}
	st, err := h.files(ctx, filesArgs{Account: a.Account, Req: WorkerReq{Op: "stat", Path: "backups/" + a.Name + ".tar.gz"}})
	var size int64
	if r, ok := st.(WorkerResp); err == nil && ok && r.File != nil {
		size = r.File.Size
	}
	return map[string]any{"file": "backups/" + a.Name + ".tar.gz", "size": size}, nil
}

// dumpTo writes a consistent dump of a database into f (as root).
func (h *Helper) dumpTo(ctx context.Context, db string, f *os.File) (string, error) {
	if h.Sys == nil {
		return "", errors.New("no system")
	}
	if o, ok := h.Sys.(*OS); ok && o.Runner == nil && o.Root == "" {
		return runToFile(ctx, f, "mariadb-dump", "--single-transaction", "--quick", "--routines", "--triggers", "--no-tablespaces", db)
	}
	out, err := h.Sys.Run(ctx, nil, "mariadb-dump", "--single-transaction", "--quick", "--routines", "--triggers", "--no-tablespaces", db)
	if err == nil {
		_, err = f.Write(out)
	}
	return string(out), err
}
