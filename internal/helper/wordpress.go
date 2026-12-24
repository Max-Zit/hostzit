package helper

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"path"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/max-zit/hostzit/internal/hosting"
)

// WP-CLI runs as the account inside its cage (like the account's own PHP),
// so it can never touch another account. The command list keeps the panel
// to the commands it needs.

var wpCommands = map[string]bool{
	"core": true, "plugin": true, "theme": true, "option": true, "config": true, "user": true, "search-replace": true, "db": true,
	"maintenance-mode": true, "cache": true, "redis": true, "rewrite": true, "language": true, "cron": true, "transient": true, "site": true, "post": true,
}

var wpBlocked = []string{"--exec", "--require", "eval", "eval-file", "shell", "package", "--ssh", "--http", "server", "--path"}

var wpArgRE = regexp.MustCompile(`^[\p{L}\p{N} _@.:/,=+%#*'"()&?!~\[\]{}<>$-]{0,1000}$`)

type wpArgs struct {
	Account string   `json:"account"`
	Path    string   `json:"path"` // WordPress folder relative to the home (sites/…)
	Args    []string `json:"args"`
	Stdin   string   `json:"stdin,omitempty"`
}

// WPResult is the output of WP-CLI.
type WPResult struct {
	Output string `json:"output"`
	OK     bool   `json:"ok"`
}

func checkWP(a wpArgs) (string, error) {
	if err := hosting.ValidAccount(a.Account); err != nil {
		return "", userErr(err.Error())
	}
	p, err := hosting.CleanRelPath(a.Path)
	if err != nil || !strings.HasPrefix(p, "sites/") {
		return "", userErr("WordPress must be in a folder inside sites/")
	}
	if len(a.Args) == 0 || len(a.Args) > 40 || !wpCommands[a.Args[0]] {
		return "", userErr("this WP-CLI command is not allowed")
	}
	for _, x := range a.Args {
		if !wpArgRE.MatchString(x) {
			return "", userErr("invalid WP-CLI argument")
		}
		for _, b := range wpBlocked {
			if x == b || strings.HasPrefix(x, b+"=") {
				return "", userErr("this WP-CLI option is not allowed")
			}
		}
	}
	if len(a.Stdin) > 4096 {
		return "", userErr("input too long")
	}
	return hosting.HomeDir(a.Account) + "/" + p, nil
}

func (h *Helper) wp(ctx context.Context, a wpArgs) (any, error) {
	dir, err := checkWP(a)
	if err != nil {
		return nil, err
	}
	argv := append([]string{"/usr/local/bin/wp", "--path=" + dir, "--no-color"}, a.Args...)
	var in []byte
	if a.Stdin != "" {
		in = []byte(a.Stdin)
	}
	out, err := h.inCage(ctx, a.Account, in, argv...)
	if err != nil {
		var ue *UserError
		if errors.As(err, &ue) {
			return nil, err
		}
		return WPResult{Output: tail(string(out)+"\n"+err.Error(), 4000), OK: false}, nil
	}
	return WPResult{Output: tail(string(out), 64000), OK: true}, nil
}

func tail(s string, n int) string {
	if len(s) > n {
		return s[len(s)-n:]
	}
	return s
}

var snapNameRE = regexp.MustCompile(`^[a-z0-9-]{1,80}$`)

type snapArgs struct {
	Account string `json:"account"`
	Path    string `json:"path"`
	Name    string `json:"name"` // file name without extension
}

// wpSnapshot saves the WordPress folder and its database into
// ~/backups/<name>.tar.gz (the dump goes into the archive as db.sql).
func (h *Helper) wpSnapshot(ctx context.Context, a snapArgs) (any, error) {
	dir, err := checkWP(wpArgs{Account: a.Account, Path: a.Path, Args: []string{"db"}})
	if err != nil {
		return nil, err
	}
	if !snapNameRE.MatchString(a.Name) {
		return nil, userErr("invalid snapshot name")
	}
	home := hosting.HomeDir(a.Account)
	dump := home + "/backups/" + a.Name + ".sql"
	file := home + "/backups/" + a.Name + ".tar.gz"
	// a failed step leaves nothing behind in ~/backups (a cut dump or
	// archive would fill the disk that made it fail), also after the op's
	// time ran out
	remove := func(p string) {
		cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Minute)
		defer cancel()
		_, _ = h.inCage(cctx, a.Account, nil, "/usr/bin/rm", "-f", "--", p)
	}
	if out, err := h.inCage(ctx, a.Account, nil, "/usr/local/bin/wp", "--path="+dir, "--no-color", "db", "export", dump); err != nil {
		remove(dump)
		return nil, userErr("database export failed: " + tail(string(out)+" "+err.Error(), 400))
	}
	rel := strings.TrimPrefix(dir, home+"/")
	out, err := h.inCage(ctx, a.Account, nil, "/usr/bin/tar", "-czf", file, "-C", home, rel, "backups/"+a.Name+".sql")
	remove(dump)
	if err != nil {
		remove(file)
		return nil, userErr("archive failed: " + tail(string(out)+" "+err.Error(), 400))
	}
	st, err := h.files(ctx, filesArgs{Account: a.Account, Req: WorkerReq{Op: "stat", Path: "backups/" + a.Name + ".tar.gz"}})
	size := int64(0)
	if err == nil {
		if r, ok := st.(WorkerResp); ok && r.File != nil {
			size = r.File.Size
		}
	}
	return map[string]any{"file": "backups/" + a.Name + ".tar.gz", "size": size}, nil
}

// wpRestore puts a snapshot back: the folder is replaced, the database
// imported again.
func (h *Helper) wpRestore(ctx context.Context, a snapArgs) (any, error) {
	dir, err := checkWP(wpArgs{Account: a.Account, Path: a.Path, Args: []string{"db"}})
	if err != nil {
		return nil, err
	}
	if !snapNameRE.MatchString(a.Name) {
		return nil, userErr("invalid snapshot name")
	}
	home := hosting.HomeDir(a.Account)
	file := home + "/backups/" + a.Name + ".tar.gz"
	rel := strings.TrimPrefix(dir, home+"/")
	// the same lock as site.copy: both swap folders below sites/
	defer lockCopy(a.Account)()
	h.cleanStaleCopies(ctx, a.Account)
	var rnd [6]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return nil, err
	}
	suffix := hex.EncodeToString(rnd[:])
	live := home + "/" + rel
	// the snapshot is unpacked beside the site first (<folder>.hz-new-…,
	// which cleanStaleCopies removes when a crash leaves it), and swapped
	// in only when it is complete: a full disk leaves the site as it was
	unpack := live + ".hz-new-" + suffix
	// the old folder goes aside under a name of its own (never one that
	// exists: an earlier restore's old folder is kept, not removed)
	aside := rel + ".before-" + a.Name + "-" + suffix
	// clean-up and the way back run even when the op's time is up, with a
	// time of their own (as in siteCopy)
	cleanup := func(argv ...string) error {
		cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), copyCleanupTimeout)
		defer cancel()
		_, err := h.inCage(cctx, a.Account, nil, argv...)
		return err
	}
	drop := func() { _ = cleanup("/usr/bin/rm", "-rf", "--", unpack) }
	if out, err := h.inCage(ctx, a.Account, nil, "/usr/bin/mkdir", "--", unpack); err != nil {
		return nil, userErr("could not unpack the snapshot: " + tail(string(out)+" "+err.Error(), 300))
	}
	if out, err := h.inCage(ctx, a.Account, nil, "/usr/bin/tar", "-xzf", file, "-C", unpack, "--no-same-owner", "--no-same-permissions", rel, "backups/"+a.Name+".sql"); err != nil {
		drop()
		return nil, userErr("could not unpack the snapshot (is the account's disk space full?); nothing was changed: " + tail(string(out)+" "+err.Error(), 300))
	}
	hadLive := h.Sys.Exists(live)
	if hadLive {
		if out, err := h.inCage(ctx, a.Account, nil, "/usr/bin/mv", "-T", "--", live, home+"/"+aside); err != nil {
			drop()
			return nil, userErr("could not move the site aside; nothing was changed: " + tail(string(out)+" "+err.Error(), 300))
		}
	}
	if out, err := h.inCage(ctx, a.Account, nil, "/usr/bin/mv", "-T", "--", unpack+"/"+rel, live); err != nil {
		msg := "could not put the snapshot in place; nothing was changed: "
		if hadLive && cleanup("/usr/bin/mv", "-T", "--", home+"/"+aside, live) != nil {
			msg = "could not put the snapshot in place, and the site could not be moved back: it is in ~/" + aside + ": "
		}
		drop()
		return nil, userErr(msg + tail(string(out)+" "+err.Error(), 300))
	}
	out, err := h.inCage(ctx, a.Account, nil, "/usr/local/bin/wp", "--path="+dir, "--no-color", "db", "import", unpack+"/backups/"+a.Name+".sql")
	drop()
	if err != nil {
		msg := "the files are back but the database import failed: "
		if hadLive {
			msg = "the files are back but the database import failed (the files before the restore are in ~/" + aside + "): "
		}
		return nil, userErr(msg + tail(string(out)+" "+err.Error(), 300))
	}
	if hadLive {
		_ = cleanup("/usr/bin/rm", "-rf", "--", home+"/"+aside)
	}
	return nil, nil
}

type copyArgs struct {
	Account string   `json:"account"`
	From    string   `json:"from"` // folder inside sites/
	To      string   `json:"to"`
	Keep    []string `json:"keep"` // file names in To that survive (wp-config.php)
}

var keepRE = regexp.MustCompile(`^[A-Za-z0-9._-]{1,100}$`)

// copyCleanupTimeout: how long the clean-up of a failed site.copy may take
// after the op's own time is up.
const copyCleanupTimeout = 10 * time.Minute

// copyLocks serialises site.copy per account: two copies into the same
// account at once would swap each other's folders.
var copyLocks sync.Map // account -> *sync.Mutex

func lockCopy(account string) func() {
	m, _ := copyLocks.LoadOrStore(account, &sync.Mutex{})
	mu := m.(*sync.Mutex)
	mu.Lock()
	return mu.Unlock
}

// staleCopyRE matches the side folders of siteCopy: <folder>.hz-new-<12 hex>
// (a copy being built) and <folder>.hz-old-<12 hex> (the folder it replaces).
var staleCopyRE = regexp.MustCompile(`^(.+)\.hz-(new|old)-[0-9a-f]{12}$`)

// cleanStaleCopies removes what a site.copy that was killed half way (a
// helper crash, a restart) left in sites/: the side folders count against
// the account's disk space. Only those unchanged for an hour go (ctime:
// cp -a keeps the old mtimes), and only
// while the account's copy lock is held (no copy of this helper is
// running). An old folder whose live folder is missing was moved aside
// just before the crash: it is put back instead. All of it runs as the
// account inside its cage.
func (h *Helper) cleanStaleCopies(ctx context.Context, account string) {
	sites := hosting.HomeDir(account) + "/sites"
	out, err := h.inCage(ctx, account, nil, "/usr/bin/find", sites, "-mindepth", "1", "-maxdepth", "4",
		"(", "-name", "*.hz-new-*", "-o", "-name", "*.hz-old-*", ")", "-cmin", "+60", "-prune", "-print0")
	if err != nil {
		return
	}
	for _, p := range strings.Split(string(out), "\x00") {
		if p == "" || !strings.HasPrefix(p, sites+"/") || strings.Contains(p, "/../") || strings.HasSuffix(p, "/..") {
			continue
		}
		m := staleCopyRE.FindStringSubmatch(path.Base(p))
		if m == nil {
			continue
		}
		live := path.Dir(p) + "/" + m[1]
		if m[2] == "old" && !h.Sys.Exists(live) {
			if _, err := h.inCage(ctx, account, nil, "/usr/bin/mv", "-T", "--", p, live); err == nil {
				h.logf("site.copy of %s: put %s back after an interrupted copy", account, live)
				continue
			}
		}
		if _, err := h.inCage(ctx, account, nil, "/usr/bin/rm", "-rf", "--", p); err == nil {
			h.logf("site.copy of %s: removed %s left by an interrupted copy", account, p)
		}
	}
}

// siteCopy replaces the folder To with a copy of From, as the account in
// its cage; the files named in Keep stay as they were in To. The copy is
// made next to To first (To.hz-new-<random>) and swapped in only when it
// is complete, so a copy that fails (disk quota full) leaves To as it was.
func (h *Helper) siteCopy(ctx context.Context, a copyArgs) (any, error) {
	if err := hosting.ValidAccount(a.Account); err != nil {
		return nil, userErr(err.Error())
	}
	from, err1 := hosting.CleanRelPath(a.From)
	to, err2 := hosting.CleanRelPath(a.To)
	if err1 != nil || err2 != nil || !strings.HasPrefix(from, "sites/") || !strings.HasPrefix(to, "sites/") || from == to ||
		strings.HasPrefix(to+"/", from+"/") || strings.HasPrefix(from+"/", to+"/") {
		return nil, userErr("both folders must be separate folders inside sites/")
	}
	for _, k := range a.Keep {
		if !keepRE.MatchString(k) || k == "." || k == ".." {
			return nil, userErr("invalid file name")
		}
	}
	defer lockCopy(a.Account)()
	home := hosting.HomeDir(a.Account)
	h.cleanStaleCopies(ctx, a.Account)
	var rnd [6]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return nil, err
	}
	suffix := hex.EncodeToString(rnd[:])
	dst := home + "/" + to
	fresh := dst + ".hz-new-" + suffix
	old := dst + ".hz-old-" + suffix
	run := func(argv ...string) error {
		out, err := h.inCage(ctx, a.Account, nil, argv...)
		if err != nil {
			return userErr(path.Base(argv[0]) + ": " + tail(string(out)+" "+err.Error(), 300))
		}
		return nil
	}
	// clean-up and the way back run even when the op's time is up (a big
	// copy that hit OpTimeout): with the op's context they would not start
	// and leave a half-made copy or no live folder at all
	cleanup := func(argv ...string) {
		cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), copyCleanupTimeout)
		defer cancel()
		_, _ = h.inCage(cctx, a.Account, nil, argv...)
	}
	drop := func(p string) { cleanup("/usr/bin/rm", "-rf", "--", p) }
	if err := run("/usr/bin/mkdir", "-p", "--", path.Dir(dst)); err != nil {
		return nil, err
	}
	if err := run("/usr/bin/cp", "-a", "--", home+"/"+from, fresh); err != nil {
		drop(fresh)
		return nil, userErr("the copy could not be made (is the account's disk space full?); nothing was changed: " + err.Error())
	}
	// the kept files of To go into the new copy (copied, so To stays whole
	// until the swap)
	for _, k := range a.Keep {
		drop(fresh + "/" + k)
		if !h.Sys.Exists(dst + "/" + k) {
			continue
		}
		if err := run("/usr/bin/cp", "-a", "--", dst+"/"+k, fresh+"/"+k); err != nil {
			drop(fresh)
			return nil, userErr("could not keep " + k + "; nothing was changed: " + err.Error())
		}
	}
	// the swap: To aside, the copy in, the old To away
	hadOld := h.Sys.Exists(dst)
	if hadOld {
		if err := run("/usr/bin/mv", "-T", "--", dst, old); err != nil {
			drop(fresh)
			return nil, err
		}
	}
	if err := run("/usr/bin/mv", "-T", "--", fresh, dst); err != nil {
		if hadOld {
			cleanup("/usr/bin/mv", "-T", "--", old, dst)
		}
		drop(fresh)
		return nil, err
	}
	if hadOld {
		drop(old)
	}
	return nil, nil
}
