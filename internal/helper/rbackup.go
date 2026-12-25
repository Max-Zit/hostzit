package helper

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/max-zit/hostzit/internal/hosting"
)

// Backups: every account goes each night into one restic
// repository (incremental, deduplicated, compressed, encrypted) on a local
// folder, an SFTP server or an S3 bucket. Each run is a restore point of
// the account (tag acct:<name>): its home, a dump of each database and the
// settings (manifest). Customers and administrators browse a restore point
// and put back files and folders, databases, DNS zones or cron jobs.

const (
	resticPass   = "/var/lib/hostzit/private/restic.pass" // #nosec G101 -- the path of the key file, not a key
	resticKey    = "/var/lib/hostzit/private/backup_ed25519"
	resticHosts  = "/var/lib/hostzit/private/backup_known_hosts"
	backupStage  = "/var/lib/hostzit/backup-stage"
	resticHost   = "hostzit"
	resticSubdir = "restic" // below the destination's folder: older archives stay beside it
)

var snapIDRE = regexp.MustCompile(`^[0-9a-f]{8,64}$`)

// rbackupInitMu serialises rbackupInit (restic.pass is made only once).
var rbackupInitMu sync.Mutex

var (
	sftpUserRE = regexp.MustCompile(`^[A-Za-z0-9._][A-Za-z0-9._-]{0,63}$`)
	sftpHostRE = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$`)
)

// ValidSFTPTarget checks the user and server of SFTP backups. restic
// splits sftp.command like a shell and ssh reads a word starting with "-"
// as an option, so a user or server such as "-oProxyCommand=…" would run
// a command as root: only plain user names, host names and IP addresses.
func ValidSFTPTarget(user, host string) error {
	if !sftpUserRE.MatchString(user) {
		return userErr("invalid SFTP user (letters, digits, . _ -)")
	}
	if a, err := netip.ParseAddr(host); err == nil && a.Zone() == "" {
		return nil
	}
	if len(host) > 253 || !sftpHostRE.MatchString(host) {
		return userErr("invalid SFTP server (a host name or an IP address)")
	}
	return nil
}

// resticArgs builds the command (env, repository, password) for a
// destination; extra are restic's own arguments.
func (h *Helper) resticCmd(d RemoteDest, extra ...string) ([]string, error) {
	env := []string{"RESTIC_PASSWORD_FILE=" + h.realPath(resticPass), "RESTIC_CACHE_DIR=" + h.realPath("/var/cache/hostzit/restic"), "HOME=/root"}
	var repo string
	args := []string{}
	sub := strings.Trim(path.Join(strings.Trim(d.Path, "/"), resticSubdir), "/")
	switch d.Type {
	case "local":
		if strings.Contains(d.Path, "..") {
			return nil, userErr("choose another folder for the backups (not /, /home, folders the hosting accounts can write to or system folders)")
		}
		// cleaned first: "/./home" or "//home" must not pass as another folder
		p := path.Clean("/" + d.Path)
		if !LocalBackupDirOK(p) || !h.localBackupDirResolvedOK(p) {
			return nil, userErr("choose another folder for the backups (not /, /home, folders the hosting accounts can write to or system folders)")
		}
		repo = path.Join(p, resticSubdir)
	case "sftp":
		if d.Host == "" || d.User == "" {
			return nil, userErr("enter the SFTP server and user")
		}
		if err := ValidSFTPTarget(d.User, d.Host); err != nil {
			return nil, err
		}
		if d.Key == "" {
			return nil, userErr("backups over SFTP need the key of this server (add it on the backup server)")
		}
		port := d.Port
		if port == 0 {
			port = 22
		}
		repo = "sftp:" + d.User + "@" + d.Host + ":" + "/" + sub
		if !strings.HasPrefix(d.Path, "/") {
			repo = "sftp:" + d.User + "@" + d.Host + ":" + sub // relative to the user's home
		}
		args = append(args, "-o", fmt.Sprintf("sftp.command=ssh -i %s -p %d -o BatchMode=yes -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile=%s %s@%s -s sftp",
			h.realPath(resticKey), port, h.realPath(resticHosts), d.User, d.Host))
	case "s3":
		if d.Bucket == "" || d.AccessKey == "" || d.SecretKey == "" {
			return nil, userErr("enter the bucket and the access keys")
		}
		ep := strings.TrimRight(d.Endpoint, "/")
		if ep == "" {
			ep = "https://s3.amazonaws.com"
		}
		repo = "s3:" + ep + "/" + d.Bucket + "/" + sub
		// the keys go into the environment (resticEnv), not here
		if d.Region != "" {
			env = append(env, "AWS_DEFAULT_REGION="+d.Region)
		}
	default:
		return nil, userErr("choose a destination")
	}
	out := append([]string{}, env...)
	out = append(out, "restic", "--repo", repo)
	out = append(out, args...)
	return append(out, extra...), nil
}

// resticEnv are the secrets of a destination (the S3 keys). They go into
// the environment of the program started (Sys.RunEnv, pipeEnv), never
// into its arguments: those are in /proc/PID/cmdline, which every local
// user outside the cages can read (www-data, postgres, mail users …),
// while /proc/PID/environ of a root process is root's only. The
// environment is inherited through nice, ionice, unshare,
// backup-ro-exec and env down to restic.
func resticEnv(d RemoteDest) []string {
	if d.Type != "s3" {
		return nil
	}
	return []string{"AWS_ACCESS_KEY_ID=" + d.AccessKey, "AWS_SECRET_ACCESS_KEY=" + d.SecretKey}
}

// restic runs restic for a destination and returns its standard output.
// A lock left by a backup or cleanup that was cut off (helper restart,
// power loss) is removed and the command runs once more.
func (h *Helper) restic(ctx context.Context, d RemoteDest, extra ...string) ([]byte, error) {
	argv, err := h.resticCmd(d, extra...)
	if err != nil {
		return nil, err
	}
	out, err := h.Sys.RunEnv(ctx, resticEnv(d), nil, "env", argv...)
	if err != nil && isLocked(string(out)+err.Error()) {
		h.resticUnlock(ctx, d)
		out, err = h.Sys.RunEnv(ctx, resticEnv(d), nil, "env", argv...)
		if err != nil && isLocked(string(out)+err.Error()) {
			return out, userErr("the backups are busy (a backup or a cleanup is running); try again in a few minutes")
		}
	}
	return out, err
}

func isLocked(s string) bool { return strings.Contains(s, "already locked") }

// resticUnlock removes stale locks (of processes that no longer run).
func (h *Helper) resticUnlock(ctx context.Context, d RemoteDest) {
	if argv, err := h.resticCmd(d, "unlock"); err == nil {
		_, _ = h.Sys.RunEnv(ctx, resticEnv(d), nil, "env", argv...)
	}
}

type rbDestArgs struct {
	Dest RemoteDest `json:"dest"`
}

// rbackupInit prepares restic (package, password, SSH key) and creates the
// repository when it does not exist yet.
func (h *Helper) rbackupInit(ctx context.Context, a rbDestArgs) (any, error) {
	// one at a time: rbackup.init runs without the configuration lock (it
	// waits on the network) and also starts from rbackup.run; two at once
	// both found no password, and the second overwrote the one the first
	// had already created the repository with
	rbackupInitMu.Lock()
	defer rbackupInitMu.Unlock()
	if !h.Sys.Exists("/usr/bin/restic") {
		if out, err := h.apt(ctx, "install", "restic"); err != nil {
			return nil, userErr("restic could not be installed: " + tail(string(out), 300))
		}
	}
	_ = h.Sys.Mkdir("/var/lib/hostzit/private", 0o700, 0, 0)
	_ = h.Sys.Mkdir("/var/cache/hostzit/restic", 0o700, 0, 0)
	if !h.Sys.Exists(resticPass) {
		b := make([]byte, 32)
		if _, err := rand.Read(b); err != nil {
			return nil, err
		}
		if err := h.Sys.WriteFile(resticPass, []byte(base64.RawURLEncoding.EncodeToString(b)+"\n"), 0o600, 0, 0); err != nil {
			return nil, err
		}
	}
	if a.Dest.Type == "sftp" && a.Dest.Key != "" {
		if err := h.Sys.WriteFile(resticKey, []byte(strings.TrimSpace(a.Dest.Key)+"\n"), 0o600, 0, 0); err != nil {
			return nil, err
		}
	}
	if a.Dest.Type == "local" {
		if argv, err := h.resticCmd(a.Dest); err == nil {
			for i, s := range argv {
				if s == "--repo" && i+1 < len(argv) {
					_ = os.MkdirAll(h.realPath(path.Dir(argv[i+1])), 0o700) // #nosec G703 -- checked in resticCmd
				}
			}
		}
	}
	if _, err := h.restic(ctx, a.Dest, "cat", "config"); err == nil {
		h.resticUnlock(ctx, a.Dest) // stale locks of a round that was cut off
		return map[string]string{"repository": "ready"}, nil
	}
	if out, err := h.restic(ctx, a.Dest, "init"); err != nil {
		return nil, userErr("the backup repository could not be created: " + tail(string(out)+" "+err.Error(), 400))
	}
	return map[string]string{"repository": "created"}, nil
}

// rbackupKey shows the repository password (needed to restore on another server).
func (h *Helper) rbackupKey(_ context.Context, _ struct{}) (any, error) {
	b, err := h.Sys.ReadFile(resticPass)
	if err != nil {
		return nil, userErr("no backup key yet")
	}
	return map[string]string{"key": strings.TrimSpace(string(b))}, nil
}

type rbRunArgs struct {
	Dest     RemoteDest `json:"dest"`
	Account  string     `json:"account"`
	DBs      []string   `json:"dbs"`
	Manifest string     `json:"manifest"`
	// Wait: the nightly run waits up to rbackupWaitLong for a restore
	// point of the account that is still being made ('restore point
	// now') instead of failing after backupLockWait
	Wait bool `json:"wait,omitempty"`
	// Limit: seconds the restore point may take (0 = the operation's own
	// limit); the nightly round sets it (D20)
	Limit int `json:"limit,omitempty"`
	rbOwner
}

// rbOwner names the customer an account belongs to now. An account name
// can be used again after its customer was deleted: restore points carry
// the customer's UUID as a tag (cust:<uuid>), and only that customer's
// ones are shown and restored. Restore points of older versions have no
// such tag: they belong to the customer only when they were made after
// the customer was created (Since). Empty Customer = no filter (a panel of
// an older version).
type rbOwner struct {
	Customer string    `json:"customer,omitempty"`
	Since    time.Time `json:"since,omitempty"`
}

var custUUIDRE = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

func (o rbOwner) check() error {
	if o.Customer != "" && !custUUIDRE.MatchString(o.Customer) {
		return userErr("invalid customer")
	}
	return nil
}

// owns reports whether a restore point with these tags, made at t, belongs
// to the customer.
func (o rbOwner) owns(tags []string, t time.Time) bool {
	if o.Customer == "" {
		return true
	}
	for _, tg := range tags {
		if c, ok := strings.CutPrefix(tg, "cust:"); ok {
			return c == o.Customer
		}
	}
	return !o.Since.IsZero() && !t.Before(o.Since)
}

// rbackupLocks: one restore point per account at a time. The database
// dumps and the manifest go to a fixed folder per account (stageDir: the
// path is part of every restore point, restores read the dumps there): a
// second run (the nightly round and "restore point now") would empty it
// under the first.
var rbackupLocks sync.Map // account → chan struct{} (capacity 1)

// rbackupWaitLong: how long the nightly run waits for a restore point of
// the same account that is still being made.
var rbackupWaitLong = 30 * time.Minute

func lockRBackup(ctx context.Context, account string, long bool) (func(), error) {
	v, _ := rbackupLocks.LoadOrStore(account, make(chan struct{}, 1))
	ch := v.(chan struct{})
	d := backupLockWait
	if long {
		d = rbackupWaitLong
	}
	wait := time.NewTimer(d)
	defer wait.Stop()
	select {
	case ch <- struct{}{}:
		return func() { <-ch }, nil
	case <-wait.C:
	case <-ctx.Done():
	}
	return nil, userErr("a restore point of this account is being made; try again when it is done")
}

// stageDir holds the database dumps and the manifest of an account while
// its backup runs (they are part of the restore point).
func stageDir(account string) string { return backupStage + "/" + account }

// RBTimeLimitMsg starts the error of a restore point that was stopped at
// the time limit its request set (rbRunArgs.Limit); the nightly round
// looks for it (D20).
const RBTimeLimitMsg = "the restore point was stopped at its time limit"

// rbackupRun makes a restore point of an account, within the request's
// time limit when it names one (the nightly round: one account with huge
// or sparse files must not use the whole night).
func (h *Helper) rbackupRun(ctx context.Context, a rbRunArgs) (any, error) {
	if a.Limit <= 0 {
		return h.rbackupRunOnce(ctx, a)
	}
	lctx, cancel := context.WithTimeout(ctx, time.Duration(a.Limit)*time.Second)
	defer cancel()
	res, err := h.rbackupRunOnce(lctx, a)
	if err != nil && lctx.Err() == context.DeadlineExceeded && ctx.Err() == nil {
		return nil, userErr(fmt.Sprintf("%s (%d minutes)", RBTimeLimitMsg, a.Limit/60))
	}
	return res, err
}

// rbackupRunOnce makes the restore point (rbackupRun).
func (h *Helper) rbackupRunOnce(ctx context.Context, a rbRunArgs) (any, error) {
	if err := hosting.ValidAccount(a.Account); err != nil {
		return nil, userErr(err.Error())
	}
	if len(a.Manifest) > 4<<20 {
		return nil, userErr("manifest too large")
	}
	if err := a.rbOwner.check(); err != nil {
		return nil, err
	}
	unlock, err := lockRBackup(ctx, a.Account, a.Wait)
	if err != nil {
		return nil, err
	}
	defer unlock()
	// "restore point now" can come before the first nightly round or test:
	// restic, its password and the repository must exist first
	if _, err := h.rbackupInit(ctx, rbDestArgs{Dest: a.Dest}); err != nil {
		return nil, err
	}
	stage := stageDir(a.Account)
	_ = h.Sys.Mkdir(backupStage, 0o700, 0, 0)
	_ = h.Sys.RemoveAll(stage)
	if err := h.Sys.Mkdir(stage+"/db", 0o700, 0, 0); err != nil {
		return nil, err
	}
	defer h.Sys.RemoveAll(stage) //nolint:errcheck
	for _, db := range a.DBs {
		if !hosting.ValidDatabase(a.Account, db) {
			return nil, userErr("invalid database " + db)
		}
		f, err := os.OpenFile(h.realPath(stage+"/db/"+db+".sql"), os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600) // #nosec G304 -- validated name below the stage
		if err != nil {
			return nil, err
		}
		out, err := h.dumpTo(ctx, db, f)
		_ = f.Close()
		if err != nil {
			return nil, fmt.Errorf("dump of %s: %v %s", db, err, tail(out, 200))
		}
	}
	if err := h.Sys.WriteFile(stage+"/manifest.json", []byte(a.Manifest), 0o600, 0, 0); err != nil {
		return nil, err
	}
	home := hosting.HomeDir(a.Account)
	args := []string{"backup", "--json", "--host", resticHost, "--tag", "hz", "--tag", "acct:" + a.Account}
	if a.Customer != "" {
		args = append(args, "--tag", "cust:"+a.Customer)
	}
	for _, ex := range []string{"backups", ".hz-import", ".hz-keep", ".wp-cli/cache", ".cache", ".quarantine"} {
		args = append(args, "--exclude", home+"/"+ex)
	}
	args = append(args, home, stage)
	argv, err := h.resticCmd(a.Dest, args...)
	if err != nil {
		return nil, err
	}
	// the lowest priority: websites stay fast while the backup runs.
	// restic runs as root but reads the home in a mount namespace of its
	// own, where the home is a read-only bind mount with nosymfollow over
	// itself (roHomeArgv): the customer cannot swap a folder for a link to
	// /etc or HostZit's keys while restic walks the home.
	run := append(append([]string{"-n", "19", "ionice", "-c", "3"}, h.roHomeArgv(home)...), "env")
	run = append(run, argv...)
	out, err := h.Sys.RunEnv(ctx, resticEnv(a.Dest), nil, "nice", run...)
	if err != nil && isLocked(string(out)+err.Error()) {
		h.resticUnlock(ctx, a.Dest)
		out, err = h.Sys.RunEnv(ctx, resticEnv(a.Dest), nil, "nice", run...)
	}
	if err != nil {
		return nil, userErr("backup failed: " + tail(string(out)+" "+err.Error(), 400))
	}
	var sum struct {
		MessageType string  `json:"message_type"`
		SnapshotID  string  `json:"snapshot_id"`
		DataAdded   int64   `json:"data_added"`
		TotalBytes  int64   `json:"total_bytes_processed"`
		Duration    float64 `json:"total_duration"`
	}
	sc := bufio.NewScanner(bytes.NewReader(out))
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		var m map[string]any
		if json.Unmarshal(sc.Bytes(), &m) == nil && m["message_type"] == "summary" {
			_ = json.Unmarshal(sc.Bytes(), &sum)
		}
	}
	h.rbAdopt(ctx, a.Dest, a.Account, a.rbOwner)
	return map[string]any{"snapshot": sum.SnapshotID, "added": sum.DataAdded, "total": sum.TotalBytes, "seconds": sum.Duration}, nil
}

// resticSnap is a snapshot as restic snapshots --json lists it.
type resticSnap struct {
	ID      string    `json:"id"`
	Time    time.Time `json:"time"`
	Tags    []string  `json:"tags"`
	Summary struct {
		TotalBytes int64 `json:"total_bytes_processed"`
	} `json:"summary"`
}

// accountTags is the tag list of an account's restore points. It goes as
// ONE --tag value: restic matches a snapshot that has all tags of one
// list, but any of several --tag options, so "--tag hz --tag acct:NAME"
// matches every account's restore points.
func accountTags(account string) string { return "hz,acct:" + account }

// rbSnapshots lists the restore points of an account (of every customer
// that had this account name).
func (h *Helper) rbSnapshots(ctx context.Context, d RemoteDest, account string) ([]resticSnap, error) {
	out, err := h.restic(ctx, d, "snapshots", "--json", "--host", resticHost, "--tag", accountTags(account))
	if err != nil {
		return nil, userErr("the restore points could not be read: " + tail(string(out)+" "+err.Error(), 300))
	}
	var snaps []resticSnap
	if err := json.Unmarshal(out, &snaps); err != nil {
		return nil, fmt.Errorf("restic snapshots: %w", err)
	}
	// restic already filtered; checked again, so a wrong filter can never
	// hand out or remove another account's restore points
	return slices.DeleteFunc(snaps, func(s resticSnap) bool {
		return !snapIDRE.MatchString(s.ID) || !slices.Contains(s.Tags, "hz") || !slices.Contains(s.Tags, "acct:"+account)
	}), nil
}

// rbAdopt tags the account's older restore points without a customer tag
// (made before HostZit 0.15) with the customer's UUID when they were made
// after the customer was created: from then on they are grouped with the
// new ones for the retention (forget --group-by host,tags), else they
// would be kept as a group of their own for ever. Restore points made
// before the customer existed belonged to an earlier customer of the same
// name and stay untouched (and hidden). A failure only costs a later try.
func (h *Helper) rbAdopt(ctx context.Context, d RemoteDest, account string, o rbOwner) {
	if o.Customer == "" || o.Since.IsZero() {
		return
	}
	snaps, err := h.rbSnapshots(ctx, d, account)
	if err != nil {
		return
	}
	var ids []string
	for _, s := range snaps {
		if !hasCustTag(s.Tags) && !s.Time.Before(o.Since) {
			ids = append(ids, s.ID)
		}
	}
	if len(ids) == 0 {
		return
	}
	if out, err := h.restic(ctx, d, append([]string{"tag", "--add", "cust:" + o.Customer}, ids...)...); err != nil {
		h.logf("restore points of %s: tagging %d older ones failed: %s", account, len(ids), tail(string(out)+" "+err.Error(), 200))
	}
}

func hasCustTag(tags []string) bool {
	for _, t := range tags {
		if strings.HasPrefix(t, "cust:") {
			return true
		}
	}
	return false
}

// rbackupDrop removes the restore points of a deleted customer (Customer:
// its UUID): a new customer with the same account name must never see
// them, and they would use the storage for ever. Restore points without a
// customer tag (older versions) go too: they belonged to this customer or
// to an earlier one of the same name. Those of another customer (a new
// one with the same name, made while this ran) stay. The ids are named
// one by one, so nothing but this account's restore points can go.
func (h *Helper) rbackupDrop(ctx context.Context, a rbAccountArgs) (any, error) {
	if err := hosting.ValidAccount(a.Account); err != nil {
		return nil, userErr(err.Error())
	}
	if a.Customer == "" {
		return nil, userErr("name the customer whose restore points go")
	}
	if err := a.rbOwner.check(); err != nil {
		return nil, err
	}
	if !h.Sys.Exists("/usr/bin/restic") {
		return map[string]int{"removed": 0}, nil
	}
	snaps, err := h.rbSnapshots(ctx, a.Dest, a.Account)
	if err != nil {
		return nil, err
	}
	ids := make([]string, 0, len(snaps))
	for _, s := range snaps {
		if !hasCustTag(s.Tags) || slices.Contains(s.Tags, "cust:"+a.Customer) {
			ids = append(ids, s.ID)
		}
	}
	removed := 0
	for len(ids) > 0 {
		n := min(len(ids), 100)
		args := append([]string{"forget"}, ids[:n]...)
		if len(ids) == n {
			args = append(args, "--prune") // once, at the end: frees the space
		}
		if out, err := h.restic(ctx, a.Dest, args...); err != nil {
			return nil, userErr("the restore points of " + a.Account + " could not be removed: " + tail(string(out)+" "+err.Error(), 300))
		}
		removed += n
		ids = ids[n:]
	}
	return map[string]int{"removed": removed}, nil
}

type rbForgetArgs struct {
	Dest    RemoteDest `json:"dest"`
	Daily   int        `json:"daily"`
	Weekly  int        `json:"weekly"`
	Monthly int        `json:"monthly"`
	Account string     `json:"account,omitempty"` // "" = every account
}

// rbackupForget removes restore points beyond the retention and frees their space.
func (h *Helper) rbackupForget(ctx context.Context, a rbForgetArgs) (any, error) {
	if a.Daily < 1 || a.Daily > 365 || a.Weekly < 0 || a.Weekly > 104 || a.Monthly < 0 || a.Monthly > 120 {
		return nil, userErr("invalid retention")
	}
	args := []string{"forget", "--tag", "hz", "--group-by", "host,tags", "--keep-daily", strconv.Itoa(a.Daily), "--keep-weekly", strconv.Itoa(a.Weekly),
		"--keep-monthly", strconv.Itoa(a.Monthly), "--prune"}
	if a.Account != "" {
		if err := hosting.ValidAccount(a.Account); err != nil {
			return nil, userErr(err.Error())
		}
		// in place of "--tag hz": one list, so both tags must match
		// (accountTags); a second --tag would widen the match instead
		args[2] = accountTags(a.Account)
	}
	if out, err := h.restic(ctx, a.Dest, args...); err != nil {
		return nil, userErr("cleaning up old restore points failed: " + tail(string(out)+" "+err.Error(), 400))
	}
	return nil, nil
}

// RestorePoint is a backup run of an account.
type RestorePoint struct {
	ID    string    `json:"id"`
	Time  time.Time `json:"time"`
	Bytes int64     `json:"bytes"`
}

type rbAccountArgs struct {
	Dest    RemoteDest `json:"dest"`
	Account string     `json:"account"`
	rbOwner
}

func (h *Helper) rbPoints(ctx context.Context, d RemoteDest, account string, o rbOwner) ([]RestorePoint, error) {
	if err := hosting.ValidAccount(account); err != nil {
		return nil, userErr(err.Error())
	}
	if err := o.check(); err != nil {
		return nil, err
	}
	if !h.Sys.Exists("/usr/bin/restic") {
		return nil, nil // no backup made on this server yet
	}
	snaps, err := h.rbSnapshots(ctx, d, account)
	if err != nil {
		return nil, err
	}
	res := make([]RestorePoint, 0, len(snaps))
	for _, s := range snaps {
		if !o.owns(s.Tags, s.Time) {
			continue // an earlier customer's with the same account name
		}
		res = append(res, RestorePoint{ID: s.ID, Time: s.Time, Bytes: s.Summary.TotalBytes})
	}
	sort.Slice(res, func(i, j int) bool { return res[i].Time.After(res[j].Time) })
	return res, nil
}

func (h *Helper) rbackupPoints(ctx context.Context, a rbAccountArgs) (any, error) {
	return h.rbPoints(ctx, a.Dest, a.Account, a.rbOwner)
}

type rbPointArgs struct {
	Dest     RemoteDest `json:"dest"`
	Account  string     `json:"account"`
	Snapshot string     `json:"snapshot"`
	Path     string     `json:"path,omitempty"` // below the home ("" = the home)
	rbOwner
}

// check makes sure the restore point belongs to the account.
func (h *Helper) rbCheck(ctx context.Context, a rbPointArgs) error {
	if !snapIDRE.MatchString(a.Snapshot) {
		return userErr("invalid restore point")
	}
	pts, err := h.rbPoints(ctx, a.Dest, a.Account, a.rbOwner)
	if err != nil {
		return err
	}
	for _, p := range pts {
		if p.ID == a.Snapshot {
			return nil
		}
	}
	return userErr("no such restore point")
}

// cleanRel turns a path below the home into a clean relative one.
func cleanRel(p string) (string, error) {
	p = strings.Trim(p, "/")
	if p == "" {
		return "", nil
	}
	c := path.Clean(p)
	if c == "." || strings.HasPrefix(c, "..") || strings.Contains(p, "\x00") {
		return "", userErr("invalid path")
	}
	return c, nil
}

// RestoreEntry is a file or folder in a restore point.
type RestoreEntry struct {
	Name  string    `json:"name"`
	Dir   bool      `json:"dir"`
	Size  int64     `json:"size"`
	MTime time.Time `json:"mtime"`
}

// rbackupLs lists a folder of the account's home in a restore point.
func (h *Helper) rbackupLs(ctx context.Context, a rbPointArgs) (any, error) {
	if err := h.rbCheck(ctx, a); err != nil {
		return nil, err
	}
	rel, err := cleanRel(a.Path)
	if err != nil {
		return nil, err
	}
	dir := hosting.HomeDir(a.Account)
	if rel != "" {
		dir += "/" + rel
	}
	out, err := h.restic(ctx, a.Dest, "ls", "--json", a.Snapshot, dir)
	if err != nil {
		return nil, userErr("the restore point could not be read: " + tail(string(out)+" "+err.Error(), 300))
	}
	res := []RestoreEntry{}
	sc := bufio.NewScanner(bytes.NewReader(out))
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		var n struct {
			Path  string    `json:"path"`
			Name  string    `json:"name"`
			Type  string    `json:"type"`
			Size  int64     `json:"size"`
			MTime time.Time `json:"mtime"`
		}
		if json.Unmarshal(sc.Bytes(), &n) != nil || n.Path == "" || path.Dir(n.Path) != dir {
			continue
		}
		res = append(res, RestoreEntry{Name: n.Name, Dir: n.Type == "dir", Size: n.Size, MTime: n.MTime})
	}
	sort.Slice(res, func(i, j int) bool {
		if res[i].Dir != res[j].Dir {
			return res[i].Dir
		}
		return res[i].Name < res[j].Name
	})
	return res, nil
}

// rbackupManifest reads the settings saved with a restore point.
func (h *Helper) rbackupManifest(ctx context.Context, a rbPointArgs) (any, error) {
	if err := h.rbCheck(ctx, a); err != nil {
		return nil, err
	}
	out, err := h.restic(ctx, a.Dest, "dump", a.Snapshot, stageDir(a.Account)+"/manifest.json")
	if err != nil {
		return nil, userErr("the settings of the restore point could not be read: " + tail(string(out)+" "+err.Error(), 300))
	}
	return map[string]string{"manifest": string(out)}, nil
}

type rbRestoreArgs struct {
	rbPointArgs
	// ToFolder puts the files into ~/restored-<date>/… instead of their place.
	ToFolder bool `json:"to_folder"`
}

// rbackupRestoreFiles puts a file or folder of a restore point back, into
// its place or into ~/restored-<date>/. restic (as root) streams it; tar or
// dd write it as the account inside its cage, so nothing outside the home
// can be touched.
func (h *Helper) rbackupRestoreFiles(ctx context.Context, a rbRestoreArgs) (any, error) {
	if err := h.rbCheck(ctx, a.rbPointArgs); err != nil {
		return nil, err
	}
	rel, err := cleanRel(a.Path)
	if err != nil {
		return nil, err
	}
	home := hosting.HomeDir(a.Account)
	src := home
	if rel != "" {
		src += "/" + rel
	}
	// a folder or a file?
	out, err := h.restic(ctx, a.Dest, "ls", "--json", a.Snapshot, src)
	if err != nil {
		return nil, userErr("the restore point could not be read: " + tail(string(out)+" "+err.Error(), 300))
	}
	isDir, found := rel == "", rel == ""
	sc := bufio.NewScanner(bytes.NewReader(out))
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		var n struct{ Path, Type string }
		if json.Unmarshal(sc.Bytes(), &n) == nil && n.Path == src {
			isDir, found = n.Type == "dir", true
		}
	}
	if !found {
		return nil, userErr("not in this restore point: " + rel)
	}
	base := home // where the restored path lands
	if a.ToFolder {
		base = home + "/restored-" + time.Now().Format("20060102-1504")
	}
	dst := base
	if rel != "" {
		dst += "/" + rel
	}
	mkdir := path.Dir(dst)
	if isDir {
		mkdir = base
	}
	if out, err := h.inCage(ctx, a.Account, nil, "/usr/bin/mkdir", "-p", mkdir); err != nil {
		return nil, userErr("restore failed: " + tail(string(out)+" "+err.Error(), 300))
	}
	var dumpArgv, writer []string
	// a single file is written next to its place and renamed over it only
	// when complete: a broken stream must not leave a cut file behind
	part := dst + ".hz-restore"
	if isDir {
		// the tar holds home/<account>/… : strip those two parts
		dumpArgv, err = h.resticCmd(a.Dest, "dump", "--archive", "tar", a.Snapshot, src)
		writer = []string{"/usr/bin/tar", "-x", "--no-same-owner", "--strip-components=2", "-C", base}
	} else {
		dumpArgv, err = h.resticCmd(a.Dest, "dump", a.Snapshot, src)
		writer = []string{"/usr/bin/dd", "of=" + part, "conv=excl", "status=none"}
		if err == nil {
			_, _ = h.inCage(ctx, a.Account, nil, "/usr/bin/rm", "-f", "--", part) // left over from a broken restore
		}
	}
	if err != nil {
		return nil, err
	}
	cage := append(append([]string{}, h.cageArgs(a.Account)...), "--")
	if out, err := h.pipeEnv(ctx, resticEnv(a.Dest), append([]string{"env"}, dumpArgv...), append(append([]string{"systemd-run"}, cage...), writer...)); err != nil {
		if !isDir {
			_, _ = h.inCage(context.Background(), a.Account, nil, "/usr/bin/rm", "-f", "--", part)
		}
		return nil, userErr("restore failed: " + tail(out+" "+err.Error(), 400))
	}
	if !isDir {
		// the file keeps the mode of the one it replaces (dd made it 0644)
		_, _ = h.inCage(ctx, a.Account, nil, "/usr/bin/chmod", "--reference="+dst, "--", part)
		if out, err := h.inCage(ctx, a.Account, nil, "/usr/bin/mv", "-f", "-T", "--", part, dst); err != nil {
			_, _ = h.inCage(context.Background(), a.Account, nil, "/usr/bin/rm", "-f", "--", part)
			return nil, userErr("restore failed: " + tail(string(out)+" "+err.Error(), 400))
		}
	}
	return map[string]string{"to": strings.TrimPrefix(strings.TrimPrefix(dst, home), "/")}, nil
}

type rbDBArgs struct {
	rbPointArgs
	DB string `json:"db"`
}

// rbackupRestoreDB loads a database dump of a restore point into the database.
func (h *Helper) rbackupRestoreDB(ctx context.Context, a rbDBArgs) (any, error) {
	if !hosting.ValidDatabase(a.Account, a.DB) {
		return nil, userErr("invalid database")
	}
	if err := h.rbCheck(ctx, a.rbPointArgs); err != nil {
		return nil, err
	}
	uid, ok := h.lookupID(ctx, "passwd", a.Account)
	if !ok {
		return nil, userErr("no such account")
	}
	dumpArgv, err := h.resticCmd(a.Dest, "dump", a.Snapshot, stageDir(a.Account)+"/db/"+a.DB+".sql")
	if err != nil {
		return nil, err
	}
	// read the dump once before anything changes: the owners (DEFINER) of
	// its views, triggers and routines decide how it is loaded (dumpscan.go)
	scan, err := h.scanDumpEnv(ctx, resticEnv(a.Dest), append([]string{"env"}, dumpArgv...))
	if err != nil {
		return nil, userErr("the database dump of the restore point could not be read, nothing was restored: " + tail(err.Error(), 300))
	}
	if scan.Refused != "" {
		return nil, userErr("this database dump is not restored, nothing was changed: " + scan.Refused)
	}
	if why := ownDefiners(a.Account, scan.Definers); why != "" {
		return nil, userErr("this database dump is not restored, nothing was changed: " + why)
	}
	// the database as it is now goes to ~/backups first: the way back when
	// the restore point was the wrong one or the restore stops half-way
	saved, err := h.dumpToHome(ctx, a.Account, uid, a.DB, a.DB+"-before-restore-"+time.Now().UTC().Format("20060102-150405")+".sql.gz")
	if err != nil {
		return nil, userErr("the database as it is now could not be saved first, so nothing was restored: " + tail(err.Error(), 300))
	}
	failed := func(msg string) error {
		return userErr("the database could not be restored (its content before the restore is in ~/" + saved + "): " + msg)
	}
	var user, cnf string
	var cleanup func()
	var client []string
	if len(scan.Definers) == 0 {
		// like db.import and the database manager: a user for this one
		// database only, the client as the account in its cage, in sandbox
		// mode (the dump is the customer's data: \! or source in it are
		// refused)
		user, cnf, cleanup, err = h.tempDBUser(ctx, a.Account, uid, []string{a.DB})
		if err == nil {
			client = append(append(append([]string{"systemd-run"}, h.cageArgs(a.Account)...), "--"), dbRestoreArgv("/tmp/"+cnf, a.DB)...)
		}
	} else {
		// owners that are all users of this account: the same one-database
		// user, which may also name them as owners; its option file and
		// client stay root's (definerDBUser), still in sandbox mode
		user, cnf, cleanup, err = h.definerDBUser(ctx, a.Account, []string{a.DB})
		if err == nil {
			client = dbRestoreArgv(cnf, a.DB)
		}
	}
	if err != nil {
		return nil, failed("no database user for the restore: " + tail(err.Error(), 200))
	}
	defer cleanup()
	out, err := h.pipeEnv(ctx, resticEnv(a.Dest), append([]string{"env"}, dumpArgv...), client)
	if len(scan.Definers) > 0 {
		// the user could name other owners (SET USER): whatever the load
		// made, also a load that stopped half-way, is checked as root, and
		// objects of anyone but the account's users are dropped again
		cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Minute)
		msg := h.dropForeignDBObjects(cctx, a.Account, a.DB)
		cancel()
		if msg != "" {
			return nil, failed(msg)
		}
	}
	if err != nil {
		return nil, failed(strings.ReplaceAll(tail(out+" "+err.Error(), 400), user, "restore"))
	}
	return map[string]string{"saved": saved}, nil
}

// dbObject is a view, trigger, routine or event of a database.
type dbObject struct {
	Kind  string // VIEW, TRIGGER, PROCEDURE, FUNCTION, PACKAGE, PACKAGE BODY, EVENT
	Name  string
	Owner dumpDefiner
}

// dbObjectKinds: what information_schema may answer, and how it is dropped.
var dbObjectKinds = map[string]bool{"VIEW": true, "TRIGGER": true, "PROCEDURE": true, "FUNCTION": true, "PACKAGE": true, "PACKAGE BODY": true, "EVENT": true}

// dbObjects lists the views, triggers, routines and events of a database
// with their owners (as root). Names and owners come hex-encoded, so no
// character in them can break the lines.
func (h *Helper) dbObjects(ctx context.Context, db string) ([]dbObject, error) {
	s := "'" + db + "'" // a valid database name (hosting.ValidDatabase): letters, digits and _
	q := "SELECT 'VIEW', HEX(TABLE_NAME), HEX(DEFINER) FROM information_schema.VIEWS WHERE TABLE_SCHEMA=" + s +
		" UNION ALL SELECT 'TRIGGER', HEX(TRIGGER_NAME), HEX(DEFINER) FROM information_schema.TRIGGERS WHERE TRIGGER_SCHEMA=" + s +
		" UNION ALL SELECT ROUTINE_TYPE, HEX(ROUTINE_NAME), HEX(DEFINER) FROM information_schema.ROUTINES WHERE ROUTINE_SCHEMA=" + s +
		" UNION ALL SELECT 'EVENT', HEX(EVENT_NAME), HEX(DEFINER) FROM information_schema.EVENTS WHERE EVENT_SCHEMA=" + s + ";"
	out, err := h.sql(ctx, q)
	if err != nil {
		return nil, err
	}
	var objs []dbObject
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		f := strings.Split(strings.TrimRight(line, "\r"), "\t")
		if len(f) != 3 || !dbObjectKinds[f[0]] {
			return nil, fmt.Errorf("unexpected answer %q", clip(line, 80))
		}
		name, err1 := hex.DecodeString(f[1])
		owner, err2 := hex.DecodeString(f[2])
		if err1 != nil || err2 != nil || len(name) == 0 {
			return nil, fmt.Errorf("unexpected answer %q", clip(line, 80))
		}
		o := dbObject{Kind: f[0], Name: string(name)}
		// user@host; the host has no @ (a role as the owner has no host)
		if i := strings.LastIndexByte(string(owner), '@'); i >= 0 {
			o.Owner = dumpDefiner{User: string(owner[:i]), Host: string(owner[i+1:])}
		} else {
			o.Owner = dumpDefiner{User: string(owner)}
		}
		objs = append(objs, o)
	}
	return objs, nil
}

// dropForeignDBObjects drops every view, trigger, routine and event of db
// whose owner is not a database user of the account (ownDefiners) and
// answers what was wrong ("" = all owners are the account's).
func (h *Helper) dropForeignDBObjects(ctx context.Context, account, db string) string {
	objs, err := h.dbObjects(ctx, db)
	if err != nil {
		return "the owners of the restored views, triggers and routines could not be checked: " + tail(err.Error(), 200)
	}
	var foreign []string
	var failed []string
	ident := func(s string) string { return "`" + strings.ReplaceAll(s, "`", "``") + "`" }
	for _, o := range objs {
		if ownDefiners(account, []dumpDefiner{o.Owner}) == "" {
			continue
		}
		what := strings.ToLower(o.Kind) + " " + clip(o.Name, 64) + " (owner " + clip(o.Owner.User, 64) + "@" + clip(o.Owner.Host, 64) + ")"
		foreign = append(foreign, what)
		if _, err := h.sql(ctx, "DROP "+o.Kind+" IF EXISTS "+ident(db)+"."+ident(o.Name)+";"); err != nil {
			failed = append(failed, what)
		}
	}
	if len(foreign) == 0 {
		return ""
	}
	h.logf("restore of %s into %s: dropped objects of other owners: %s", account, db, strings.Join(foreign, ", "))
	msg := "the dump made views, triggers or routines owned by someone who is not a database user of this account: " + strings.Join(foreign, ", ")
	if len(failed) > 0 {
		return msg + "; these could not be removed and need an administrator: " + strings.Join(failed, ", ")
	}
	return msg + "; they were removed and the restore counts as failed"
}

// dbRestoreArgv is the client command in the cage that reads a dump from
// stdin; cnf is the option file's path as the client sees it (see
// dbQueryArgv for --defaults-file and --sandbox). --local-infile=0: no
// LOAD DATA LOCAL, which would let a dump read files of whoever runs the
// client (root, for dumps with owners).
func dbRestoreArgv(cnf, db string) []string {
	return []string{"/usr/bin/mariadb", "--defaults-file=" + cnf, "--sandbox", "--local-infile=0", "--batch", "--max-allowed-packet=1G", "--database=" + db}
}

// rbackupDBs lists the database dumps of a restore point.
func (h *Helper) rbackupDBs(ctx context.Context, a rbPointArgs) (any, error) {
	if err := h.rbCheck(ctx, a); err != nil {
		return nil, err
	}
	out, err := h.restic(ctx, a.Dest, "ls", "--json", a.Snapshot, stageDir(a.Account)+"/db")
	if err != nil {
		return []string{}, nil
	}
	res := []string{}
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		var n struct {
			Path, Name, Type string
		}
		if json.Unmarshal(sc.Bytes(), &n) == nil && n.Type == "file" && strings.HasSuffix(n.Name, ".sql") {
			res = append(res, strings.TrimSuffix(n.Name, ".sql"))
		}
	}
	return res, nil
}

// pipeEnv runs src | dst and returns the error output; srcEnv are more
// environment variables for src (resticEnv).
func (h *Helper) pipeEnv(ctx context.Context, srcEnv []string, src, dst []string) (string, error) {
	if o, ok := h.Sys.(*OS); ok && (o.Runner != nil || o.Root != "") {
		// tests: run both through the fake runner, without a real pipe
		out, err := o.RunEnv(ctx, srcEnv, nil, src[0], src[1:]...)
		if err != nil {
			return string(out), err
		}
		out, err = o.Run(ctx, out, dst[0], dst[1:]...)
		return string(out), err
	}
	c1 := exec.CommandContext(ctx, src[0], src[1:]...) // #nosec G204 -- fixed programs, validated arguments
	c2 := exec.CommandContext(ctx, dst[0], dst[1:]...) // #nosec G204 -- fixed programs, validated arguments
	env := []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C.UTF-8", "HOME=/root"}
	c1.Env, c2.Env = append(append([]string{}, env...), srcEnv...), env
	// an OS pipe, both ends handed to the programs and closed here: when
	// the receiver ends first, the sender gets EPIPE instead of blocking
	// forever on an io.Pipe nobody reads (and the receiver gets EOF when
	// the sender ends); WaitDelay ends the wait for output a left-over
	// child process still holds
	r, w, err := os.Pipe()
	if err != nil {
		return "", err
	}
	var e1, e2 bytes.Buffer
	c1.Stdout, c1.Stderr = w, &e1
	c2.Stdin, c2.Stdout, c2.Stderr = r, &e2, &e2
	c1.WaitDelay, c2.WaitDelay = pipeWaitDelay, pipeWaitDelay
	if err := c2.Start(); err != nil {
		_ = r.Close()
		_ = w.Close()
		return "", err
	}
	err1 := c1.Start()
	_ = r.Close()
	_ = w.Close()
	if err1 == nil {
		err1 = c1.Wait()
	}
	err2 := c2.Wait()
	name := filepath.Base(src[0])
	if len(src) > 1 {
		name = filepath.Base(src[1])
	}
	switch {
	case err1 != nil && err2 != nil:
		return strings.TrimSpace(e2.String() + " " + e1.String()), fmt.Errorf("%w (%s: %v)", err2, name, err1)
	case err1 != nil:
		return e1.String(), fmt.Errorf("%s: %w", name, err1)
	case err2 != nil:
		return e2.String(), err2
	}
	return "", nil
}

// pipeWaitDelay: how long pipe waits for the output of a program that
// ended (or was killed) but left a child process holding it.
const pipeWaitDelay = 30 * time.Second

func init() {
	moreOps = append(moreOps, func(h *Helper) {
		h.ops["rbackup.init"] = op{handle(h.rbackupInit), false}
		h.ops["rbackup.key"] = op{handle(h.rbackupKey), false}
		h.ops["rbackup.run"] = op{handle(h.rbackupRun), false}
		h.ops["rbackup.forget"] = op{handle(h.rbackupForget), false}
		h.ops["rbackup.drop"] = op{handle(h.rbackupDrop), false}
		h.ops["rbackup.points"] = op{handle(h.rbackupPoints), false}
		h.ops["rbackup.ls"] = op{handle(h.rbackupLs), false}
		h.ops["rbackup.dbs"] = op{handle(h.rbackupDBs), false}
		h.ops["rbackup.manifest"] = op{handle(h.rbackupManifest), false}
		h.ops["rbackup.restore.files"] = op{handle(h.rbackupRestoreFiles), false}
		h.ops["rbackup.restore.db"] = op{handle(h.rbackupRestoreDB), false}
	})
}

// notLocalBackup are folders (and everything below them) a local backup
// folder may not be: the hosting accounts write there (homes, cages and
// their private tmp below /var/lib/hostzit, the mail spool they reach as
// /.spool, the world-writable temporary folders), or they are not real
// storage. A backup repository there could be read or changed by a
// customer, or vanish with the next restart.
var notLocalBackup = []string{"/home", "/var/lib/hostzit", "/var/spool/hostzit", "/tmp", "/var/tmp", "/dev", "/run", "/proc", "/sys"}

// LocalBackupDirOK checks a cleaned absolute local backup folder (the panel
// checks the same before saving).
func LocalBackupDirOK(p string) bool {
	if p == "/" {
		return false
	}
	for _, n := range notLocalBackup {
		if p == n || strings.HasPrefix(p, n+"/") {
			return false
		}
	}
	// /home2, /homes …: other home folders by name
	return !strings.HasPrefix(p, "/home")
}

// localBackupDirResolvedOK checks the folder again with the links of its
// existing part resolved: /srv/backups may be a link to /home/shop, or
// /mnt/x a link to /var/lib/hostzit. Only root can make such links
// outside the refused folders, so the answer holds until the backup runs.
func (h *Helper) localBackupDirResolvedOK(p string) bool {
	base, err := filepath.EvalSymlinks(h.realPath("/"))
	if err != nil {
		return false
	}
	existing, rest := h.realPath(p), ""
	for {
		if _, err := os.Lstat(existing); err == nil {
			break
		}
		parent := filepath.Dir(existing)
		if parent == existing {
			break
		}
		rest = filepath.Join(filepath.Base(existing), rest)
		existing = parent
	}
	resolved, err := filepath.EvalSymlinks(existing)
	if err != nil {
		return false
	}
	rel, err := filepath.Rel(base, filepath.Join(resolved, rest))
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return false // outside the server's / (a test root)
	}
	return LocalBackupDirOK(path.Clean("/" + filepath.ToSlash(rel)))
}
