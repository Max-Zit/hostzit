package web

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"fmt"
	"net/http"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/max-zit/hostzit/internal/helper"
	"github.com/max-zit/hostzit/internal/store"
)

// Remote backups: every night each
// active account is archived (files, databases, settings) and uploaded to
// an SFTP server or an S3 bucket; the newest N per account are kept. A
// backup is restored by fetching it into the import folder (Import page).

const settingRemoteBackup = "remotebackup"

// RemoteBackup are the settings; secrets are sealed.
type RemoteBackup struct {
	Enabled bool              `json:"enabled"`
	Dest    helper.RemoteDest `json:"dest"`
	// PublicKey is the SFTP key of this server (its private part is sealed
	// in Dest.Key).
	PublicKey string    `json:"public_key"`
	Hour      int       `json:"hour"`
	Keep      int       `json:"keep"` // daily restore points
	KeepWeek  int       `json:"keep_weekly"`
	KeepMonth int       `json:"keep_monthly"`
	LastRun   time.Time `json:"last_run"`
	LastOK    int       `json:"last_ok"`
	LastFail  int       `json:"last_fail"`
	LastError string    `json:"last_error"`
	Running   bool      `json:"running"`
	// Slow: accounts whose restore point hit the time limit in the last
	// round; they go last in the next one (D20)
	Slow []string `json:"slow,omitempty"`
}

func (s *Server) remoteBackup(ctx context.Context) RemoteBackup {
	rb := RemoteBackup{Hour: 2, Keep: 7, KeepWeek: 4, KeepMonth: 3, Dest: helper.RemoteDest{Type: "local", Port: 22, Path: "/var/backups/hostzit"}}
	_ = s.store.GetSetting(ctx, settingRemoteBackup, &rb)
	return rb
}

// openDest is the destination with its secrets readable (for the helper).
func (s *Server) openDest(rb RemoteBackup) (helper.RemoteDest, error) {
	d := rb.Dest
	var err error
	for _, f := range []struct {
		p    *string
		name string
	}{{&d.Password, "remotebackup.password"}, {&d.Key, "remotebackup.key"}, {&d.SecretKey, "remotebackup.secret"}} {
		if *f.p != "" {
			if *f.p, err = s.store.OpenSecret(f.name, *f.p); err != nil {
				return d, err
			}
		}
	}
	return d, nil
}

func init() {
	adminExtra = append(adminExtra, func(s *Server, mux *http.ServeMux, app, write, admin func(string, http.HandlerFunc)) {
		admin("GET /settings/remote-backup", s.handleRemoteBackup)
		admin("POST /settings/remote-backup", s.handleRemoteBackupSave)
		admin("POST /settings/remote-backup/test", s.handleRemoteBackupTest)
		admin("POST /settings/remote-backup/run", s.handleRemoteBackupRun)
		admin("POST /settings/remote-backup/key", s.handleRemoteBackupKey)
		admin("GET /customers/{id}/remote-backups", s.handleRemoteBackupList)
		admin("POST /customers/{id}/remote-backups/fetch", s.handleRemoteBackupFetch)
		admin("POST /customers/{id}/remote-backups/now", s.handleAdminPointNow)
	})
}

type remoteBackupData struct {
	R           RemoteBackup
	HasPassword bool
	HasSecret   bool
	Key         string // the repository key, when asked for
}

func (s *Server) handleRemoteBackup(w http.ResponseWriter, r *http.Request) {
	rb := s.remoteBackup(r.Context())
	d := &remoteBackupData{R: rb, HasPassword: rb.Dest.Password != "", HasSecret: rb.Dest.SecretKey != ""}
	d.R.Dest.Password, d.R.Dest.SecretKey, d.R.Dest.Key = "", "", ""
	p := &Page{Title: "Backups", Nav: "settings", Data: d}
	if rb.Running {
		p.Refresh = 20
	}
	s.render(w, r, http.StatusOK, "remotebackup", p)
}

func (s *Server) handleRemoteBackupSave(w http.ResponseWriter, r *http.Request) {
	rb := s.remoteBackup(r.Context())
	old := rb.Dest
	d := helper.RemoteDest{Type: r.FormValue("type"), Host: strings.TrimSpace(r.FormValue("host")), User: strings.TrimSpace(r.FormValue("user")),
		Endpoint: strings.TrimRight(strings.TrimSpace(r.FormValue("endpoint")), "/"), Region: strings.TrimSpace(r.FormValue("region")),
		Bucket: strings.TrimSpace(r.FormValue("bucket")), AccessKey: strings.TrimSpace(r.FormValue("access_key")),
		Path: strings.Trim(strings.TrimSpace(r.FormValue("path")), "/")}
	d.Port, _ = strconv.Atoi(r.FormValue("port"))
	if d.Port == 0 {
		d.Port = 22
	}
	if d.Type != "sftp" && d.Type != "s3" && d.Type != "local" {
		s.redirectErr(w, r, "/settings/remote-backup", "Choose a folder on this server, SFTP or S3.")
		return
	}
	if d.Type == "local" && !strings.Contains(d.Path, "..") { // ".." is refused below
		// cleaned: "/./home" or "//home" must not pass as another folder
		d.Path = path.Clean("/" + d.Path)
		if !helper.LocalBackupDirOK(d.Path) {
			s.redirectErr(w, r, "/settings/remote-backup", "Choose another folder for the backups (not /, /home, temporary folders or HostZit's own folders).")
			return
		}
	}
	if d.Type == "sftp" {
		if err := helper.ValidSFTPTarget(d.User, d.Host); err != nil {
			s.redirectErr(w, r, "/settings/remote-backup", "Invalid SFTP server or user.")
			return
		}
	}
	if d.Endpoint != "" && !strings.HasPrefix(d.Endpoint, "https://") && !strings.HasPrefix(d.Endpoint, "http://") {
		s.redirectErr(w, r, "/settings/remote-backup", "The address must start with https://")
		return
	}
	if strings.Contains(d.Path, "..") {
		s.redirectErr(w, r, "/settings/remote-backup", "Invalid name.")
		return
	}
	// secrets: a new value replaces the old, empty keeps it
	d.Password, d.SecretKey, d.Key = old.Password, old.SecretKey, old.Key
	if v := r.FormValue("password"); v != "" {
		d.Password = s.store.SealSecret("remotebackup.password", v)
	}
	if v := r.FormValue("secret_key"); v != "" {
		d.SecretKey = s.store.SealSecret("remotebackup.secret", v)
	}
	// a different server: its host key is learned again
	if d.Host == old.Host && d.Port == old.Port {
		d.HostKey = old.HostKey
	}
	if d.Type == "sftp" && d.Key == "" {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			s.serverError(w, r, err)
			return
		}
		blk, err := ssh.MarshalPrivateKey(priv, "hostzit-backup")
		if err != nil {
			s.serverError(w, r, err)
			return
		}
		sp, _ := ssh.NewPublicKey(pub)
		rb.PublicKey = strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sp))) + " hostzit-backup"
		d.Key = s.store.SealSecret("remotebackup.key", string(pem.EncodeToMemory(blk)))
	}
	rb.Dest = d
	rb.Enabled = r.FormValue("enabled") != ""
	rb.Hour = min(max(formInt(r, "hour"), 0), 23)
	rb.Keep = min(max(formInt(r, "keep"), 1), 365)
	rb.KeepWeek = min(max(formInt(r, "keep_weekly"), 0), 104)
	rb.KeepMonth = min(max(formInt(r, "keep_monthly"), 0), 120)
	if err := s.store.SetSetting(r.Context(), settingRemoteBackup, rb); err != nil {
		s.serverError(w, r, err)
		return
	}
	s.audit(r, "settings.remotebackup", "settings", "remote backups %v: %s %s%s/%s, at %d:00, keep %d", rb.Enabled, d.Type, d.Host, d.Endpoint, d.Path, rb.Hour, rb.Keep)
	s.redirect(w, r, "/settings/remote-backup", "Saved.")
}

func (s *Server) handleRemoteBackupTest(w http.ResponseWriter, r *http.Request) {
	rb := s.remoteBackup(r.Context())
	d, err := s.openDest(rb)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	// installs restic when needed and creates the repository
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Minute)
	defer cancel()
	if err := s.call(ctx, actor(r), "rbackup.init", map[string]any{"dest": d}, nil); err != nil {
		s.redirectErr(w, r, "/settings/remote-backup", storeErr(err))
		return
	}
	s.redirect(w, r, "/settings/remote-backup", "The connection works and the backup repository is ready.")
}

func (s *Server) handleRemoteBackupRun(w http.ResponseWriter, r *http.Request) {
	go s.remoteBackupRound(context.WithoutCancel(r.Context()), true)
	s.audit(r, "backup.remote", "server", "backup of all accounts started")
	s.redirect(w, r, "/settings/remote-backup", "The backup was started. It runs in the background; this page shows the result.")
}

// handleRemoteBackupKey shows the repository key: needed to restore the
// backups on another server when this one is lost.
func (s *Server) handleRemoteBackupKey(w http.ResponseWriter, r *http.Request) {
	var res struct {
		Key string `json:"key"`
	}
	if err := s.call(r.Context(), actor(r), "rbackup.key", nil, &res); err != nil {
		s.redirectErr(w, r, "/settings/remote-backup", storeErr(err))
		return
	}
	s.audit(r, "backup.key", "settings", "backup repository key shown")
	rb := s.remoteBackup(r.Context())
	d := &remoteBackupData{R: rb, HasPassword: rb.Dest.Password != "", HasSecret: rb.Dest.SecretKey != "", Key: res.Key}
	d.R.Dest.Password, d.R.Dest.SecretKey, d.R.Dest.Key = "", "", ""
	s.render(w, r, http.StatusOK, "remotebackup", &Page{Title: "Backups", Nav: "settings", Data: d})
}

var remoteBackupMu sync.Mutex

// remoteBackupRound makes a restore point of every active account when it
// is time (or now), then removes the ones beyond the retention.
func (s *Server) remoteBackupRound(ctx context.Context, now bool) {
	if !remoteBackupMu.TryLock() {
		return
	}
	defer remoteBackupMu.Unlock()
	rb := s.remoteBackup(ctx)
	if !now && (!rb.Enabled || s.now().Hour() != rb.Hour || s.now().Sub(rb.LastRun) < 20*time.Hour) {
		return
	}
	dest, err := s.openDest(rb)
	if err != nil {
		return
	}
	// the round's state; only these fields are written back (an
	// administrator may change the settings while the round runs)
	st := roundStatus{Running: true, LastRun: s.now(), Slow: rb.Slow}
	s.saveRoundStatus(ctx, st)
	finish := func() {
		st.Running = false
		s.saveRoundStatus(ctx, st)
		_ = s.store.Audit(ctx, "system", "local", "backup.remote", "server", fmt.Sprintf("backups: %d done, %d failed", st.LastOK, st.LastFail))
		if st.LastFail > 0 {
			s.notify(ctx, "remote-backup", nil, "Backups failed", fmt.Sprintf("%d of %d accounts could not be backed up. Last error: %s", st.LastFail, st.LastOK+st.LastFail, st.LastError))
		}
	}
	if err := s.call(ctx, "system", "rbackup.init", map[string]any{"dest": dest}, nil); err != nil {
		st.LastFail, st.LastError = 1, storeErr(err)
		finish()
		return
	}
	customers, err := s.store.AllCustomers(ctx, store.CustomerFilter{Status: store.StatusActive})
	if err != nil {
		// no list, no backups: a failed round (and a notice), never one
		// that looks good with nothing in it
		st.LastFail, st.LastError = 1, "the list of accounts could not be read: "+storeErr(err)
		finish()
		return
	}
	// D20: accounts that hit the time limit last night go last, each
	// restore point has a limit of its own and the round a budget, so one
	// account with huge or sparse files cannot cost the others their point
	start := s.now()
	var slow, skipped []string
	for _, c := range slowLast(customers, rb.Slow) {
		limit := min(rbAccountLimit, rbRoundBudget-s.now().Sub(start))
		if limit < time.Minute {
			st.LastFail++
			skipped = append(skipped, c.Username)
			_ = s.store.Audit(ctx, "system", "local", "backup.remote", "customer:"+c.Username, "not backed up: the round's time budget was used up")
			continue
		}
		if err := s.backupPointWait(ctx, "system", dest, c, limit); err != nil {
			st.LastFail++
			st.LastError = c.Username + ": " + storeErr(err)
			if strings.Contains(err.Error(), helper.RBTimeLimitMsg) {
				slow = append(slow, c.Username)
			}
			_ = s.store.Audit(ctx, "system", "local", "backup.remote", "customer:"+c.Username, "backup failed: "+storeErr(err))
		} else {
			st.LastOK++
		}
	}
	st.Slow = slow
	if len(skipped) > 0 {
		st.LastError = fmt.Sprintf("the round's time budget of %s was used up; not backed up: %s", fmtHours(rbRoundBudget), strings.Join(skipped, ", "))
	}
	if len(slow) > 0 {
		s.notify(ctx, "remote-backup:slow", nil, "Restore points stopped at the time limit",
			fmt.Sprintf("The restore points of these accounts took longer than %s and were stopped: %s.\n\n"+
				"They go last in the next round. Look for very large or sparse files in these accounts "+
				"(for example a file made with truncate, which restic reads in full).\n", fmtHours(rbAccountLimit), strings.Join(slow, ", ")))
	}
	if err := s.call(ctx, "system", "rbackup.forget", map[string]any{"dest": dest, "daily": rb.Keep, "weekly": rb.KeepWeek, "monthly": rb.KeepMonth}, nil); err != nil {
		st.LastError = "retention: " + storeErr(err)
		st.LastFail++
	}
	finish()
}

// The time limits of the nightly round (D20): one restore point may take
// rbAccountLimit (less when the round's budget has less left), the whole
// round rbRoundBudget; accounts after that wait for the next night.
var (
	rbAccountLimit = 3 * time.Hour
	rbRoundBudget  = 10 * time.Hour
)

// slowLast orders the round: the accounts that hit the time limit in the
// previous round (slow) go last, the others keep their order.
func slowLast(list []*store.Customer, slow []string) []*store.Customer {
	out := make([]*store.Customer, 0, len(list))
	var late []*store.Customer
	for _, c := range list {
		if slices.Contains(slow, c.Username) {
			late = append(late, c)
		} else {
			out = append(out, c)
		}
	}
	return append(out, late...)
}

// fmtHours writes a limit as "3 hours" (or minutes below an hour).
func fmtHours(d time.Duration) string {
	if d < time.Hour {
		return fmt.Sprintf("%d minutes", int(d/time.Minute))
	}
	if d == time.Hour {
		return "1 hour"
	}
	return fmt.Sprintf("%g hours", d.Hours())
}

// roundStatus are the fields of RemoteBackup a round writes.
type roundStatus struct {
	Running          bool
	LastRun          time.Time
	LastOK, LastFail int
	LastError        string
	Slow             []string
}

// saveRoundStatus writes the round's state into the settings as they are
// now: read again, only the status fields changed.
func (s *Server) saveRoundStatus(ctx context.Context, st roundStatus) {
	ctx = context.WithoutCancel(ctx)
	cur := s.remoteBackup(ctx)
	cur.Running, cur.LastRun, cur.LastOK, cur.LastFail, cur.LastError, cur.Slow = st.Running, st.LastRun, st.LastOK, st.LastFail, st.LastError, st.Slow
	_ = s.store.SetSetting(ctx, settingRemoteBackup, cur)
}

type remoteListData struct {
	C         *store.Customer
	Files     []remoteFile
	PointsOn  bool
	Points    []helper.RestorePoint
	PointsErr string
}

type remoteFile struct {
	Key  string    `json:"key"`
	Size int64     `json:"size"`
	Time time.Time `json:"time"`
}

func (s *Server) handleRemoteBackupList(w http.ResponseWriter, r *http.Request) {
	c := s.loadCustomer(w, r)
	if c == nil {
		return
	}
	d := &remoteListData{C: c}
	var perr error
	if d.Points, d.PointsOn, perr = s.restorePoints(r.Context(), c); perr != nil {
		d.PointsErr = storeErr(perr)
	}
	p := &Page{Title: c.Username, Nav: "customers", Crumb: "Customers", CrumbURL: "/customers", Data: d}
	// older archives exist only on SFTP or S3 (a folder on this server keeps
	// restore points only): with "local" the list used to show the error
	// "choose SFTP or S3" on every customer's page (found on h1)
	if rb := s.remoteBackup(r.Context()); rb.Dest.Type == "sftp" || rb.Dest.Type == "s3" {
		dest, err := s.openDest(rb)
		if err == nil {
			err = s.call(r.Context(), actor(r), "backup.remote.list", map[string]any{"dest": dest, "account": c.Username}, &d.Files)
		}
		if err != nil {
			p.Error = storeErr(err)
		}
	}
	for i, j := 0, len(d.Files)-1; i < j; i, j = i+1, j-1 {
		d.Files[i], d.Files[j] = d.Files[j], d.Files[i]
	}
	s.render(w, r, http.StatusOK, "remotelist", p)
}

func (s *Server) handleRemoteBackupFetch(w http.ResponseWriter, r *http.Request) {
	c := s.loadCustomer(w, r)
	if c == nil {
		return
	}
	back := fmt.Sprintf("/customers/%d/remote-backups", c.ID)
	dest, err := s.openDest(s.remoteBackup(r.Context()))
	var res struct {
		File string `json:"file"`
	}
	if err == nil {
		err = s.call(r.Context(), actor(r), "backup.remote.fetch", map[string]any{"dest": dest, "account": c.Username, "key": r.FormValue("key")}, &res)
	}
	if err != nil {
		s.redirectErr(w, r, back, storeErr(err))
		return
	}
	s.audit(r, "backup.remote.fetch", "customer:"+c.Username, "fetched %s into the import folder", r.FormValue("key"))
	s.redirect(w, r, "/import", "The backup was fetched into the import folder; restore it here.")
}

// handleAdminPointNow makes a restore point of one account now.
func (s *Server) handleAdminPointNow(w http.ResponseWriter, r *http.Request) {
	c := s.loadCustomer(w, r)
	if c == nil {
		return
	}
	back := fmt.Sprintf("/customers/%d/remote-backups", c.ID)
	d, ok := s.rbDest(r.Context())
	if !ok {
		s.redirectErr(w, r, back, "The server's backups are switched off.")
		return
	}
	by := actor(r)
	if _, err := s.runJob("backup.point", &c.ID, c.Username, func(ctx context.Context) error {
		return s.backupPoint(ctx, by, d, c)
	}); err != nil {
		s.redirectErr(w, r, back, storeErr(err))
		return
	}
	s.audit(r, "backup.point", "customer:"+c.Username, "restore point requested by an administrator")
	s.redirect(w, r, back, "The restore point is being made; it appears here in a few minutes.")
}
