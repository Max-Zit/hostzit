package web

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/max-zit/hostzit/internal/helper"
	"github.com/max-zit/hostzit/internal/hosting"
	"github.com/max-zit/hostzit/internal/store"
)

// Account backups (customer panel and API) and the cPanel import (admin).

func init() {
	customerExtra = append(customerExtra, func(s *Server, mux *http.ServeMux, c func(string, http.HandlerFunc)) {
		c("GET /backups", s.handleBackups)
		c("POST /backups", s.handleBackupCreate)
		c("POST /backups/delete", s.handleBackupDelete)
	})
	adminExtra = append(adminExtra, func(s *Server, mux *http.ServeMux, app, write, admin func(string, http.HandlerFunc)) {
		admin("GET /import", s.handleImport)
		admin("POST /import", s.handleImportStart)
	})
}

// Manifest describes an account backup (hostzit-manifest.json).
type Manifest struct {
	Product   string                      `json:"product"`
	Version   string                      `json:"version"`
	Customer  map[string]string           `json:"customer"`
	Package   string                      `json:"package"`
	Sites     []hosting.Site              `json:"sites"`
	Zones     map[string][]hosting.Record `json:"zones"`
	Databases []string                    `json:"databases"`
	DBUsers   map[string][]string         `json:"db_users"`
	Cron      []hosting.CronJob           `json:"cron"`
	// since 0.9
	ServerIPv4 string                        `json:"server_ipv4,omitempty"`
	PHPVersion string                        `json:"php_version,omitempty"`
	DBHashes   map[string]string             `json:"db_hashes,omitempty"`
	PHP        map[string]hosting.PHPOptions `json:"php,omitempty"`
	Redis      bool                          `json:"redis,omitempty"`
	Apps       []ManifestApp                 `json:"apps,omitempty"`
	Git        []hosting.GitRepo             `json:"git,omitempty"`
	// only when moving to another server
	PasswordHash string `json:"password_hash,omitempty"`
}

// ManifestApp is an application in a backup.
type ManifestApp struct {
	hosting.App
	Enabled bool `json:"enabled"`
}

// backupAccount makes ~/backups/hostzit-<time>.tar.gz with the files, the
// databases and a manifest of the account's settings.
func (s *Server) backupAccount(ctx context.Context, by string, c *store.Customer) (string, int64, error) {
	name, dbs, manifest := s.backupRequest(ctx, c)
	var res struct {
		File string `json:"file"`
		Size int64  `json:"size"`
	}
	err := s.call(ctx, by, "backup.create", map[string]any{"account": c.Username, "name": name, "dbs": dbs, "manifest": manifest}, &res)
	return res.File, res.Size, err
}

// backupRequest is the archive name, the databases and the manifest of an
// account backup.
func (s *Server) backupRequest(ctx context.Context, c *store.Customer) (name string, dbs []string, manifest string) {
	return s.backupRequestFor(ctx, c, false)
}

// backupRequestFor adds the customer's password hash when the account
// moves to another server.
func (s *Server) backupRequestFor(ctx context.Context, c *store.Customer, transfer bool) (name string, dbs []string, manifest string) {
	man := Manifest{Product: "hostzit", Version: s.Version, Package: c.PackageSlug, Zones: map[string][]hosting.Record{}, DBUsers: map[string][]string{},
		Customer: map[string]string{"id": c.UUID, "username": c.Username, "name": c.DisplayName, "email": c.Email}}
	sites, _ := s.store.Sites(ctx, c.ID)
	for _, x := range sites {
		man.Sites = append(man.Sites, x.Spec(false, 0))
	}
	zones, _ := s.store.Zones(ctx, c.ID)
	for _, z := range zones {
		recs, _ := s.store.Records(ctx, z.ID)
		for _, r := range recs {
			man.Zones[z.Name] = append(man.Zones[z.Name], r.Record)
		}
	}
	dbList, _ := s.store.Databases(ctx, c.ID)
	for _, d := range dbList {
		man.Databases = append(man.Databases, d.Name)
	}
	users, _ := s.store.DBUsers(ctx, c.ID)
	for _, u := range users {
		man.DBUsers[u.Name] = u.Databases
	}
	jobs, _ := s.store.CronJobs(ctx, c.ID)
	for _, j := range jobs {
		man.Cron = append(man.Cron, hosting.CronJob{ID: j.ID, Schedule: j.Schedule, Command: j.Command, Enabled: j.Enabled})
	}
	s.manifestExtras(ctx, c, &man, transfer)
	mb, _ := json.MarshalIndent(man, "", "  ")
	// a random part after the time: two backups in the same second (panel
	// and API, a restore point) never write the same archive; the names
	// still sort by time (remote copies are pruned oldest first by name)
	name = "hostzit-" + s.now().UTC().Format("20060102-150405") + "-" + backupSuffix()
	return name, man.Databases, string(mb)
}

type backupsData struct {
	Files []helper.FileInfo
	// the restore points of the server's backups
	PointsOn  bool
	Points    []helper.RestorePoint
	PointsErr string
}

func (s *Server) handleBackups(w http.ResponseWriter, r *http.Request) {
	c := s.me(w, r)
	if c == nil {
		return
	}
	d := &backupsData{}
	if resp, err := s.worker(r, c, helper.WorkerReq{Op: "list", Path: "backups"}); err == nil {
		for _, f := range resp.Files {
			if !f.Dir {
				d.Files = append(d.Files, f)
			}
		}
	}
	var err error
	if d.Points, d.PointsOn, err = s.restorePoints(r.Context(), c); err != nil {
		d.PointsErr = storeErr(err)
	}
	s.render(w, r, http.StatusOK, "backups", &Page{Title: "Backups", Nav: "backups", Customer: c, Data: d})
}

func (s *Server) handleBackupCreate(w http.ResponseWriter, r *http.Request) {
	c := s.me(w, r)
	if c == nil {
		return
	}
	if _, running := s.backupBusy.Load(c.ID); running {
		s.redirectErr(w, r, "/backups", errBackupRunning.Error())
		return
	}
	if !s.store.NoticeDue(r.Context(), "backupnow:"+c.Username, backupCooldown) {
		s.redirectErr(w, r, "/backups", "A backup was started less than two minutes ago.")
		return
	}
	if _, err := s.startBackup(actor(r), "local", c); err != nil {
		s.redirectErr(w, r, "/backups", storeErr(err))
		return
	}
	s.redirect(w, r, "/backups", "The backup is being made. Reload this page in a minute.")
}

// backupSuffix is the random part of an archive name: 6 hex digits (the
// helper accepts a-z, 0-9 and -).
func backupSuffix() string {
	var b [3]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// backupCooldown: the customer panel starts at most one backup in this time.
const backupCooldown = 2 * time.Minute

//lint:ignore ST1005 a message for the page, translated as written
var errBackupRunning = errors.New("A backup of this account is being made. Wait until it is finished.")

// startBackup starts the job of an account backup unless one runs for the
// account already (panel and API alike): parallel backups would each dump
// every database as root and pack the whole home at the same time.
func (s *Server) startBackup(by, via string, c *store.Customer) (*store.Job, error) {
	if _, running := s.backupBusy.LoadOrStore(c.ID, true); running {
		return nil, errBackupRunning
	}
	j, err := s.runJob("backup.create", &c.ID, c.Username, func(ctx context.Context) error {
		defer s.backupBusy.Delete(c.ID)
		f, size, err := s.backupAccount(ctx, by, c)
		if err == nil {
			_ = s.store.Audit(ctx, by, via, "backup.create", "customer:"+c.Username, fmt.Sprintf("%s (%d bytes)", f, size))
		}
		return err
	})
	if err != nil {
		s.backupBusy.Delete(c.ID)
	}
	return j, err
}

var backupFileRE = regexp.MustCompile(`^[A-Za-z0-9._-]{1,120}$`)

func (s *Server) handleBackupDelete(w http.ResponseWriter, r *http.Request) {
	c := s.me(w, r)
	if c == nil {
		return
	}
	name := r.FormValue("name")
	if !backupFileRE.MatchString(name) {
		s.notFound(w, r)
		return
	}
	if _, err := s.worker(r, c, helper.WorkerReq{Op: "delete", Path: "backups/" + name}); err != nil {
		s.redirectErr(w, r, "/backups", storeErr(err))
		return
	}
	s.audit(r, "backup.delete", "customer:"+c.Username, "%s deleted", name)
	s.redirect(w, r, "/backups", "Deleted.")
}

// ---- cPanel import (admin)

type importData struct {
	Files    []helper.ImportFile
	Packages []*store.Package
	Err      string
}

func (s *Server) handleImport(w http.ResponseWriter, r *http.Request) {
	d := &importData{}
	if err := s.call(r.Context(), actor(r), "import.list", struct{}{}, &d.Files); err != nil {
		d.Err = storeErr(err)
	}
	d.Packages, _ = s.store.Packages(r.Context())
	s.render(w, r, http.StatusOK, "import", &Page{Title: "Import", Nav: "import", Data: d})
}

func (s *Server) handleImportStart(w http.ResponseWriter, r *http.Request) {
	file := r.FormValue("file")
	user := strings.ToLower(strings.TrimSpace(r.FormValue("username")))
	pkg, _ := strconv.ParseInt(r.FormValue("package"), 10, 64)
	by := actor(r)
	// copying and unpacking an archive inside the account needs about twice
	// its size of the package's disk space (the first real import on a 2 GB
	// package failed after the copy, with no clear message); checked before
	// anything is read from the archive
	if !s.importFits(r.Context(), by, file, pkg) {
		s.redirectErr(w, r, "/import", "The package's disk space is too small for this archive: unpacking it needs about twice its size. Choose a bigger package.")
		return
	}
	m, cpUser, err := s.archiveKind(r.Context(), by, file)
	if err != nil {
		s.redirectErr(w, r, "/import", storeErr(err))
		return
	}
	if m != nil && pkg == 0 {
		// the package of a HostZit archive is a hint only (D19)
		s.redirectErr(w, r, "/import", translate(s.lang(r, userFrom(r)), "Choose the package for this archive (it names %q, which is only a hint).", m.Package))
		return
	}
	if user == "" && m != nil {
		user = m.Customer["username"]
	}
	if user == "" {
		user = cpUser
	}
	if user == "" {
		user, _ = hosting.CPanelUser(file)
	}
	if err := hosting.ValidAccount(user); err != nil {
		s.redirectErr(w, r, "/import", err.Error())
		return
	}
	if m != nil {
		j, err := s.runJob("import.hostzit", nil, file+" → "+user, func(ctx context.Context) error {
			rep, c, err := s.importHostZit(ctx, by, file, user, pkg, m, false)
			if err != nil {
				return err
			}
			_ = s.store.Audit(ctx, by, "local", "import.hostzit", "customer:"+c.Username, importSummary(file, c.Username, rep)+s.finishImport(ctx, by, file, rep))
			return rep.result()
		})
		if err != nil {
			s.redirectErr(w, r, "/import", storeErr(err))
			return
		}
		s.audit(r, "import.start", "customer:"+user, "HostZit import of %s started (job %s)", file, j.ID)
		s.redirect(w, r, "/jobs", "The import was started. The result is in the audit log.")
		return
	}
	j, err := s.runJob("import.cpanel", nil, file+" → "+user, func(ctx context.Context) error {
		rep, err := s.importCPanel(ctx, by, file, user, pkg)
		if err != nil {
			return err
		}
		detail := fmt.Sprintf("%s → %s: %d websites, %d DNS zones, %d databases, %d database users, %d cron jobs", file, user, rep.Sites, rep.Zones, rep.DBs, rep.Users, rep.Cron)
		if len(rep.Notes) > 0 {
			detail += ". Notes: " + strings.Join(rep.Notes, "; ")
		}
		_ = s.store.Audit(ctx, by, "local", "import.cpanel", "customer:"+user, detail+s.finishImport(ctx, by, file, rep))
		return rep.result()
	})
	if err != nil {
		s.redirectErr(w, r, "/import", storeErr(err))
		return
	}
	s.audit(r, "import.start", "customer:"+user, "cPanel import of %s started (job %s)", file, j.ID)
	s.redirect(w, r, "/jobs", "The import was started. The result is in the audit log.")
}

func init() {
	apiExtra = append(apiExtra, func(s *Server, need func(scope, pattern string, h http.HandlerFunc)) {
		need("customers:write", "POST /api/v1/customers/{id}/export", s.apiExport)
		need("customers:read", "GET /api/v1/customers/{id}/backups", s.apiBackups)
	})
}

// apiExport makes an account backup in ~/backups (BackupZit or the portal
// fetch it with SFTP or through the agent).
func (s *Server) apiExport(w http.ResponseWriter, r *http.Request) {
	c := s.apiLoad(w, r)
	if c == nil {
		return
	}
	j, err := s.startBackup(apiActor(r), "api", c)
	if errors.Is(err, errBackupRunning) {
		apiError(w, http.StatusConflict, "busy", "a backup of this account is being made")
		return
	}
	if err != nil {
		apiFail(w, err)
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"job_id": j.ID, "status": j.Status})
}

func (s *Server) apiBackups(w http.ResponseWriter, r *http.Request) {
	c := s.apiLoad(w, r)
	if c == nil {
		return
	}
	var resp helper.WorkerResp
	_ = s.call(r.Context(), apiActor(r), "files", map[string]any{"account": c.Username, "req": helper.WorkerReq{Op: "list", Path: "backups"}}, &resp)
	items := []map[string]any{}
	for _, f := range resp.Files {
		if !f.Dir {
			items = append(items, map[string]any{"name": f.Name, "size": f.Size, "time": f.ModTime, "path": "~/backups/" + f.Name})
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

// importFits: the package (0 = the default one) has room for the copy and
// the unpacked contents of the archive; true when the size is unknown.
func (s *Server) importFits(ctx context.Context, by, file string, pkg int64) bool {
	var files []helper.ImportFile
	if err := s.call(ctx, by, "import.list", struct{}{}, &files); err != nil {
		return true
	}
	var size int64 = -1
	for _, f := range files {
		if f.Name == file {
			size = f.Size
		}
	}
	p, err := s.store.PackageByID(ctx, pkg)
	if size < 0 || err != nil || p.Limits.DiskMB <= 0 {
		return true
	}
	return int64(p.Limits.DiskMB)<<20 >= 2*size
}
