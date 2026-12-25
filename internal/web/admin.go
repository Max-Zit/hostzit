package web

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/max-zit/hostzit/internal/auth"
	"github.com/max-zit/hostzit/internal/helper"
	"github.com/max-zit/hostzit/internal/hosting"
	"github.com/max-zit/hostzit/internal/netacl"
	"github.com/max-zit/hostzit/internal/store"
)

// ---- overview

type adminOverview struct {
	Counts   map[string]int
	Packages int
	Sites    int
	Zones    int
	Info     *helper.Info
	InfoErr  string
	Hosting  HostingSettings
	Problems []string
	// OrphanZones: zones on the DNS server HostZit does not know (leftovers.go)
	OrphanZones []string
	Jobs        []*store.Job
}

func (s *Server) serverInfo(ctx context.Context) (*helper.Info, error) {
	var in helper.Info
	c, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	if err := s.call(c, "system", "system.info", struct{}{}, &in); err != nil {
		return nil, err
	}
	if len(in.PHPFull) > 0 {
		phpFull.Store(in.PHPFull)
	}
	return &in, nil
}

// phpFull keeps the full PHP versions ("8.4" → "8.4.16") of the last
// server check for the pages (template function phpfull).
var phpFull atomic.Value

func init() {
	funcs["phpfull"] = func(v string) string {
		if m, ok := phpFull.Load().(map[string]string); ok && m[v] != "" {
			return m[v]
		}
		return v
	}
}

func (s *Server) handleAdminOverview(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	d := &adminOverview{Hosting: s.hostingSettings(ctx)}
	var err error
	if d.Counts, err = s.store.CustomerCounts(ctx); err != nil {
		s.serverError(w, r, err)
		return
	}
	pk, _ := s.store.Packages(ctx)
	d.Packages = len(pk)
	sites, _ := s.store.Sites(ctx, 0)
	d.Sites = len(sites)
	zones, _ := s.store.Zones(ctx, 0)
	d.Zones = len(zones)
	if d.Info, err = s.serverInfo(ctx); err != nil {
		d.InfoErr = storeErr(err)
	}
	if d.Hosting.ServerName == "" || len(d.Hosting.Nameservers) == 0 || d.Hosting.IPv4 == "" {
		d.Problems = append(d.Problems, "Set the server name, its IP address and the name servers (Settings → Hosting).")
	}
	if d.Packages == 0 {
		d.Problems = append(d.Problems, "Create a package before the first customer.")
	}
	if d.Info != nil && !d.Info.Quota {
		d.Problems = append(d.Problems, "Disk quotas are not active: disk limits of packages are not enforced.")
	}
	if d.Hosting.ACME == "" {
		d.Problems = append(d.Problems, "Automatic certificates are off (Settings → Hosting).")
	}
	// website mail HostZit sends itself needs port 25 and reverse DNS
	d.Problems = append(d.Problems, s.mailProblems(ctx)...)
	d.OrphanZones = s.orphanZones(ctx)
	for _, x := range sites {
		if x.ApplyError != "" {
			d.Problems = append(d.Problems, "Website "+x.Domain+": "+x.ApplyError)
		}
	}
	d.Jobs, _ = s.store.Jobs(ctx, 5)
	s.render(w, r, http.StatusOK, "overview", &Page{Title: "Overview", Nav: "overview", Data: d})
}

// ---- customers

type customersData struct {
	List   []*store.Customer
	Q      string
	Status string
	// After: the page starts after this customer id; Next: the id the
	// next page starts after (0 = this is the last page)
	After, Next int64
}

// customersPage: customers per page of the list.
const customersPage = 500

func (s *Server) handleCustomers(w http.ResponseWriter, r *http.Request) {
	d := &customersData{Q: strings.TrimSpace(r.FormValue("q")), Status: r.FormValue("status")}
	if len(d.Q) > 100 {
		d.Q = d.Q[:100]
	}
	var err error
	d.After, _ = strconv.ParseInt(r.FormValue("after"), 10, 64)
	if d.List, err = s.store.Customers(r.Context(), store.CustomerFilter{Query: d.Q, Status: d.Status, AfterID: max(d.After, 0), Limit: customersPage + 1}); err != nil {
		s.serverError(w, r, err)
		return
	}
	if len(d.List) > customersPage {
		d.List = d.List[:customersPage]
		d.Next = d.List[customersPage-1].ID
	}
	s.render(w, r, http.StatusOK, "customers", &Page{Title: "Customers", Nav: "customers", Data: d})
}

type customerFormData struct {
	Packages  []*store.Package
	PHP       []string
	F         map[string]string
	Dedicated bool
}

func (s *Server) phpVersions(ctx context.Context) []string {
	if in, err := s.serverInfo(ctx); err == nil && len(in.PHPVersions) > 0 {
		return in.PHPVersions
	}
	return []string{s.hostingSettings(ctx).DefaultPHP}
}

func (s *Server) showCustomerForm(w http.ResponseWriter, r *http.Request, status int, f map[string]string, errMsg string) {
	pk, err := s.store.Packages(r.Context())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if f == nil {
		f = map[string]string{"dns": "on"}
	}
	p := &Page{Title: "New customer", Nav: "customers", Crumb: "Customers", CrumbURL: "/customers",
		Data: &customerFormData{Packages: pk, PHP: s.phpVersions(r.Context()), F: f, Dedicated: s.hostingSettings(r.Context()).Mode == "dedicated"}}
	if errMsg != "" {
		p.Error = translate(s.lang(r, userFrom(r)), errMsg)
	}
	s.render(w, r, status, "customerform", p)
}

func (s *Server) handleCustomerForm(w http.ResponseWriter, r *http.Request) {
	s.showCustomerForm(w, r, http.StatusOK, nil, "")
}

func formMap(r *http.Request, keys ...string) map[string]string {
	m := map[string]string{}
	for _, k := range keys {
		m[k] = strings.TrimSpace(r.FormValue(k))
	}
	return m
}

func (s *Server) handleCustomerCreate(w http.ResponseWriter, r *http.Request) {
	f := formMap(r, "username", "display_name", "email", "package", "domain", "php", "dns", "external_id")
	pkg, _ := strconv.ParseInt(f["package"], 10, 64)
	pw := r.FormValue("password")
	generated := false
	if pw == "" {
		pw, generated = auth.RandomToken(12)+"-Hz", true
	}
	n := NewAccount{NewCustomer: store.NewCustomer{Username: strings.ToLower(f["username"]), DisplayName: f["display_name"], Email: f["email"], PackageID: pkg,
		Password: pw, PHPVersion: f["php"], ExternalID: f["external_id"]}, Domain: f["domain"], DNS: f["dns"] != ""}
	c, err := s.createAccount(r.Context(), actor(r), n)
	if err != nil && c == nil {
		s.showCustomerForm(w, r, http.StatusBadRequest, f, storeErr(err))
		return
	}
	s.audit(r, "customer.create", "customer:"+c.Username, "package %s, domain %q", c.Package, n.Domain)
	msg := "Customer created."
	if generated {
		msg = translate(s.lang(r, userFrom(r)), "Customer created. The first password is %s — give it to the customer; it must be changed at the first sign-in.", pw)
		_ = s.store.SetPassword(r.Context(), c.UserID, pw, true, "")
	}
	if err != nil {
		s.redirectErr(w, r, "/customers/"+strconv.FormatInt(c.ID, 10), storeErr(err))
		return
	}
	s.redirect(w, r, "/customers/"+strconv.FormatInt(c.ID, 10), msg)
}

type customerData struct {
	C        *store.Customer
	Packages []*store.Package
	History  usageHistory
	Sites    []*store.Site
	Zones    []*store.Zone
	DBs      []*store.Database
	Usage    *store.UsageSample
	Package  *store.Package
	User     *store.User
	PHP      []string
	// EmailZit: the EmailZit the customer's mail is on ("" for none)
	EmailZit string
}

func (s *Server) loadCustomer(w http.ResponseWriter, r *http.Request) *store.Customer {
	id, ok := pathID(r, "id")
	if !ok {
		s.notFound(w, r)
		return nil
	}
	c, err := s.store.CustomerByID(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		s.notFound(w, r)
		return nil
	}
	if err != nil {
		s.serverError(w, r, err)
		return nil
	}
	return c
}

func (s *Server) handleCustomer(w http.ResponseWriter, r *http.Request) {
	c := s.loadCustomer(w, r)
	if c == nil {
		return
	}
	ctx := r.Context()
	d := &customerData{C: c, PHP: s.phpVersions(ctx)}
	var err error
	if d.Packages, err = s.store.Packages(ctx); err != nil {
		s.serverError(w, r, err)
		return
	}
	d.Sites, _ = s.store.Sites(ctx, c.ID)
	d.Zones, _ = s.store.Zones(ctx, c.ID)
	d.DBs, _ = s.store.Databases(ctx, c.ID)
	d.Usage, _ = s.store.LastUsage(ctx, c.ID)
	d.Package, _ = s.store.PackageByID(ctx, c.PackageID)
	d.History = s.history(r, c, d.Package, "/customers/"+strconv.FormatInt(c.ID, 10))
	d.User, _ = s.store.UserByID(ctx, c.UserID)
	d.EmailZit = s.customerEmailZit(ctx, c.UUID)
	s.render(w, r, http.StatusOK, "customer", &Page{Title: c.Username, Nav: "customers", Crumb: "Customers", CrumbURL: "/customers", Data: d})
}

func (s *Server) handleCustomerUpdate(w http.ResponseWriter, r *http.Request) {
	c := s.loadCustomer(w, r)
	if c == nil {
		return
	}
	back := "/customers/" + strconv.FormatInt(c.ID, 10)
	pkg, _ := strconv.ParseInt(r.FormValue("package"), 10, 64)
	old, oldPkg := c.Package, c.PackageID
	c.DisplayName, c.Email, c.PackageID = strings.TrimSpace(r.FormValue("display_name")), r.FormValue("email"), pkg
	if v := r.FormValue("php"); v == "" || hosting.ValidPHPVersion(v) {
		c.PHPVersion = v
	}
	if err := s.store.UpdateCustomer(r.Context(), c); err != nil {
		s.redirectErr(w, r, back, storeErr(err))
		return
	}
	c, _ = s.store.CustomerByID(r.Context(), c.ID)
	if c.PackageID != oldPkg {
		// the account and every website (the upload size of each site),
		// with the customer read again under its lock; the change is saved
		// and audited also when some websites could not be set up again
		fresh, _, siteErrs, err := s.applyPackageChange(r.Context(), actor(r), c.ID, c.PackageID)
		if fresh != nil {
			c = fresh
		}
		s.audit(r, "customer.update", "customer:"+c.Username, "package %s → %s", old, c.Package)
		if err != nil {
			s.redirectErr(w, r, back, storeErr(err))
			return
		}
		if len(siteErrs) > 0 {
			s.redirectErr(w, r, back, translate(s.lang(r, userFrom(r)), "Saved, but these websites could not be set up again (they keep their old settings until the next save): %s", siteErrList(siteErrs)))
			return
		}
		s.redirect(w, r, back, "Saved.")
		return
	}
	err := s.applyCustomer(r.Context(), actor(r), c)
	s.audit(r, "customer.update", "customer:"+c.Username, "package %s → %s", old, c.Package)
	if err != nil {
		s.redirectErr(w, r, back, storeErr(err))
		return
	}
	s.redirect(w, r, back, "Saved.")
}

func (s *Server) handleCustomerStatus(w http.ResponseWriter, r *http.Request) {
	c := s.loadCustomer(w, r)
	if c == nil {
		return
	}
	back := "/customers/" + strconv.FormatInt(c.ID, 10)
	st := r.FormValue("status")
	if st != store.StatusActive && st != store.StatusSuspended && st != store.StatusTerminated {
		s.redirectErr(w, r, back, "Unknown status.")
		return
	}
	reason := strings.TrimSpace(r.FormValue("reason"))
	if st == store.StatusSuspended && reason == "" {
		reason = "admin"
	}
	if st == store.StatusTerminated && s.fourEyes(r.Context()) {
		s.askApproval(w, r, back, "customer.terminate", "customer:"+c.Username, "Terminate the customer "+c.Username, map[string]string{"customer": strconv.FormatInt(c.ID, 10), "reason": reason})
		return
	}
	err := s.setStatus(r.Context(), actor(r), c, st, reason)
	s.audit(r, "customer.status", "customer:"+c.Username, "%s → %s (%s)", c.Status, st, reason)
	if err != nil {
		s.redirectErr(w, r, back, storeErr(err))
		return
	}
	s.redirect(w, r, back, "Saved.")
}

func (s *Server) handleCustomerReapply(w http.ResponseWriter, r *http.Request) {
	c := s.loadCustomer(w, r)
	if c == nil {
		return
	}
	back := "/customers/" + strconv.FormatInt(c.ID, 10)
	err := s.applyCustomer(r.Context(), actor(r), c)
	if err == nil {
		sites, _ := s.store.Sites(r.Context(), c.ID)
		for _, x := range sites {
			if e := s.applySite(r.Context(), actor(r), x, false); e != nil {
				err = e
			}
		}
		zones, _ := s.store.Zones(r.Context(), c.ID)
		for _, z := range zones {
			if e := s.applyZone(r.Context(), actor(r), z); e != nil {
				err = e
			}
		}
	}
	s.audit(r, "customer.apply", "customer:"+c.Username, "system configuration written again")
	if err != nil {
		s.redirectErr(w, r, back, storeErr(err))
		return
	}
	s.redirect(w, r, back, "The account was set up again.")
}

func (s *Server) handleCustomerPassword(w http.ResponseWriter, r *http.Request) {
	c := s.loadCustomer(w, r)
	if c == nil {
		return
	}
	back := "/customers/" + strconv.FormatInt(c.ID, 10)
	pw := r.FormValue("password")
	if err := s.store.SetPassword(r.Context(), c.UserID, pw, r.FormValue("must_change") != "", ""); err != nil {
		s.redirectErr(w, r, back, storeErr(err))
		return
	}
	s.audit(r, "customer.password", "customer:"+c.Username, "panel password set by an administrator")
	s.redirect(w, r, back, "Password set.")
}

func (s *Server) handleCustomerReset2FA(w http.ResponseWriter, r *http.Request) {
	c := s.loadCustomer(w, r)
	if c == nil {
		return
	}
	if err := s.store.ResetTwoFactor(r.Context(), c.UserID); err != nil {
		s.serverError(w, r, err)
		return
	}
	s.audit(r, "customer.reset-2fa", "customer:"+c.Username, "two-factor sign-in removed")
	s.redirect(w, r, "/customers/"+strconv.FormatInt(c.ID, 10), "Two-factor sign-in removed.")
}

// panelURL is where customers reach their panel.
func (s *Server) panelURL(ctx context.Context, r *http.Request) string {
	// development: the admin panel over plain HTTP links to the customer one
	if r.TLS == nil && s.DevPanelHTTP != "" {
		return "http://" + s.DevPanelHTTP
	}
	if u := s.hostingSettings(ctx).PanelURL; u != "" {
		return u
	}
	return s.panelURLOf(r)
}

// panelURLOf is the customer panel on the host the request came to.
func (s *Server) panelURLOf(r *http.Request) string {
	host := r.Host
	if h, _, err := splitHostPort(host); err == nil {
		host = h
	}
	_, port, _ := splitListen(s.RunningPanel)
	if port == 0 {
		port = 8443
	}
	scheme := "https"
	if r.TLS == nil {
		scheme = "http"
	}
	return scheme + "://" + joinHostPort(host, port)
}

// handleCustomerLoginAs opens the customer's panel for the administrator
// (one-time link; the customer panel shows a banner and audits both names).
func (s *Server) handleCustomerLoginAs(w http.ResponseWriter, r *http.Request) {
	c := s.loadCustomer(w, r)
	if c == nil {
		return
	}
	tok, _, err := s.store.CreateActingSSOLink(r.Context(), c.UserID, userFrom(r).ID, "admin:"+userFrom(r).Username)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.audit(r, "customer.login-as", "customer:"+c.Username, "administrator opened the customer panel")
	dst := s.panelURL(r.Context(), r) + "/sso/" + tok
	if next := r.FormValue("next"); strings.HasPrefix(next, "/backups") {
		dst += "?next=" + url.QueryEscape(next)
	}
	http.Redirect(w, r, dst, http.StatusSeeOther)
}

func (s *Server) handleCustomerDelete(w http.ResponseWriter, r *http.Request) {
	c := s.loadCustomer(w, r)
	if c == nil {
		return
	}
	if r.FormValue("confirm") != c.Username {
		s.redirectErr(w, r, "/customers/"+strconv.FormatInt(c.ID, 10), "Type the account name to confirm.")
		return
	}
	if s.fourEyes(r.Context()) {
		s.askApproval(w, r, "/customers/"+strconv.FormatInt(c.ID, 10), "customer.delete", "customer:"+c.Username, customerDeleteSummary(c),
			map[string]string{"customer": strconv.FormatInt(c.ID, 10)})
		return
	}
	// in the background with its own context: a large account takes long,
	// and a closed browser tab must not stop the deletion half-way
	if _, err := s.startCustomerDelete(actor(r), clientIP(r), c, nil); err != nil {
		s.redirectErr(w, r, "/customers/"+strconv.FormatInt(c.ID, 10), storeErr(err))
		return
	}
	s.redirect(w, r, "/customers", "The deletion was started. The result is in the job list and the audit log.")
}

// customerDeleteSummary is the approval text of a customer's deletion: it
// names the account and what goes with it.
func customerDeleteSummary(c *store.Customer) string {
	name := c.Username
	if c.DisplayName != "" && c.DisplayName != c.Username {
		name += " (" + c.DisplayName + ")"
	}
	return "Delete the customer " + name + " with all websites, files, databases and DNS zones"
}

// startCustomerDelete deletes a customer as a background job (the long
// time limit of customer.delete); done (if set) gets the result (an
// approval records it). The job holds the account's status lock, so two
// deletions of the same customer (and a status change or the purge after
// the grace period) run one after the other: the second finds the
// customer gone. The audit entry and done get their own context: a job
// that ran out of time must still record what happened.
func (s *Server) startCustomerDelete(by, ip string, c *store.Customer, done func(context.Context, error)) (*store.Job, error) {
	return s.runJob("customer.delete", &c.ID, c.Username, func(ctx context.Context) error {
		err := func() error {
			defer s.lockStatus(c.ID)()
			defer s.markDeleting(c.ID)()
			cur, err := s.store.CustomerByID(ctx, c.ID)
			if errors.Is(err, store.ErrNotFound) {
				return errors.New("the customer was already deleted")
			}
			if err != nil {
				return err
			}
			return s.deleteAccount(ctx, by, cur)
		}()
		rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
		defer cancel()
		if err == nil {
			_ = s.store.Audit(rctx, by, ip, "customer.delete", "customer:"+c.Username, "account and all its files deleted")
		}
		if done != nil {
			done(rctx, err)
		}
		return err
	})
}

// ---- packages

func (s *Server) handlePackages(w http.ResponseWriter, r *http.Request) {
	list, err := s.store.Packages(r.Context())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.render(w, r, http.StatusOK, "packages", &Page{Title: "Packages", Nav: "packages", Data: list})
}

type packageFormData struct {
	P    *store.Package
	PHP  []string
	Over []overUse // customers above a lowered limit (asks for a confirmation)
}

func defaultPackage() *store.Package {
	return &store.Package{MaxSites: 5, MaxDBs: 5, MaxZones: 5, Limits: hosting.Limits{DiskMB: 10240, Inodes: 200000, CPUPercent: 100, MemoryMB: 1024, IOWeight: 100, RedisMB: 128, Apps: 2,
		Processes: 100, PHPWorkers: 8, PHPMemoryMB: 256, UploadMB: 64, MailPerHour: 200}}
}

func (s *Server) handlePackageForm(w http.ResponseWriter, r *http.Request) {
	if badOptionalID(r, "id") {
		s.notFound(w, r)
		return
	}
	p := defaultPackage()
	title := "New package"
	if id, ok := pathID(r, "id"); ok {
		var err error
		if p, err = s.store.PackageByID(r.Context(), id); err != nil {
			s.notFound(w, r)
			return
		}
		title = p.Name
	}
	s.render(w, r, http.StatusOK, "package", &Page{Title: title, Nav: "packages", Crumb: "Packages", CrumbURL: "/packages", Data: &packageFormData{P: p, PHP: s.phpVersions(r.Context())}})
}

func (s *Server) handlePackageSave(w http.ResponseWriter, r *http.Request) {
	if badOptionalID(r, "id") {
		s.notFound(w, r)
		return
	}
	p := &store.Package{Slug: r.FormValue("slug"), Name: r.FormValue("name"), MaxSites: formInt(r, "max_sites"), MaxDBs: formInt(r, "max_dbs"), MaxZones: formInt(r, "max_zones"),
		Limits: hosting.Limits{DiskMB: formInt(r, "disk_mb"), Inodes: formInt(r, "inodes"), CPUPercent: formInt(r, "cpu_percent"), MemoryMB: formInt(r, "memory_mb"),
			IOWeight: formInt(r, "io_weight"), IOMBps: formInt(r, "io_mbps"), RedisMB: formInt(r, "redis_mb"), Apps: formInt(r, "apps"), Processes: formInt(r, "processes"), PHPWorkers: formInt(r, "php_workers"), PHPMemoryMB: formInt(r, "php_memory_mb"),
			UploadMB: formInt(r, "upload_mb"), AllowExec: r.FormValue("allow_exec") != "", SSH: r.FormValue("ssh") != "", MailPerHour: formInt(r, "mail_per_hour"), TwoFactor: r.FormValue("two_factor") != ""}}
	if id, ok := pathID(r, "id"); ok {
		p.ID = id
	}
	formPage := func() *Page {
		title := p.Name
		if p.ID == 0 {
			title = "New package"
		}
		return &Page{Title: title, Nav: "packages", Crumb: "Packages", CrumbURL: "/packages", Data: &packageFormData{P: p, PHP: s.phpVersions(r.Context())}}
	}
	// a lower limit than customers on the package already use: the
	// administrator sees who is above it and confirms first (a disk limit
	// below the use stops the account's websites from writing at once)
	// (not on a dedicated server: its account gets no package limits)
	if p.ID != 0 && r.FormValue("confirm_over") == "" && s.hostingSettings(r.Context()).Mode != "dedicated" {
		if old, err := s.store.PackageByID(r.Context(), p.ID); err == nil {
			if over := s.overNewLimits(r.Context(), s.lang(r, userFrom(r)), old, p); len(over) > 0 {
				pg := formPage()
				pg.Data.(*packageFormData).Over = over
				s.render(w, r, http.StatusConflict, "package", pg)
				return
			}
		}
	}
	if err := s.store.SavePackage(r.Context(), p); err != nil {
		pg := formPage()
		pg.Error = translate(s.lang(r, userFrom(r)), storeErr(err))
		s.render(w, r, http.StatusBadRequest, "package", pg)
		return
	}
	s.audit(r, "package.save", "package:"+p.Slug, "disk %d MB, CPU %d %%, memory %d MB, %d sites", p.Limits.DiskMB, p.Limits.CPUPercent, p.Limits.MemoryMB, p.MaxSites)
	// customers on the package get the new limits: the account, then its
	// websites (the upload size is in each site's web server configuration),
	// one customer after the other in one job; each is read again first,
	// so one suspended or moved to another package meanwhile is skipped
	// (applying the copy read here would undo that)
	if p.ID != 0 {
		list, err := s.store.AllCustomers(r.Context(), store.CustomerFilter{})
		if err != nil {
			s.log.Warn("customers of the package not read; limits not applied", "package", p.Slug, "err", err)
		}
		var ids []int64
		for _, c := range list {
			if c.PackageID == p.ID && c.Status != store.StatusTerminated {
				ids = append(ids, c.ID)
			}
		}
		if len(ids) > 0 {
			by, pkg := actor(r), p.ID
			timeout := max(helper.OpTimeout("package.apply"), time.Duration(len(ids))*5*time.Minute)
			if _, err := s.runJobFor("package.apply", nil, p.Slug, timeout, func(ctx context.Context) error {
				var errs []error
				for _, id := range ids {
					c, _, siteErrs, err := s.applyPackageChange(ctx, by, id, pkg)
					if err != nil {
						errs = append(errs, fmt.Errorf("customer %d: %w", id, err))
					}
					for _, e := range siteErrs {
						errs = append(errs, fmt.Errorf("%s: %w", c.Username, e))
					}
					if ctx.Err() != nil {
						break
					}
				}
				return errors.Join(errs...)
			}); err != nil {
				s.log.Warn("limits not applied", "package", p.Slug, "err", err)
			}
		}
	}
	s.redirect(w, r, "/packages", "Saved.")
}

// overUse is a customer above a lowered package limit.
type overUse struct {
	Username string
	What     []string // translated, e.g. "disk space 1200 MB (new limit 1000 MB)"
}

// overNewLimits lists the customers on package old whose current use is
// above a limit that p lowers (disk space from the last usage sample,
// websites, databases, DNS zones). Limits that stay or rise are not
// checked: a customer already above them is no news.
func (s *Server) overNewLimits(ctx context.Context, lang string, old, p *store.Package) []overUse {
	lower := func(o, n int) bool { return n < o }
	list, err := s.store.AllCustomers(ctx, store.CustomerFilter{})
	if err != nil {
		return nil
	}
	var out []overUse
	for _, c := range list {
		if c.PackageID != p.ID || c.Status == store.StatusTerminated {
			continue
		}
		u := overUse{Username: c.Username}
		if n := p.Limits.DiskMB; n > 0 && (old.Limits.DiskMB == 0 || lower(old.Limits.DiskMB, n)) && c.DiskKB/1024 > int64(n) {
			u.What = append(u.What, translate(lang, "disk space %d MB (new limit %d MB)", c.DiskKB/1024, n))
		}
		if sites, dbs, zones, err := s.store.CountFor(ctx, c.ID); err == nil {
			if lower(old.MaxSites, p.MaxSites) && sites > p.MaxSites {
				u.What = append(u.What, translate(lang, "%d websites (new limit %d)", sites, p.MaxSites))
			}
			if lower(old.MaxDBs, p.MaxDBs) && dbs > p.MaxDBs {
				u.What = append(u.What, translate(lang, "%d databases (new limit %d)", dbs, p.MaxDBs))
			}
			if lower(old.MaxZones, p.MaxZones) && zones > p.MaxZones {
				u.What = append(u.What, translate(lang, "%d DNS zones (new limit %d)", zones, p.MaxZones))
			}
		}
		if len(u.What) > 0 {
			out = append(out, u)
		}
	}
	return out
}

func (s *Server) handlePackageDelete(w http.ResponseWriter, r *http.Request) {
	id, _ := pathID(r, "id")
	if s.fourEyes(r.Context()) {
		summary := "Delete the package " + strconv.FormatInt(id, 10)
		if p, err := s.store.PackageByID(r.Context(), id); err == nil {
			summary = "Delete the package " + p.Name + " (" + p.Slug + ")"
		}
		s.askApproval(w, r, "/packages", "package.delete", "package:"+strconv.FormatInt(id, 10), summary, map[string]string{"package": strconv.FormatInt(id, 10)})
		return
	}
	if err := s.store.DeletePackage(r.Context(), id); err != nil {
		s.redirectErr(w, r, "/packages", storeErr(err))
		return
	}
	s.audit(r, "package.delete", "package:"+strconv.FormatInt(id, 10), "deleted")
	s.redirect(w, r, "/packages", "Deleted.")
}

// ---- lists over all customers

func (s *Server) handleAllSites(w http.ResponseWriter, r *http.Request) {
	list, err := s.store.Sites(r.Context(), 0)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.render(w, r, http.StatusOK, "allsites", &Page{Title: "Websites", Nav: "sites", Data: list})
}

func (s *Server) handleAllZones(w http.ResponseWriter, r *http.Request) {
	list, err := s.store.Zones(r.Context(), 0)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.render(w, r, http.StatusOK, "allzones", &Page{Title: "DNS zones", Nav: "dns", Data: list})
}

func (s *Server) handleJobs(w http.ResponseWriter, r *http.Request) {
	list, err := s.store.Jobs(r.Context(), 200)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.render(w, r, http.StatusOK, "jobs", &Page{Title: "Jobs", Nav: "jobs", Data: list})
}

// ---- server

type serverData struct {
	Info *helper.Info
	Err  string
}

func (s *Server) handleServer(w http.ResponseWriter, r *http.Request) {
	d := &serverData{}
	var err error
	if d.Info, err = s.serverInfo(r.Context()); err != nil {
		d.Err = storeErr(err)
	}
	s.render(w, r, http.StatusOK, "server", &Page{Title: "Server", Nav: "server", Data: d})
}

func (s *Server) handleService(w http.ResponseWriter, r *http.Request) {
	name, act := r.FormValue("name"), r.FormValue("action")
	if err := s.call(r.Context(), actor(r), "service", map[string]string{"name": name, "action": act}, nil); err != nil {
		s.redirectErr(w, r, "/server", storeErr(err))
		return
	}
	s.audit(r, "service."+act, "service:"+name, "")
	s.redirect(w, r, "/server", "Done.")
}

// ---- settings

type hostingSettingsData struct {
	H   HostingSettings
	NS  string
	PHP []string
	// Secondaries is the state of each secondary name server.
	Secondaries []secondaryState
	// PanelCert is the certificate of the panels from the CA.
	PanelCert  PanelCertState
	PanelNames []string
}

func (s *Server) showHostingSettings(w http.ResponseWriter, r *http.Request, status int, h HostingSettings, errMsg string) {
	d := &hostingSettingsData{H: h, NS: strings.Join(h.Nameservers, "\n"), PHP: s.phpVersions(r.Context())}
	_ = s.store.GetSetting(r.Context(), settingPanelCert, &d.PanelCert)
	d.PanelNames = panelNames(h)
	if status == http.StatusOK && len(h.Secondaries) > 0 {
		d.Secondaries = s.secondaryStates(r.Context(), h)
	}
	p := &Page{Title: "Hosting", Nav: "settings", Data: d}
	if errMsg != "" {
		p.Error = translate(s.lang(r, userFrom(r)), errMsg)
	}
	s.render(w, r, status, "hosting", p)
}

func (s *Server) handleHostingSettings(w http.ResponseWriter, r *http.Request) {
	s.showHostingSettings(w, r, http.StatusOK, s.hostingSettings(r.Context()), "")
}

func (s *Server) handleHostingSettingsSave(w http.ResponseWriter, r *http.Request) {
	h := HostingSettings{Mode: r.FormValue("mode"), ServerName: strings.TrimSpace(r.FormValue("server_name")), IPv4: strings.TrimSpace(r.FormValue("ipv4")),
		IPv6: strings.TrimSpace(r.FormValue("ipv6")), Nameservers: netacl.Split(r.FormValue("nameservers")), Hostmaster: strings.TrimSpace(r.FormValue("hostmaster")),
		DefaultPHP: r.FormValue("default_php"), ACME: strings.TrimSpace(r.FormValue("acme")), ACMEEmail: strings.TrimSpace(r.FormValue("acme_email")),
		GraceDays: formInt(r, "grace_days"), PanelURL: strings.TrimSpace(r.FormValue("panel_url")), SPF: strings.TrimSpace(r.FormValue("spf")),
		Secondaries: netacl.Split(r.FormValue("secondaries")), NoHTTP2: r.FormValue("http2") != "on"}
	if h.ACME == "custom" {
		h.ACME = strings.TrimSpace(r.FormValue("acme_url"))
	}
	if err := h.Validate(); err != nil {
		s.showHostingSettings(w, r, http.StatusBadRequest, h, err.Error())
		return
	}
	old := s.hostingSettings(r.Context())
	h.Catalog = old.Catalog // fixed once chosen: DNS-only servers consume it by name
	if h.Catalog == "" && len(h.Secondaries) > 0 {
		h.Catalog = catalogName(h)
	}
	if !slices.Contains(s.phpVersions(r.Context()), h.DefaultPHP) {
		s.showHostingSettings(w, r, http.StatusBadRequest, h, "This PHP version is not installed.")
		return
	}
	if err := s.store.SetSetting(r.Context(), settingHosting, h); err != nil {
		s.serverError(w, r, err)
		return
	}
	s.cspForget()
	s.audit(r, "settings.hosting", "settings", "mode %s, server %s, %s, name servers %s, certificates %q", h.Mode, h.ServerName, h.IPv4, strings.Join(h.Nameservers, " "), h.ACME)
	if old.NoHTTP2 != h.NoHTTP2 {
		s.audit(r, "settings.http2", "settings", "HTTP/2 on the websites: %s", map[bool]string{false: "on", true: "off"}[h.NoHTTP2])
		by := actor(r)
		s.background(r.Context(), func(bg context.Context) { _ = s.reapplyTLSSites(bg, by) })
	}
	if err := s.call(r.Context(), actor(r), "dns.secondaries", map[string]any{"ips": h.Secondaries, "catalog": h.Catalog}, nil); err != nil {
		s.redirectErr(w, r, "/settings/hosting", storeErr(err))
		return
	}
	// zones that could not be published (no name servers yet) go out now
	if zones, err := s.store.Zones(r.Context(), 0); err == nil {
		for _, z := range zones {
			if !z.Applied {
				_ = s.applyZone(r.Context(), actor(r), z)
			}
		}
	}
	s.kickCerts()
	s.redirect(w, r, "/settings/hosting", "Saved.")
}

func (s *Server) handleNetwork(w http.ResponseWriter, r *http.Request) {
	n, err := s.Network(r.Context())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.showNetwork(w, r, http.StatusOK, n, "")
}

type networkData struct {
	N         NetworkSettings
	AdminText string
	PanelText string
	Restart   bool
	ClientIP  string
}

func (s *Server) showNetwork(w http.ResponseWriter, r *http.Request, status int, n NetworkSettings, errMsg string) {
	d := &networkData{N: n, AdminText: strings.Join(n.AdminAllowed, "\n"), PanelText: strings.Join(n.PanelAllowed, "\n"), ClientIP: clientIP(r)}
	d.Restart = !s.ListenOverride && s.RunningAdmin != "" && (n.AdminListen != s.RunningAdmin || n.PanelListen != s.RunningPanel)
	p := &Page{Title: "Network and access", Nav: "settings", Data: d}
	if errMsg != "" {
		p.Error = translate(s.lang(r, userFrom(r)), errMsg)
	}
	s.render(w, r, status, "network", p)
}

func (s *Server) handleNetworkSave(w http.ResponseWriter, r *http.Request) {
	n := NetworkSettings{AdminListen: strings.TrimSpace(r.FormValue("admin_listen")), AdminAllowed: netacl.Split(r.FormValue("admin_allowed")),
		PanelListen: strings.TrimSpace(r.FormValue("panel_listen")), PanelAllowed: netacl.Split(r.FormValue("panel_allowed"))}
	if err := n.Validate(); err != nil {
		s.showNetwork(w, r, http.StatusBadRequest, n, err.Error())
		return
	}
	ad, _ := netacl.Parse(n.AdminAllowed)
	if !netacl.NewManagement(ad).AllowsAddr(r.RemoteAddr) {
		s.showNetwork(w, r, http.StatusBadRequest, n, "Your own address would not be allowed any more. Add it to the list.")
		return
	}
	if err := s.SaveNetwork(r.Context(), n); err != nil {
		s.serverError(w, r, err)
		return
	}
	s.audit(r, "settings.network", "settings", "admin %s (%s), customers %s (%s)", n.AdminListen, strings.Join(n.AdminAllowed, ", "), n.PanelListen, strings.Join(n.PanelAllowed, ", "))
	msg := "Saved."
	if !s.ListenOverride && (n.AdminListen != s.RunningAdmin || n.PanelListen != s.RunningPanel) {
		msg = "Saved. Restart the HostZit service to use the new ports."
	}
	s.redirect(w, r, "/settings/network", msg)
}
