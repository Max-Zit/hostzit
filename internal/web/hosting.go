package web

import (
	"context"
	"errors"
	"fmt"
	"html"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/max-zit/hostzit/internal/helper"
	"github.com/max-zit/hostzit/internal/hosting"
	"github.com/max-zit/hostzit/internal/store"
)

const settingHosting = "hosting"

// HostingSettings describe the server as a hosting server.
type HostingSettings struct {
	// Mode is "shared" (many customers) or "dedicated" (one, no limits).
	Mode string `json:"mode"`
	// ServerName is the host name of the server (e.g. host1.example.com).
	ServerName string `json:"server_name"`
	// IPv4 / IPv6 are the addresses websites answer on (default DNS records).
	IPv4 string `json:"ipv4"`
	IPv6 string `json:"ipv6"`
	// Nameservers are the authoritative servers of hosted zones.
	Nameservers []string `json:"nameservers"`
	// Hostmaster is the contact in SOA records (an e-mail address).
	Hostmaster string `json:"hostmaster"`
	DefaultPHP string `json:"default_php"`
	// ACME is "" (off), "letsencrypt", "letsencrypt-staging" or a directory URL.
	ACME      string `json:"acme"`
	ACMEEmail string `json:"acme_email"`
	// GraceDays keep the files of a terminated customer before deletion.
	GraceDays int `json:"grace_days"`
	// PanelURL is the customer panel as customers reach it (SSO links).
	PanelURL string `json:"panel_url"`
	// SPF is the default SPF record of new zones ("" = none).
	SPF string `json:"spf"`
	// Secondaries are other name servers that copy the zones (AXFR + NOTIFY).
	Secondaries []string `json:"secondaries"`
	// Catalog is the catalog zone (RFC 9432) listing every zone of this
	// server; DNS-only servers follow it. Chosen once, then kept.
	Catalog string `json:"catalog,omitempty"`
	// NoHTTP2 switches HTTP/2 off on every website of the server (default on);
	// for a hole in nginx's HTTP/2 until the fix is installed. Sites keep
	// HTTP/1.1 and HTTP/3.
	NoHTTP2 bool `json:"no_http2,omitempty"`
}

func defaultHosting() HostingSettings {
	return HostingSettings{Mode: "shared", DefaultPHP: "8.4", GraceDays: 14, SPF: "v=spf1 a mx ~all"}
}

// Validate checks the settings.
func (h *HostingSettings) Validate() error {
	if h.Mode != "shared" && h.Mode != "dedicated" {
		return errors.New("the mode must be shared or dedicated")
	}
	if h.ServerName != "" {
		n, err := hosting.NormalizeDomain(h.ServerName)
		if err != nil {
			return fmt.Errorf("server name: %w", err)
		}
		h.ServerName = n
	}
	if h.IPv4 != "" {
		a, err := netip.ParseAddr(h.IPv4)
		if err != nil || !a.Is4() {
			return errors.New("the IPv4 address is invalid")
		}
	}
	if h.IPv6 != "" {
		a, err := netip.ParseAddr(h.IPv6)
		if err != nil || !a.Is6() || a.Zone() != "" {
			return errors.New("the IPv6 address is invalid")
		}
	}
	if len(h.Nameservers) > 8 {
		return errors.New("at most 8 name servers")
	}
	for i, n := range h.Nameservers {
		d, err := hosting.NormalizeDomain(n)
		if err != nil {
			return fmt.Errorf("name server: %w", err)
		}
		h.Nameservers[i] = d
	}
	if h.Hostmaster != "" {
		if _, err := store.CleanEmail(h.Hostmaster); err != nil {
			return errors.New("the hostmaster address is invalid")
		}
	}
	if !hosting.ValidPHPVersion(h.DefaultPHP) {
		return errors.New("invalid default PHP version")
	}
	switch {
	case h.ACME == "", h.ACME == "letsencrypt", h.ACME == "letsencrypt-staging":
	case strings.HasPrefix(h.ACME, "https://") && len(h.ACME) < 300 && !strings.ContainsAny(h.ACME, " \r\n\"'<>"):
	default:
		return errors.New("certificates: choose Let's Encrypt or enter an ACME directory address (https://…)")
	}
	if h.ACMEEmail != "" {
		if _, err := store.CleanEmail(h.ACMEEmail); err != nil {
			return errors.New("the certificate contact address is invalid")
		}
	}
	if h.GraceDays < 0 || h.GraceDays > 365 {
		return errors.New("keep files of terminated customers 0–365 days")
	}
	if h.PanelURL != "" && (!strings.HasPrefix(h.PanelURL, "https://") || strings.ContainsAny(h.PanelURL, " \r\n\"'<>") || len(h.PanelURL) > 200) {
		return errors.New("the customer panel address must start with https://")
	}
	h.PanelURL = strings.TrimRight(h.PanelURL, "/")
	if l, err := hosting.CleanNets(h.Secondaries); err != nil {
		return fmt.Errorf("secondary name servers: %w", err)
	} else {
		h.Secondaries = l
	}
	if strings.ContainsAny(h.SPF, "\r\n\"") || len(h.SPF) > 400 || h.SPF != "" && !strings.HasPrefix(h.SPF, "v=spf1") {
		return errors.New("the SPF record must start with v=spf1")
	}
	return nil
}

func (s *Server) hostingSettings(ctx context.Context) HostingSettings {
	h := defaultHosting()
	h.DefaultPHP = "" // stays empty while the settings were never saved
	if err := s.store.GetSetting(ctx, settingHosting, &h); err == nil && h.DefaultPHP != "" && h.Validate() == nil {
		return h
	}
	h = defaultHosting()
	// not saved yet: the newest PHP of this server (Debian 12 has 8.2, 13 has 8.4)
	if in, err := s.serverInfo(ctx); err == nil && len(in.PHPVersions) > 0 {
		h.DefaultPHP = in.PHPVersions[len(in.PHPVersions)-1]
	}
	return h
}

// lockCustomer serialises system changes of one account.
func (s *Server) lockCustomer(id int64) func() {
	m, _ := s.applyMu.LoadOrStore(id, &sync.Mutex{})
	mu := m.(*sync.Mutex)
	mu.Lock()
	return mu.Unlock
}

// lockStatus serialises the status changes of one account with its
// deletion after the grace period. It is not lockCustomer: the deletion
// takes that one itself, part by part.
func (s *Server) lockStatus(id int64) func() {
	m, _ := s.statusMu.LoadOrStore(id, &sync.Mutex{})
	mu := m.(*sync.Mutex)
	mu.Lock()
	return mu.Unlock
}

// errDeletionRunning: a status change while the customer is being deleted.
//
//lint:ignore ST1005 a message for the page, translated as written
var errDeletionRunning = errors.New("A deletion of this customer is running; try again when it is done.")

// lockStatusForChange is lockStatus for a status change: a status change
// holds the lock only for one update, so it waits for another one, but a
// deletion holds it for as long as the account takes to delete (hours for
// a large one), and then the change is refused at once with
// errDeletionRunning instead of hanging the page or the job.
func (s *Server) lockStatusForChange(ctx context.Context, id int64) (func(), error) {
	m, _ := s.statusMu.LoadOrStore(id, &sync.Mutex{})
	mu := m.(*sync.Mutex)
	for {
		if mu.TryLock() {
			return mu.Unlock, nil
		}
		if _, ok := s.deleting.Load(id); ok {
			return nil, errDeletionRunning
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(20 * time.Millisecond):
		}
	}
}

// markDeleting marks a customer as being deleted (under lockStatus) until
// the returned function is called.
func (s *Server) markDeleting(id int64) func() {
	s.deleting.Store(id, true)
	return func() { s.deleting.Delete(id) }
}

// lockLimits serialises the package-limit checks of one account with the
// insert that follows them, so parallel requests cannot pass the same
// count. It is not lockCustomer: the system changes after the insert take
// that one themselves, and a long website apply must not hold up a count.
func (s *Server) lockLimits(id int64) func() {
	m, _ := s.limitMu.LoadOrStore(id, &sync.Mutex{})
	mu := m.(*sync.Mutex)
	mu.Lock()
	return mu.Unlock
}

func (s *Server) call(ctx context.Context, by, op string, args, result any) error {
	if s.help == nil {
		return errors.New("no helper")
	}
	return s.help.CallAs(ctx, by, "", op, args, result)
}

// accountFor builds the helper's view of a customer.
func (s *Server) accountFor(ctx context.Context, c *store.Customer) (hosting.Account, *store.Package, error) {
	p, err := s.store.PackageByID(ctx, c.PackageID)
	if err != nil {
		return hosting.Account{}, nil, err
	}
	hs := s.hostingSettings(ctx)
	def := c.PHPVersion
	if def == "" {
		def = hs.DefaultPHP
	}
	versions := []string{def}
	sites, err := s.store.Sites(ctx, c.ID)
	if err != nil {
		return hosting.Account{}, nil, err
	}
	for _, x := range sites {
		if !slices.Contains(versions, x.PHPVersion) {
			versions = append(versions, x.PHPVersion)
		}
	}
	slices.Sort(versions)
	lim := p.Limits
	if hs.Mode == "dedicated" {
		lim = hosting.DedicatedLimits()
	}
	return hosting.Account{Name: c.Username, Number: c.Number, Suspended: c.Status != store.StatusActive, Limits: lim, PHPVersions: versions,
		PHP: s.phpOptionsFor(ctx, c, versions, lim), Redis: lim.RedisMB > 0 && s.redisOn(ctx, c), Apps: s.appSpecs(ctx, c, lim.Apps), Sendmail: s.sendmailFor(ctx, c)}, p, nil
}

// applyCustomer brings the system account in line with the database.
func (s *Server) applyCustomer(ctx context.Context, by string, c *store.Customer) error {
	defer s.lockCustomer(c.ID)()
	return s.applyCustomerLocked(ctx, by, c)
}

// applyPackageChange applies a customer's (new) package: the account, then
// every website (the upload size is in each site's configuration). The
// customer is read again under its lock, so a change made after the caller
// read it (a suspension, another package) is never undone with an older
// copy; nothing is applied when the customer is gone, terminated or no
// longer on package pkg (applied false). err is a failed account apply;
// websites that failed are listed in siteErrs, the others are applied.
func (s *Server) applyPackageChange(ctx context.Context, by string, id, pkg int64) (c *store.Customer, applied bool, siteErrs []error, err error) {
	unlock := s.lockCustomer(id)
	c, err = s.store.CustomerByID(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		unlock()
		return nil, false, nil, nil
	}
	if err != nil {
		unlock()
		return nil, false, nil, err
	}
	if c.Status == store.StatusTerminated || c.PackageID != pkg {
		unlock()
		return c, false, nil, nil
	}
	err = s.applyCustomerLocked(ctx, by, c)
	unlock()
	if err != nil {
		return c, true, nil, err
	}
	sites, err := s.store.Sites(ctx, c.ID)
	if err != nil {
		return c, true, nil, err
	}
	for _, x := range sites {
		if err := s.applySite(ctx, by, x, false); err != nil {
			siteErrs = append(siteErrs, fmt.Errorf("%s: %w", x.Domain, err))
		}
	}
	return c, true, siteErrs, nil
}

// applyCustomerLocked is applyCustomer for a caller that holds lockCustomer.
func (s *Server) applyCustomerLocked(ctx context.Context, by string, c *store.Customer) error {
	a, _, err := s.accountFor(ctx, c)
	if err != nil {
		return err
	}
	var res struct {
		Warnings []string `json:"warnings"`
	}
	err = s.call(ctx, by, "account.apply", a, &res)
	if len(res.Warnings) > 0 {
		// e.g. a home folder the account replaced with a file: the rest
		// was applied
		s.log.Warn("account applied with warnings", "account", c.Username, "warnings", strings.Join(res.Warnings, "; "))
	}
	_ = s.store.MarkCustomerApplied(ctx, c.ID, err)
	if err == nil {
		s.syncMailAccount(ctx, by, c)
		s.background(ctx, func(bg context.Context) {
			s.syncWebUIDs(bg, c)
			// a new customer (or one made in EmailZit since): find its EmailZit
			if _, ok := s.linkFor(bg, c); !ok && len(s.emailzitLinks(bg)) > 0 && s.askedRecently(c.UUID) {
				if _, ok := s.resolveCustomer(bg, c); ok {
					s.customerMailChanged(bg, c)
				}
			}
		})
	}
	return err
}

// applySite writes a site's web server configuration under the account's
// lock: a background rewrite (country rules, HTTP/2 switch) that read the
// site before this save must not write its older copy after it.
func (s *Server) applySite(ctx context.Context, by string, x *store.Site, firstPage bool) error {
	defer s.lockCustomer(x.CustomerID)()
	return s.applySiteLocked(ctx, by, x, firstPage)
}

// applySiteLocked is applySite for a caller that holds lockCustomer.
func (s *Server) applySiteLocked(ctx context.Context, by string, x *store.Site, firstPage bool) error {
	c, err := s.store.CustomerByID(ctx, x.CustomerID)
	if err != nil {
		return err
	}
	_, p, err := s.accountFor(ctx, c)
	if err != nil {
		return err
	}
	spec := x.Spec(c.Status != store.StatusActive, p.Limits.UploadMB)
	spec.NoHTTP2 = s.hostingSettings(ctx).NoHTTP2
	args := map[string]any{"site": spec}
	if firstPage {
		args["index"] = welcomePage(x.Domain)
	}
	err = s.call(ctx, by, "site.apply", args, nil)
	_ = s.store.MarkSiteApplied(ctx, x.ID, err)
	if err == nil {
		// a new name or alias may send website mail
		s.syncMailAccount(ctx, by, c)
	}
	return err
}

func welcomePage(domain string) string {
	d := html.EscapeString(domain)
	return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>` + d + `</title>
<style>body{font-family:system-ui,sans-serif;background:#f8fafc;color:#0f172a;display:grid;place-items:center;min-height:100vh;margin:0}main{text-align:center;padding:2rem}h1{font-size:1.6rem}p{color:#475569}</style></head>
<body><main><h1>` + d + `</h1><p>This website is ready. Upload your files or install WordPress in the control panel.</p></main></body></html>
`
}

// defaultRecords are the first records of a new zone.
func (s *Server) defaultRecords(ctx context.Context) []hosting.Record {
	hs := s.hostingSettings(ctx)
	var r []hosting.Record
	if hs.IPv4 != "" {
		r = append(r, hosting.Record{Name: "@", Type: "A", Content: hs.IPv4}, hosting.Record{Name: "www", Type: "A", Content: hs.IPv4})
	}
	if hs.IPv6 != "" {
		r = append(r, hosting.Record{Name: "@", Type: "AAAA", Content: hs.IPv6}, hosting.Record{Name: "www", Type: "AAAA", Content: hs.IPv6})
	}
	r = append(r, hosting.Record{Name: "@", Type: "CAA", Content: `0 issue "letsencrypt.org"`})
	if hs.SPF != "" {
		r = append(r, hosting.Record{Name: "@", Type: "TXT", Content: hs.SPF})
	}
	return r
}

// applyZone publishes a zone on the DNS server.
func (s *Server) applyZone(ctx context.Context, by string, z *store.Zone) error {
	hs := s.hostingSettings(ctx)
	if len(hs.Nameservers) == 0 {
		err := errors.New("no name servers are set (Settings → Hosting)")
		_ = s.store.MarkZoneApplied(ctx, z.ID, err)
		return err
	}
	recs, err := s.store.Records(ctx, z.ID)
	if err != nil {
		return err
	}
	list := make([]hosting.Record, 0, len(recs))
	seen := map[string]bool{}
	for _, r := range recs {
		// the DNS server refuses the whole change for a record given twice
		if k := r.Name + " " + r.Type + " " + r.Content; !seen[k] {
			seen[k] = true
			list = append(list, r.Record)
		}
	}
	hm := ""
	if hs.Hostmaster != "" {
		hm = strings.Replace(hs.Hostmaster, "@", ".", 1)
	}
	err = s.call(ctx, by, "dns.apply", map[string]any{"zone": z.Name, "nameservers": hs.Nameservers, "records": list, "hostmaster": hm}, nil)
	_ = s.store.MarkZoneApplied(ctx, z.ID, err)
	return err
}

// NewAccount is a customer with an optional first website.
type NewAccount struct {
	store.NewCustomer
	Domain string
	// DNS creates a zone for the domain on this server.
	DNS bool
}

// createAccount creates a customer, its system account and the first site.
func (s *Server) createAccount(ctx context.Context, by string, n NewAccount) (*store.Customer, error) {
	hs := s.hostingSettings(ctx)
	if hs.Mode == "dedicated" {
		counts, err := s.store.CustomerCounts(ctx)
		if err != nil {
			return nil, err
		}
		if counts[store.StatusActive]+counts[store.StatusSuspended] > 0 {
			return nil, errors.New("this is a dedicated server: it has one customer account")
		}
	}
	var domain string
	if strings.TrimSpace(n.Domain) != "" {
		d, err := hosting.NormalizeDomain(n.Domain)
		if err != nil {
			return nil, err
		}
		domain = d
		if _, err := s.store.SiteForName(ctx, d); err == nil {
			return nil, fmt.Errorf("%s is already used on this server", d)
		}
		// again when the job runs (D7): a zone or website of another account
		// may have appeared since the request was checked
		if err := s.nameTaken(ctx, 0, d); err != nil {
			return nil, fmt.Errorf("%s: %w", d, err)
		}
	}
	c, err := s.store.CreateCustomer(ctx, n.NewCustomer)
	if err != nil {
		return nil, err
	}
	if err := s.applyCustomer(ctx, by, c); err != nil {
		return c, fmt.Errorf("the account was saved but the system account could not be set up: %w", err)
	}
	if domain != "" {
		if _, err := s.addSite(ctx, by, c, domain, n.DNS); err != nil {
			return c, err
		}
	}
	return s.store.CustomerByID(ctx, c.ID)
}

// addSite creates a site (and its DNS zone when asked) for a customer,
// checking the package limits.
func (s *Server) addSite(ctx context.Context, by string, c *store.Customer, domain string, dns bool) (*store.Site, error) {
	p, err := s.store.PackageByID(ctx, c.PackageID)
	if err != nil {
		return nil, err
	}
	hs := s.hostingSettings(ctx)
	php := c.PHPVersion
	if php == "" {
		php = hs.DefaultPHP
	}
	x := &store.Site{CustomerID: c.ID, Account: c.Username, Domain: domain, DocRoot: hosting.DefaultDocRoot(domain), PHPVersion: php, WWW: !strings.HasPrefix(domain, "www."),
		Canonical: "bare", ForceHTTPS: true, CacheMinutes: 60, UploadMB: p.Limits.UploadMB, AutoTLS: true}
	if !x.WWW {
		x.Canonical = ""
	}
	// count and insert under the account's limit lock: two requests at
	// once must not both take the last free place
	if err := func() error {
		defer s.lockLimits(c.ID)()
		sites, _, _, err := s.store.CountFor(ctx, c.ID)
		if err != nil {
			return err
		}
		if hs.Mode != "dedicated" && sites >= p.MaxSites {
			return fmt.Errorf("the package allows %d websites", p.MaxSites)
		}
		return s.store.SaveSite(ctx, x)
	}(); err != nil {
		return nil, err
	}
	if err := s.applySite(ctx, by, x, true); err != nil {
		return x, fmt.Errorf("the website was saved but the web server could not be set up: %w", err)
	}
	if dns {
		z, err := s.createZoneWithin(ctx, c, p, domain)
		if err != nil {
			return x, err
		}
		if z != nil {
			if err := s.applyZone(ctx, by, z); err != nil {
				return x, fmt.Errorf("the DNS zone was saved but could not be published: %w", err)
			}
			s.syncMailAccount(ctx, by, c) // the DKIM record goes into the new zone
		}
	}
	s.kickCerts()
	return x, nil
}

// createZoneWithin makes the DNS zone of a new website when no zone of
// that name exists and the package has room for it (nil, nil otherwise);
// counted and inserted under the limit lock.
func (s *Server) createZoneWithin(ctx context.Context, c *store.Customer, p *store.Package, domain string) (*store.Zone, error) {
	defer s.lockLimits(c.ID)()
	if _, err := s.store.ZoneFor(ctx, domain); !errors.Is(err, store.ErrNotFound) {
		return nil, nil
	}
	_, _, zones, err := s.store.CountFor(ctx, c.ID)
	if err != nil {
		return nil, err
	}
	if s.hostingSettings(ctx).Mode != "dedicated" && zones >= p.MaxZones {
		return nil, nil
	}
	return s.store.CreateZone(ctx, c.ID, domain, s.defaultRecords(ctx))
}

// setStatus suspends, unsuspends or terminates a customer and applies it.
func (s *Server) setStatus(ctx context.Context, by string, c *store.Customer, status, reason string) error {
	var del *time.Time
	if status == store.StatusTerminated {
		t := s.now().AddDate(0, 0, s.hostingSettings(ctx).GraceDays)
		del = &t
	}
	unlock, err := s.lockStatusForChange(ctx, c.ID)
	if err != nil {
		return err
	}
	err = s.store.SetCustomerStatus(ctx, c.ID, status, reason, del)
	unlock()
	if err != nil {
		return err
	}
	c, err = s.store.CustomerByID(ctx, c.ID)
	if err != nil {
		return err
	}
	// a failed account apply does not stop the rest: the websites (the
	// suspended page) and the timers still follow the new status, and every
	// error is reported together
	var errs []error
	if err := s.applyCustomer(ctx, by, c); err != nil {
		errs = append(errs, fmt.Errorf("account: %w", err))
	}
	sites, err := s.store.Sites(ctx, c.ID)
	if err != nil {
		errs = append(errs, err)
	}
	for _, x := range sites {
		if err := s.applySite(ctx, by, x, false); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", x.Domain, err))
		}
	}
	// cron jobs run only for active accounts (applyCron disables them
	// otherwise): a suspended or moved account stops its timers, an
	// unsuspended one gets them back
	if jobs, _ := s.store.CronJobs(ctx, c.ID); len(jobs) > 0 {
		if err := s.applyCron(ctx, by, c); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// deleteAccount removes everything of a customer.
func (s *Server) deleteAccount(ctx context.Context, by string, c *store.Customer) error {
	sites, err := s.store.Sites(ctx, c.ID)
	if err != nil {
		return err
	}
	// under the account's lock, so a background rewrite does not bring a
	// site's configuration back (not the whole function: syncWebUIDs below
	// may apply the customer, which takes the lock itself)
	if err := func() error {
		defer s.lockCustomer(c.ID)()
		for _, x := range sites {
			if err := s.call(ctx, by, "site.delete", map[string]any{"account": c.Username, "id": x.ID}, nil); err != nil {
				return err
			}
		}
		return nil
	}(); err != nil {
		return err
	}
	zones, err := s.store.Zones(ctx, c.ID)
	if err != nil {
		return err
	}
	for _, z := range zones {
		if err := s.call(ctx, by, "dns.delete", map[string]any{"zone": z.Name}, nil); err != nil {
			s.log.Warn("zone not removed from the DNS server; tried again every hour", "zone", z.Name, "err", err)
			s.queueZoneDelete(ctx, z.Name)
		}
	}
	dbs, err := s.store.Databases(ctx, c.ID)
	if err != nil {
		return err
	}
	for _, d := range dbs {
		if err := s.call(ctx, by, "db.drop", map[string]any{"account": c.Username, "name": d.Name}, nil); err != nil {
			return err
		}
	}
	users, err := s.store.DBUsers(ctx, c.ID)
	if err != nil {
		return err
	}
	for _, u := range users {
		if err := s.call(ctx, by, "db.user.drop", map[string]any{"account": c.Username, "user": u.Name}, nil); err != nil {
			return err
		}
	}
	if err := s.call(ctx, by, "account.delete", map[string]any{"name": c.Username, "number": c.Number}, nil); err != nil {
		return err
	}
	c.Status = store.StatusTerminated
	s.syncWebUIDs(ctx, c)
	if err := s.store.DeleteCustomer(ctx, c.ID); err != nil {
		return err
	}
	s.forgetCustomers(ctx, func(uuid string) bool { return uuid != c.UUID })
	// its restore points go too: a new customer with the same name must
	// never see them (in the background: removing them can take long)
	s.dropRestorePoints(by, c)
	return nil
}

// runJob runs work in the background and records it as a job.
func (s *Server) runJob(kind string, customerID *int64, detail string, fn func(ctx context.Context) error) (*store.Job, error) {
	return s.runJobFor(kind, customerID, detail, helper.OpTimeout(kind), fn)
}

// runJobFor is runJob with its own time limit (a job over many customers).
func (s *Server) runJobFor(kind string, customerID *int64, detail string, limit time.Duration, fn func(ctx context.Context) error) (*store.Job, error) {
	j, err := s.store.CreateJob(context.Background(), kind, customerID, detail)
	if err != nil {
		return nil, err
	}
	s.jobs.Add(1)
	go func() {
		defer s.jobs.Done()
		timeout := limit
		if s.jobTimeout > 0 {
			timeout = s.jobTimeout
		}
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		_ = s.store.StartJob(ctx, j.ID)
		err := fn(ctx)
		if err != nil && errors.Is(ctx.Err(), context.DeadlineExceeded) {
			err = fmt.Errorf("the job took longer than %s and was stopped: %w", shortDur(timeout), err)
		}
		if err != nil {
			s.log.Warn("job failed", "kind", kind, "id", j.ID, "err", err)
		}
		// recorded even when the job ran out of time: with the job's own
		// (expired) context the result was never written and the job showed
		// "running" until the next restart (found on h1, malware scan)
		fctx, fcancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
		_ = s.store.FinishJob(fctx, j.ID, err)
		fcancel()
	}()
	return j, nil
}

// Run does the periodic work: usage samples, certificates, deletion of
// terminated customers after their grace period.
func (s *Server) Run(ctx context.Context) {
	_ = s.store.FailStaleJobs(ctx)
	usage := time.NewTicker(10 * time.Minute)
	hourly := time.NewTicker(time.Hour)
	defer usage.Stop()
	defer hourly.Stop()
	go s.runCerts(ctx)
	go func() {
		// the firewall table and the mail relay live in files of the helper; load them
		time.Sleep(2 * time.Second)
		_ = s.applyFirewall(ctx, "system")
		_ = s.applyRelay(ctx, "system")
		// the mailer judges senders by the accounts' domains: send them first
		s.syncAllMail(ctx)
		_ = s.applyBrute(ctx, "system")
		_ = s.applyGeo(ctx, "system")
		// zones the DNS server refused before (e.g. records repaired by an update)
		if zones, err := s.store.Zones(ctx, 0); err == nil {
			for _, z := range zones {
				if !z.Applied {
					_ = s.applyZone(ctx, "system", z)
				}
			}
		}
		// after an update that changed generated files: every account and site once
		s.upgradeConfigs(ctx)
	}()
	time.AfterFunc(time.Minute, func() { s.collectUsage(ctx) })
	time.AfterFunc(2*time.Minute, func() { _, _ = s.refreshMailCheck(ctx) })
	time.AfterFunc(updateStartDelay, func() { s.autoCheckRelease(ctx) })
	for {
		select {
		case <-ctx.Done():
			return
		case <-usage.C:
			s.collectUsage(ctx)
			// in its own goroutine: a slow mail server must not hold up
			// this loop; a round still running is not started twice
			if s.noticesRunning.CompareAndSwap(false, true) {
				go func() {
					defer s.noticesRunning.Store(false)
					s.checkNotices(ctx)
				}()
			}
			go s.syncAllMail(ctx)
			go s.mailFailureNotices(ctx)
			go s.checkEmailZitLinks(ctx) // a broken link shows within ten minutes
			go s.autoCheckRelease(ctx)   // due every six hours since the last check
		case <-hourly.C:
			go s.remoteBackupRound(ctx, false)
			go func() { _, _ = s.refreshMailCheck(ctx) }()
			go func() {
				// which EmailZit each customer is on
				s.resolveAllCustomers(ctx)
				s.syncLocalEmailZit(ctx)
			}()
			go s.checkServer(ctx)
			go s.leftoverRound(ctx) // left-over DNS zones, old import archives
			_ = s.store.PurgeSessions(ctx)
			_ = s.store.PruneConnectCodes(ctx)
			_ = s.store.PruneUsage(ctx)
			_ = s.store.PruneEvents(ctx)
			s.purgeTerminated(ctx)
			if s.now().Hour() == 4 {
				go s.geoMonthly(ctx)
			}
			if s.now().Hour() == 3 {
				go s.autoUpdateWP(ctx)
				go s.nightlyScans(ctx)
				if _, err := s.consoleBackupNow(ctx); err != nil && err.Error() != "no passphrase set" {
					s.log.Warn("nightly panel backup failed", "err", err)
					s.notify(ctx, "panel-backup", nil, "The panel backup failed", "The nightly backup of the HostZit panel failed: "+err.Error()+"\n")
				}
			}
		}
	}
}

func (s *Server) purgeTerminated(ctx context.Context) {
	ids, err := s.store.DueForDeletion(ctx)
	if err != nil {
		return
	}
	for _, id := range ids {
		s.purgeOne(ctx, id)
	}
}

// purgeOne deletes one terminated customer whose grace period ended. The
// list was read before: the customer is read again under its locks right
// before the deletion, and one reactivated (or given a later date)
// meanwhile stays; a status change waits until the deletion is done.
func (s *Server) purgeOne(ctx context.Context, id int64) {
	defer s.lockStatus(id)()
	unlock := s.lockCustomer(id)
	c, err := s.store.CustomerByID(ctx, id)
	unlock()
	if err != nil || c.Status != store.StatusTerminated || c.DeleteAfter == nil || !c.DeleteAfter.Before(s.now()) {
		return
	}
	defer s.markDeleting(id)()
	if err := s.deleteAccount(ctx, "system", c); err != nil {
		s.log.Warn("deleting a terminated customer failed", "customer", c.Username, "err", err)
		return
	}
	_ = s.store.Audit(ctx, "system", "local", "customer.delete", "customer:"+c.Username, "deleted after the grace period")
}

// helperUsage is the helper's answer to account.usage.
type helperUsage struct {
	DiskKB   int64 `json:"disk_kb"`
	Inodes   int64 `json:"inodes"`
	MemoryB  int64 `json:"memory_b"`
	CPUUsec  int64 `json:"cpu_usec"`
	Tasks    int64 `json:"tasks"`
	IOReadB  int64 `json:"io_read_b"`
	IOWriteB int64 `json:"io_write_b"`
	OOM      int64 `json:"mem_oom"`
	Throttle int64 `json:"throttled_usec"`
}

func (s *Server) collectUsage(ctx context.Context) {
	list, err := s.store.AllCustomers(ctx, store.CustomerFilter{})
	if err != nil {
		return
	}
	now := s.now().Truncate(time.Minute)
	for _, c := range list {
		if c.Status == store.StatusTerminated || !c.Applied {
			continue
		}
		var u helperUsage
		if err := s.call(ctx, "system", "account.usage", map[string]string{"account": c.Username}, &u); err != nil {
			continue
		}
		var sizes map[string]int64
		var dbb int64
		if err := s.call(ctx, "system", "db.usage", map[string]string{"account": c.Username}, &sizes); err == nil {
			_ = s.store.SetDatabaseSizes(ctx, c.ID, sizes)
			for _, b := range sizes {
				dbb += b
			}
		}
		_ = s.store.AddUsage(ctx, c.ID, store.UsageSample{At: now, DiskKB: u.DiskKB, Inodes: u.Inodes, DBB: dbb, MemoryB: u.MemoryB, CPUUsec: u.CPUUsec, IOB: u.IOReadB + u.IOWriteB, Tasks: int(u.Tasks), ThrottledUsec: u.Throttle, OOM: u.OOM})
	}
}

// catalogName names the catalog zone of this server: unique per server so
// one DNS-only server can follow several HostZit servers.
func catalogName(h HostingSettings) string {
	base := h.ServerName
	if base == "" {
		base = "hostzit-" + strings.NewReplacer(".", "-", ":", "-").Replace(h.IPv4)
	}
	return strings.TrimSuffix(base, ".") + ".catalog.invalid"
}

// shortDur writes 6h5m instead of 6h5m0s and 6h instead of 6h0m0s; below a
// minute the duration stays as it is.
func shortDur(d time.Duration) string {
	if d < time.Minute {
		return d.String()
	}
	s := strings.TrimSuffix(d.Round(time.Minute).String(), "0s")
	if strings.HasSuffix(s, "h0m") {
		s = strings.TrimSuffix(s, "0m")
	}
	return s
}

// errSiteRowKept: the helper removed the website, the database row stayed.
var errSiteRowKept = errors.New("the website was removed from the server but not from the panel's database")

// deleteSite removes a website from the server and the database under the
// account's lock, so a background rewrite that read it just before cannot
// write its configuration back.
func (s *Server) deleteSite(ctx context.Context, by string, x *store.Site, args map[string]any) error {
	defer s.lockCustomer(x.CustomerID)()
	if err := s.call(ctx, by, "site.delete", args, nil); err != nil {
		return err
	}
	if err := s.store.DeleteSite(ctx, x.ID); err != nil {
		return fmt.Errorf("%w: %w", errSiteRowKept, err)
	}
	return nil
}

// folderUsedBy names another website of the same account whose document
// root lies inside the folder of x (sites/<domain>), or "" when there is
// none. Deleting that folder would take the other website's files too.
func (s *Server) folderUsedBy(ctx context.Context, x *store.Site) (string, error) {
	sites, err := s.store.Sites(ctx, x.CustomerID)
	if err != nil {
		return "", err
	}
	dir := hosting.SiteDir(x.Domain)
	for _, o := range sites {
		if o.ID != x.ID && (o.DocRoot == dir || strings.HasPrefix(o.DocRoot, dir+"/")) {
			return o.Domain, nil
		}
	}
	return "", nil
}

// siteErrList joins website errors for a message (at most 5, each short).
func siteErrList(errs []error) string {
	var l []string
	for i, e := range errs {
		if i == 5 {
			l = append(l, fmt.Sprintf("… (%d more)", len(errs)-5))
			break
		}
		m := e.Error()
		if len(m) > 160 {
			m = m[:160] + "…"
		}
		l = append(l, m)
	}
	return strings.Join(l, "; ")
}
