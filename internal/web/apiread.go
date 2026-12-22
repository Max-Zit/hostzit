package web

import (
	"context"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/max-zit/hostzit/internal/hosting"
	"github.com/max-zit/hostzit/internal/store"
)

// Reading calls for monitoring (FullZit): the websites of a customer, the
// certificates of the server and the summary in /server/status. They show
// only what the panel has stored: no call into the websites, no release
// check over the network, and no disk paths.

func init() {
	apiExtra = append(apiExtra, func(s *Server, need func(scope, pattern string, h http.HandlerFunc)) {
		need("customers:read", "GET /api/v1/customers/{id}/sites", s.apiSites)
		need("customers:read", "GET /api/v1/certificates", s.apiCertificates)
	})
}

// apiCert is the certificate of a website.
type apiCert struct {
	// Status is "" (none yet), "ok", "pending", "failed" or "uploaded".
	Status   string     `json:"status"`
	Issuer   string     `json:"issuer,omitempty"`
	NotAfter *time.Time `json:"not_after"`
	Names    []string   `json:"names"`
	// AutoRenew: the panel renews it (free certificate, switched on).
	AutoRenew      bool       `json:"auto_renew"`
	LastRenewError string     `json:"last_renew_error,omitempty"`
	LastTriedAt    *time.Time `json:"last_tried_at,omitempty"`
}

// apiApp is what runs a website, as far as the panel knows it.
type apiApp struct {
	Kind string `json:"kind"` // wordpress, node or python
	Name string `json:"name,omitempty"`
	// WordPress, from the last check of the panel
	Version        string     `json:"version,omitempty"`
	UpdatesPending *int       `json:"updates_pending,omitempty"`
	CoreUpdate     string     `json:"core_update,omitempty"`
	AutoUpdate     string     `json:"auto_update,omitempty"`
	CheckedAt      *time.Time `json:"checked_at,omitempty"`
	Staging        bool       `json:"staging,omitempty"`
}

type apiSite struct {
	ID      int64    `json:"id"`
	Domain  string   `json:"domain"`
	Aliases []string `json:"aliases"`
	WWW     bool     `json:"www"`
	Names   []string `json:"names"`
	// SubdomainOf is the customer's website whose domain this one is below.
	SubdomainOf string    `json:"subdomain_of,omitempty"`
	PHPVersion  string    `json:"php_version"`
	Cert        apiCert   `json:"cert"`
	App         *apiApp   `json:"app"`
	Suspended   bool      `json:"suspended"`
	Ready       bool      `json:"ready"`
	Error       string    `json:"error,omitempty"`
	CreatedAt   time.Time `json:"created_at"`
	// Server is this server (the same on every website of the answer).
	Server apiServer `json:"server"`
}

// certIssuer names the CA of a certificate the panel requested.
func certIssuer(x *store.Site, acme string) string {
	switch {
	case x.CertStatus == "uploaded" || x.CertNotAfter == nil:
		return "" // the customer's own: the panel keeps no issuer
	case acme == "":
		return ""
	case acme == "letsencrypt":
		return "Let's Encrypt"
	case acme == "letsencrypt-staging":
		return "Let's Encrypt (staging)"
	}
	if u, err := url.Parse(acme); err == nil && u.Host != "" {
		return u.Hostname()
	}
	return "ACME"
}

func (s *Server) toAPICert(x *store.Site, acme string) apiCert {
	c := apiCert{Status: x.CertStatus, Issuer: certIssuer(x, acme), Names: x.CertNames, AutoRenew: x.AutoTLS && acme != "" && x.CertStatus != "uploaded",
		LastRenewError: x.CertError, LastTriedAt: utcPtr(x.CertTriedAt), NotAfter: utcPtr(x.CertNotAfter)}
	if c.Names == nil {
		c.Names = []string{}
	}
	return c
}

func utcPtr(t *time.Time) *time.Time {
	if t == nil {
		return nil
	}
	u := t.UTC()
	return &u
}

// apiLimit reads ?limit= (default 50, at most 500).
func apiLimit(r *http.Request) int {
	limit, _ := strconv.Atoi(r.FormValue("limit"))
	if limit <= 0 {
		limit = 50
	}
	return min(limit, 500)
}

func (s *Server) apiSites(w http.ResponseWriter, r *http.Request) {
	c := s.apiLoad(w, r)
	if c == nil {
		return
	}
	ctx := r.Context()
	limit := apiLimit(r)
	after, _ := strconv.ParseInt(r.FormValue("cursor"), 10, 64)
	list, err := s.store.SitesPage(ctx, c.ID, after, limit+1)
	if err != nil {
		apiFail(w, err)
		return
	}
	out := map[string]any{}
	if len(list) > limit {
		list = list[:limit]
		out["next_cursor"] = strconv.FormatInt(list[limit-1].ID, 10)
	}
	// for subdomain_of: every website of the customer, not only this page
	all, _ := s.store.Sites(ctx, c.ID)
	wps, _ := s.store.WPInstalls(ctx, c.ID)
	wpOf := map[int64]*store.WPInstall{}
	for _, x := range wps {
		wpOf[x.SiteID] = x
	}
	apps, _ := s.store.Apps(ctx, c.ID)
	kindOf := map[string]string{}
	for _, a := range apps {
		kindOf[a.Name] = a.Kind
	}
	hs := s.hostingSettings(ctx)
	acme, server := hs.ACME, toAPIServer(hs)
	suspended := c.Status != store.StatusActive
	items := []apiSite{}
	for _, x := range list {
		o := s.toAPISite(x, all, wpOf[x.ID], kindOf, acme, suspended)
		o.Server = server
		items = append(items, o)
	}
	out["items"] = items
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) toAPISite(x *store.Site, all []*store.Site, wp *store.WPInstall, kindOf map[string]string, acme string, suspended bool) apiSite {
	o := apiSite{ID: x.ID, Domain: x.Domain, Aliases: x.Aliases, WWW: x.WWW, Names: x.Spec(false, 0).Names(), PHPVersion: x.PHPVersion,
		Cert: s.toAPICert(x, acme), Suspended: suspended, Ready: x.Applied, Error: x.ApplyError, CreatedAt: x.CreatedAt.UTC()}
	if o.Aliases == nil {
		o.Aliases = []string{}
	}
	best := ""
	for _, p := range all {
		if p.ID != x.ID && hosting.IsSubdomainOf(x.Domain, p.Domain) && len(p.Domain) > len(best) {
			best = p.Domain
		}
	}
	o.SubdomainOf = best
	switch {
	case wp != nil:
		n := wp.Updates.Count()
		o.App = &apiApp{Kind: "wordpress", Version: wp.Version, CoreUpdate: wp.Updates.Core, AutoUpdate: wp.AutoUpdate, CheckedAt: utcPtr(wp.CheckedAt), Staging: wp.StagingOf != nil}
		if wp.CheckedAt != nil {
			o.App.UpdatesPending = &n
		}
	case x.App != "":
		o.App = &apiApp{Kind: kindOf[x.App], Name: x.App}
	case x.WordPress:
		o.App = &apiApp{Kind: "wordpress"} // WordPress rules on, not installed by the panel
	}
	return o
}

// apiCertItem is a certificate in the server-wide list.
type apiCertItem struct {
	SiteID   int64            `json:"site_id"`
	Domain   string           `json:"domain"`
	Customer apiCustomerShort `json:"customer"`
	apiCert
}

type apiCustomerShort struct {
	ID       string `json:"id"`
	Username string `json:"username"`
	Status   string `json:"status"`
}

func (s *Server) apiCertificates(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	days := 30
	if v := r.FormValue("expiring_within_days"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 365 {
			writeJSON(w, http.StatusBadRequest, map[string]apiErr{"error": {Code: "invalid", Message: "expiring_within_days must be 1–365", Field: "expiring_within_days"}})
			return
		}
		days = n
	}
	var after *store.CertCursor
	if v := r.FormValue("cursor"); v != "" {
		c, ok := parseCertCursor(v)
		if !ok {
			writeJSON(w, http.StatusBadRequest, map[string]apiErr{"error": {Code: "invalid", Message: "unknown cursor", Field: "cursor"}})
			return
		}
		after = &c
	}
	limit := apiLimit(r)
	list, err := s.store.CertsExpiring(ctx, s.now().AddDate(0, 0, days), after, limit+1)
	if err != nil {
		apiFail(w, err)
		return
	}
	out := map[string]any{"expiring_within_days": days}
	if len(list) > limit {
		list = list[:limit]
		last := list[limit-1]
		out["next_cursor"] = certCursor(store.CertCursor{NotAfter: *last.CertNotAfter, SiteID: last.ID})
	}
	acme := s.hostingSettings(ctx).ACME
	custs := map[int64]apiCustomerShort{}
	items := []apiCertItem{}
	for _, x := range list {
		cu, ok := custs[x.CustomerID]
		if !ok {
			if c, err := s.store.CustomerByID(ctx, x.CustomerID); err == nil {
				cu = apiCustomerShort{ID: c.UUID, Username: c.Username, Status: c.Status}
			}
			custs[x.CustomerID] = cu
		}
		items = append(items, apiCertItem{SiteID: x.ID, Domain: x.Domain, Customer: cu, apiCert: s.toAPICert(x, acme)})
	}
	out["items"] = items
	writeJSON(w, http.StatusOK, out)
}

// certCursor writes a page position as "<microseconds>.<site id>".
func certCursor(c store.CertCursor) string {
	return strconv.FormatInt(c.NotAfter.UnixMicro(), 10) + "." + strconv.FormatInt(c.SiteID, 10)
}

func parseCertCursor(v string) (store.CertCursor, bool) {
	a, b, ok := strings.Cut(v, ".")
	if !ok {
		return store.CertCursor{}, false
	}
	us, err1 := strconv.ParseInt(a, 10, 64)
	id, err2 := strconv.ParseInt(b, 10, 64)
	if err1 != nil || err2 != nil || id < 0 {
		return store.CertCursor{}, false
	}
	return store.CertCursor{NotAfter: time.UnixMicro(us).UTC(), SiteID: id}, true
}

// statusSummary adds the monitoring summary to /server/status: the stored
// release check (never a new one), the certificates and the panel backup.
func (s *Server) statusSummary(ctx context.Context, out map[string]any) {
	u := s.updateSettings(ctx)
	up := map[string]any{"available": false, "latest": nil, "channel": u.Channel, "checked_at": nil}
	if c := s.lastUpdateCheck(ctx); c != nil {
		up["checked_at"] = c.Time.UTC()
		if c.Channel == u.Channel && c.Version != "" {
			up["latest"] = c.Version
		}
		if c.Err != "" {
			up["error"] = c.Err
		}
	}
	if v := s.availableRelease(ctx); v != "" {
		up["available"], up["latest"] = true, v
	}
	out["update"] = up

	if cs, err := s.store.CertSummary(ctx, s.now().AddDate(0, 0, 30)); err == nil {
		certs := map[string]any{"earliest_not_after": utcPtr(cs.Earliest), "expiring_30d": cs.Expiring, "failed": cs.Failed, "renew_errors": cs.Errors}
		var pc PanelCertState
		if s.store.GetSetting(ctx, settingPanelCert, &pc) == nil && !pc.NotAfter.IsZero() {
			certs["panel_not_after"] = pc.NotAfter.UTC()
		}
		out["certificates"] = certs
	}

	var cb ConsoleBackupSettings
	_ = s.store.GetSetting(ctx, settingConsoleBackup, &cb)
	st := s.consoleBackupState(ctx)
	pb := map[string]any{"enabled": cb.Passphrase != "", "last_ok_at": st.LastOK, "last_try_at": nil}
	if !st.LastTry.IsZero() {
		pb["last_try_at"] = st.LastTry
	}
	switch {
	case cb.Passphrase == "":
		pb["status"] = "off"
	case st.Error != "":
		pb["status"], pb["error"] = "failed", st.Error
	case st.LastOK == nil:
		pb["status"] = "none"
	case s.now().Sub(*st.LastOK) > 48*time.Hour:
		pb["status"] = "stale"
	default:
		pb["status"] = "ok"
	}
	out["panel_backup"] = pb
}

// apiServer is this server as the public sees it: its name and the
// addresses the websites' A/AAAA records point to. Only public addresses
// are shown (a private or NAT address is left out as null).
type apiServer struct {
	Name *string `json:"name"`
	IPv4 *string `json:"ipv4"`
	IPv6 *string `json:"ipv6"`
}

func toAPIServer(hs HostingSettings) apiServer {
	var o apiServer
	if hs.ServerName != "" {
		n := hs.ServerName
		o.Name = &n
	}
	o.IPv4, o.IPv6 = publicAddr(hs.IPv4, true), publicAddr(hs.IPv6, false)
	return o
}

// sharedSpace is 100.64.0.0/10, the addresses of carrier-grade NAT.
var sharedSpace = netip.MustParsePrefix("100.64.0.0/10")

// publicAddr returns the address if it is a public one of the family.
func publicAddr(v string, four bool) *string {
	a, err := netip.ParseAddr(v)
	if err != nil || a.Is4() != four || a.Is4In6() || !a.IsGlobalUnicast() || a.IsPrivate() || sharedSpace.Contains(a) {
		return nil
	}
	s := a.String()
	return &s
}
