package web

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/max-zit/hostzit/internal/auth"
	"github.com/max-zit/hostzit/internal/helper"
	"github.com/max-zit/hostzit/internal/hosting"
	"github.com/max-zit/hostzit/internal/store"
)

// me is the customer of a customer panel request.
func (s *Server) me(w http.ResponseWriter, r *http.Request) *store.Customer {
	u := userFrom(r)
	c, err := s.store.CustomerByID(r.Context(), *u.CustomerID)
	if err != nil {
		s.serverError(w, r, err)
		return nil
	}
	if c.Status != store.StatusActive {
		s.forbidden(w, r)
		return nil
	}
	return c
}

// ---- single sign-on

// handleSSO signs in with a one-time link from the billing system or the
// admin panel ("log in as"). A wrong link counts only toward the small
// limit of token addresses (tokenLimiter), never toward the sign-in block.
// The link usually comes from another site, so the way on is bouncePage: a
// redirect would not carry the new strict session cookie.
func (s *Server) handleSSO(w http.ResponseWriter, r *http.Request) {
	if s.tokenLimited(r, tokenSSO) {
		s.bounceErr(w, r, "/login", "Too many failed attempts from your address. Try again later.")
		return
	}
	u, by, actingID, err := s.store.UseSSOLink(r.Context(), r.PathValue("token"))
	if err != nil || !u.IsCustomer() {
		s.tokenFailed(r, tokenSSO)
		s.bounceErr(w, r, "/login", "The sign-in link is invalid or expired.")
		return
	}
	// "log in as": only for a staff user who still may write (D3; the
	// link lives 60 s, the session hours, so loadSession checks again)
	if strings.HasPrefix(by, "admin:") && !s.actingUserOK(r.Context(), actingID) {
		s.bounceErr(w, r, "/login", "The sign-in link is invalid or expired.")
		return
	}
	sec := s.security(r.Context())
	life := time.Duration(sec.SessionHours) * time.Hour
	var tok string
	if strings.HasPrefix(by, "admin:") {
		tok, err = s.store.CreateActingSession(r.Context(), u.ID, strings.TrimPrefix(by, "admin:"), actingID, life, clientIP(r), r.UserAgent())
	} else {
		// marked: the customer typed no password and no code (see the
		// OIDC provider's amr claim)
		tok, err = s.store.CreateSSOSession(r.Context(), u.ID, life, clientIP(r), r.UserAgent())
	}
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.setSessionCookie(w, r, tok, life)
	_ = s.store.MarkLogin(r.Context(), u.ID)
	s.auditAs(r, u.Username, "login.sso", "user:"+u.Username, "signed in with a one-time link from %s", by)
	lang := s.lang(r, u)
	s.bouncePage(w, lang, safeNext(r.URL.Query().Get("next")), translate(lang, "Signing you in …"))
}

// ---- home

type homeData struct {
	C      *store.Customer
	P      *store.Package
	Sites  []*store.Site
	Zones  int
	DBs    int
	Usage  *store.UsageSample
	Limits hosting.Limits
}

func (s *Server) handleCustomerHome(w http.ResponseWriter, r *http.Request) {
	c := s.me(w, r)
	if c == nil {
		return
	}
	ctx := r.Context()
	d := &homeData{C: c}
	var err error
	if d.P, err = s.store.PackageByID(ctx, c.PackageID); err != nil {
		s.serverError(w, r, err)
		return
	}
	d.Limits = d.P.Limits
	d.Sites, _ = s.store.Sites(ctx, c.ID)
	_, d.DBs, d.Zones, _ = s.store.CountFor(ctx, c.ID)
	d.Usage, _ = s.store.LastUsage(ctx, c.ID)
	s.render(w, r, http.StatusOK, "home", &Page{Title: "Overview", Nav: "home", Customer: c, Data: d})
}

// ---- sites

func (s *Server) handleMySites(w http.ResponseWriter, r *http.Request) {
	c := s.me(w, r)
	if c == nil {
		return
	}
	list, err := s.store.Sites(r.Context(), c.ID)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.render(w, r, http.StatusOK, "sites", &Page{Title: "Websites", Nav: "sites", Customer: c, Data: list})
}

type siteFormData struct {
	Domain string
	DNS    bool
}

func (s *Server) handleSiteForm(w http.ResponseWriter, r *http.Request) {
	c := s.me(w, r)
	if c == nil {
		return
	}
	s.render(w, r, http.StatusOK, "siteform", &Page{Title: "New website", Nav: "sites", Customer: c, Crumb: "Websites", CrumbURL: "/sites", Data: &siteFormData{DNS: true}})
}

func (s *Server) handleSiteCreate(w http.ResponseWriter, r *http.Request) {
	c := s.me(w, r)
	if c == nil {
		return
	}
	d := &siteFormData{Domain: strings.TrimSpace(r.FormValue("domain")), DNS: r.FormValue("dns") != ""}
	fail := func(msg string) {
		p := &Page{Title: "New website", Nav: "sites", Customer: c, Crumb: "Websites", CrumbURL: "/sites", Data: d}
		p.Error = translate(s.lang(r, userFrom(r)), msg)
		s.render(w, r, http.StatusBadRequest, "siteform", p)
	}
	dom, err := hosting.NormalizeDomain(d.Domain)
	if err != nil {
		fail(err.Error())
		return
	}
	if err := s.domainAllowed(r, c, dom); err != nil {
		fail(pageErr(s.lang(r, userFrom(r)), err))
		return
	}
	x, err := s.addSite(r.Context(), actor(r), c, dom, d.DNS)
	if err != nil && x == nil {
		fail(storeErr(err))
		return
	}
	s.audit(r, "site.create", "site:"+dom, "dns zone: %v", d.DNS)
	if err != nil {
		s.redirectErr(w, r, "/sites/"+strconv.FormatInt(x.ID, 10), storeErr(err))
		return
	}
	s.redirect(w, r, "/sites/"+strconv.FormatInt(x.ID, 10), "The website was created.")
}

// domainAllowed refuses names below another customer's zone (one customer
// must not serve a subdomain of another customer's domain), the server's
// own names and names under the server's own domain, and asks for the
// ownership proof. An administrator working in the customer's panel is
// held only to the first two, like WHM's root.
func (s *Server) domainAllowed(r *http.Request, c *store.Customer, dom string) error {
	ctx := r.Context()
	if err := s.nameTaken(ctx, c.ID, dom); err != nil {
		return err
	}
	if x := sessionFrom(r); x != nil && x.ActingAdmin != "" {
		return nil // an administrator working in the panel adds any free name, like WHM
	}
	if err := s.providerName(ctx, c, dom); err != nil {
		return err
	}
	return s.checkOwnership(ctx, c, dom)
}

// nameTaken: the server's own names and names at or below a zone of
// another account (customerID 0: an account still to be made). The REST
// API checks it too: the billing portal passes the domain a customer typed
// into the order form (found on h1: the API made a website below another
// customer's zone).
func (s *Server) nameTaken(ctx context.Context, customerID int64, dom string) error {
	hs := s.hostingSettings(ctx)
	// the host name and the panel's host (PanelURL) with every name below
	// them: the panel certificate and the SSO links use them
	for _, n := range panelNames(hs) {
		if hosting.IsSubdomainOf(dom, n) {
			return errors.New("names of the server itself cannot be used")
		}
	}
	for _, ns := range hs.Nameservers {
		if dom == ns {
			return errors.New("names of the server itself cannot be used")
		}
	}
	if z, err := s.store.ZoneFor(ctx, dom); err == nil {
		if z.CustomerID != customerID {
			return errors.New("this domain belongs to another account on this server")
		}
		// the customer's own zone: it decides the names below it (a website
		// another account had there before the zone stays that account's, but
		// does not block the zone owner's own names)
		return nil
	}
	// the www name of another account's website (or its bare name next
	// to another account's www name, caught below): it would share that
	// website's mail domain and DKIM key, also with the ownership check off
	if rest, ok := strings.CutPrefix(dom, "www."); ok {
		if taken, err := s.store.OtherSiteHasName(ctx, customerID, rest); err != nil {
			return err
		} else if taken {
			return errors.New("this domain belongs to another account on this server")
		}
	}
	// A website of another account at or below the name: its A record
	// points here, so the ownership check would pass for anyone, and a zone
	// over it would take that account's names.
	if n, err := s.store.OtherSiteName(ctx, customerID, dom, false); err != nil {
		return err
	} else if n != "" {
		return errors.New("this domain belongs to another account on this server")
	}
	return nil
}

func (s *Server) mySite(w http.ResponseWriter, r *http.Request, c *store.Customer) *store.Site {
	id, ok := pathID(r, "id")
	if !ok {
		s.notFound(w, r)
		return nil
	}
	x, err := s.store.SiteByID(r.Context(), id)
	if err != nil || x.CustomerID != c.ID {
		s.notFound(w, r)
		return nil
	}
	return x
}

type siteData struct {
	S        *store.Site
	PHP      []string
	Aliases  string
	Redirect string
	// ErrorPages and MimeTypes are the "key value" lines of the extras
	ErrorPages string
	MimeTypes  string
	MaxUp      int
	Zone       *store.Zone
	WAF        []helper.WAFEvent
	Exclude    string
	// ACME: free certificates are on; CertValid: a certificate is still in use
	ACME, CertValid bool
	// the website's country rule
	Geo       *geoChoice
	GeoAction string
	GeoHelp   string
	// DNSWarn: the name points at a proxy, or its mail is not at EmailZit
	DNSWarn []dnsWarning
}

func (s *Server) showSite(w http.ResponseWriter, r *http.Request, status int, c *store.Customer, x *store.Site, errMsg string) {
	p, _ := s.store.PackageByID(r.Context(), c.PackageID)
	d := &siteData{S: x, PHP: s.phpVersions(r.Context()), Aliases: strings.Join(x.Aliases, "\n")}
	d.ACME = s.hostingSettings(r.Context()).ACME != ""
	d.CertValid = x.CertNotAfter != nil && x.CertNotAfter.After(s.now())
	d.Geo, d.GeoAction = s.geoChoice(r.Context(), x.GeoMode, x.GeoList), "/sites/"+strconv.FormatInt(x.ID, 10)+"/geo"
	d.GeoHelp = "Visitors from refused countries get the answer 403 (forbidden). Certificate checks always pass."
	if p != nil {
		d.MaxUp = p.Limits.UploadMB
	}
	var lines []string
	for _, rd := range x.Redirects {
		lines = append(lines, rd.From+" "+rd.To+" "+strconv.Itoa(rd.Code))
	}
	d.Redirect = strings.Join(lines, "\n")
	d.ErrorPages, d.MimeTypes = pairsText(x.Extras.ErrorPages), pairsText(x.Extras.MimeTypes)
	d.Zone, _ = s.store.ZoneFor(r.Context(), x.Domain)
	{
		names := append([]string{x.Domain}, x.Aliases...)
		if x.WWW {
			names = append(names, "www."+x.Domain)
		}
		if len(names) > 6 {
			names = names[:6]
		}
		md := strings.TrimPrefix(x.Domain, "www.")
		if d.Zone != nil {
			md = d.Zone.Name
		}
		mh := ""
		if l, ok := s.linkFor(r.Context(), c); ok {
			mh = l.MailHost
		}
		d.DNSWarn = s.dnsWarnings(r.Context(), names, md, mh)
	}
	if x.WAF {
		names := append([]string{x.Domain}, x.Aliases...)
		if x.WWW {
			names = append(names, "www."+x.Domain)
		}
		_ = s.call(r.Context(), actor(r), "waf.events", map[string]any{"account": c.Username, "id": x.ID, "names": names, "max": 20}, &d.WAF)
	}
	ids := make([]string, len(x.WAFExclude))
	for i, id := range x.WAFExclude {
		ids[i] = strconv.Itoa(id)
	}
	d.Exclude = strings.Join(ids, " ")
	pg := &Page{Title: x.Domain, Nav: "sites", Customer: c, Crumb: "Websites", CrumbURL: "/sites", Data: d}
	if errMsg != "" {
		pg.Error = translate(s.lang(r, userFrom(r)), errMsg)
	}
	s.render(w, r, status, "site", pg)
}

func (s *Server) handleSite(w http.ResponseWriter, r *http.Request) {
	c := s.me(w, r)
	if c == nil {
		return
	}
	if x := s.mySite(w, r, c); x != nil {
		s.showSite(w, r, http.StatusOK, c, x, "")
	}
}

// newRedirectPaths holds redirect sources the website did not have yet to
// hosting.InputPathRE (no %: nginx compares the decoded path, so the
// redirect would never match). Sources saved before stay as they are.
func newRedirectPaths(old, red []hosting.Redirect) error {
	for _, rd := range red {
		if slices.ContainsFunc(old, func(o hosting.Redirect) bool { return o.From == rd.From }) {
			continue
		}
		if !hosting.InputPathRE.MatchString(rd.From) {
			return errors.New("redirects: a new source must be a path such as /old-page, without %")
		}
	}
	return nil
}

func parseRedirects(text string) ([]hosting.Redirect, error) {
	var out []hosting.Redirect
	for _, l := range strings.Split(text, "\n") {
		f := strings.Fields(l)
		if len(f) == 0 {
			continue
		}
		rd := hosting.Redirect{Code: 301}
		switch len(f) {
		case 2:
			rd.From, rd.To = f[0], f[1]
		case 3:
			rd.From, rd.To = f[0], f[1]
			n, err := strconv.Atoi(f[2])
			if err != nil {
				return nil, errors.New("redirects: one per line, e.g. /old /new 301")
			}
			rd.Code = n
		default:
			return nil, errors.New("redirects: one per line, e.g. /old /new 301")
		}
		out = append(out, rd)
	}
	return out, nil
}

func (s *Server) handleSiteUpdate(w http.ResponseWriter, r *http.Request) {
	c := s.me(w, r)
	if c == nil {
		return
	}
	x := s.mySite(w, r, c)
	if x == nil {
		return
	}
	var aliases []string
	// only names new to the website are checked: a name that passed before
	// stays, even when another account has a website below it by now
	had := append([]string{x.Domain}, x.Aliases...)
	for _, a := range strings.Fields(strings.ReplaceAll(r.FormValue("aliases"), ",", " ")) {
		n, err := hosting.NormalizeDomain(a)
		if err != nil {
			s.showSite(w, r, http.StatusBadRequest, c, x, err.Error())
			return
		}
		if slices.Contains(had, n) {
			aliases = append(aliases, n)
			continue
		}
		if err := s.domainAllowed(r, c, n); err != nil {
			s.showSite(w, r, http.StatusBadRequest, c, x, n+": "+pageErr(s.lang(r, userFrom(r)), err))
			return
		}
		aliases = append(aliases, n)
	}
	red, err := parseRedirects(r.FormValue("redirects"))
	if err == nil {
		err = newRedirectPaths(x.Redirects, red)
	}
	if err != nil {
		s.showSite(w, r, http.StatusBadRequest, c, x, err.Error())
		return
	}
	extras, err := parseExtras(r.FormValue("error_pages"), r.FormValue("mime_types"), r.FormValue("indexes") != "")
	if err != nil {
		s.showSite(w, r, http.StatusBadRequest, c, x, err.Error())
		return
	}
	docRoot, err := hosting.CleanRelPath(r.FormValue("doc_root"))
	if err != nil {
		s.showSite(w, r, http.StatusBadRequest, c, x, err.Error())
		return
	}
	php := r.FormValue("php")
	if !slices.Contains(s.phpVersions(r.Context()), php) {
		s.showSite(w, r, http.StatusBadRequest, c, x, "This PHP version is not installed.")
		return
	}
	oldPHP := x.PHPVersion
	x.Aliases, x.Redirects, x.DocRoot, x.PHPVersion, x.Extras = aliases, red, docRoot, php, extras
	x.WWW = r.FormValue("www") != ""
	x.Canonical = r.FormValue("canonical")
	if x.Canonical == "www" && !x.WWW {
		x.Canonical = ""
	}
	x.ForceHTTPS, x.HSTS = r.FormValue("force_https") != "", r.FormValue("hsts") != ""
	x.Cache, x.CacheMinutes = r.FormValue("cache") != "", formInt(r, "cache_minutes")
	if x.CacheMinutes == 0 {
		x.CacheMinutes = 60
	}
	x.WordPress, x.BlockXMLRPC = r.FormValue("wordpress") != "", r.FormValue("block_xmlrpc") != ""
	x.AutoTLS = r.FormValue("auto_tls") != ""
	x.UploadMB = formInt(r, "upload_mb")
	if err := s.store.SaveSite(r.Context(), x); err != nil {
		s.showSite(w, r, http.StatusBadRequest, c, x, storeErr(err))
		return
	}
	if oldPHP != php {
		if err := s.applyCustomer(r.Context(), actor(r), c); err != nil {
			s.showSite(w, r, http.StatusBadRequest, c, x, storeErr(err))
			return
		}
	}
	if err := s.applySite(r.Context(), actor(r), x, false); err != nil {
		s.showSite(w, r, http.StatusBadRequest, c, x, storeErr(err))
		return
	}
	s.audit(r, "site.update", "site:"+x.Domain, "PHP %s, cache %v (%d min), aliases %d, redirects %d", php, x.Cache, x.CacheMinutes, len(aliases), len(red))
	s.kickCerts()
	s.redirect(w, r, "/sites/"+strconv.FormatInt(x.ID, 10), "Saved.")
}

func (s *Server) handleSitePurge(w http.ResponseWriter, r *http.Request) {
	c := s.me(w, r)
	if c == nil {
		return
	}
	x := s.mySite(w, r, c)
	if x == nil {
		return
	}
	back := "/sites/" + strconv.FormatInt(x.ID, 10)
	var res struct {
		Removed int `json:"removed"`
	}
	if err := s.call(r.Context(), actor(r), "site.cache.purge", map[string]any{"account": c.Username, "id": x.ID}, &res); err != nil {
		s.redirectErr(w, r, back, storeErr(err))
		return
	}
	s.audit(r, "site.cache.purge", "site:"+x.Domain, "page cache cleared")
	s.redirect(w, r, back, "The page cache was cleared.")
}

// handleSiteCert uploads an own certificate (or switches back to automatic).
func (s *Server) handleSiteCert(w http.ResponseWriter, r *http.Request) {
	c := s.me(w, r)
	if c == nil {
		return
	}
	x := s.mySite(w, r, c)
	if x == nil {
		return
	}
	back := "/sites/" + strconv.FormatInt(x.ID, 10)
	if r.FormValue("auto") != "" {
		_ = s.store.SetCert(r.Context(), x.ID, "", "", nil, nil)
		s.kickCerts()
		s.redirect(w, r, back, "A certificate will be requested automatically.")
		return
	}
	var res struct {
		NotAfter time.Time `json:"not_after"`
		Names    []string  `json:"names"`
	}
	if err := s.call(r.Context(), actor(r), "cert.install", map[string]any{"account": c.Username, "id": x.ID, "fullchain": r.FormValue("cert"), "key": r.FormValue("key")}, &res); err != nil {
		s.redirectErr(w, r, back, storeErr(err))
		return
	}
	_ = s.store.SetCert(r.Context(), x.ID, "uploaded", "", &res.NotAfter, res.Names)
	x.CertStatus = "uploaded"
	if err := s.applySite(r.Context(), actor(r), x, false); err != nil {
		s.redirectErr(w, r, back, storeErr(err))
		return
	}
	s.audit(r, "site.cert.upload", "site:"+x.Domain, "own certificate until %s", res.NotAfter.Format("2006-01-02"))
	s.redirect(w, r, back, "The certificate was installed.")
}

// handleSiteCertRenew requests the free certificate now (again after a
// failure, or a renewal of a valid one), at most once per 15 minutes per
// website: Let's Encrypt blocks a name after a few failed tries an hour.
func (s *Server) handleSiteCertRenew(w http.ResponseWriter, r *http.Request) {
	c := s.me(w, r)
	if c == nil {
		return
	}
	x := s.mySite(w, r, c)
	if x == nil {
		return
	}
	back := "/sites/" + strconv.FormatInt(x.ID, 10)
	hs := s.hostingSettings(r.Context())
	switch {
	case hs.ACME == "":
		s.redirectErr(w, r, back, "Free certificates are switched off on this server.")
		return
	case !x.AutoTLS || x.CertStatus == "uploaded":
		s.redirectErr(w, r, back, "This website does not use the free certificate.")
		return
	case x.CertStatus == "pending":
		s.redirectErr(w, r, back, "The certificate is already being requested.")
		return
	case !s.store.NoticeDue(r.Context(), "certrenew:"+strconv.FormatInt(x.ID, 10), 15*time.Minute):
		s.redirectErr(w, r, back, "A certificate was requested a few minutes ago; try again in 15 minutes.")
		return
	}
	// the certificate loop takes pending sites at once (and only it talks
	// to the CA, so a request is never sent twice)
	if err := s.store.SetCert(r.Context(), x.ID, "pending", "", x.CertNotAfter, x.CertNames); err != nil {
		s.redirectErr(w, r, back, storeErr(err))
		return
	}
	s.kickCerts()
	s.audit(r, "site.cert.request", "site:"+x.Domain, "free certificate requested by hand")
	s.redirect(w, r, back, "The certificate is being requested; reload the page in a minute.")
}

func (s *Server) handleSiteDelete(w http.ResponseWriter, r *http.Request) {
	c := s.me(w, r)
	if c == nil {
		return
	}
	x := s.mySite(w, r, c)
	if x == nil {
		return
	}
	if r.FormValue("confirm") != x.Domain {
		s.redirectErr(w, r, "/sites/"+strconv.FormatInt(x.ID, 10), "Type the domain to confirm.")
		return
	}
	args := map[string]any{"account": c.Username, "id": x.ID}
	removeFiles := r.FormValue("files") != ""
	// the folder stays when another website serves a folder inside it
	usedBy := ""
	if removeFiles {
		var err error
		if usedBy, err = s.folderUsedBy(r.Context(), x); err != nil {
			s.serverError(w, r, err)
			return
		}
		removeFiles = usedBy == ""
	}
	if removeFiles {
		args["remove_files"] = hosting.SiteDir(x.Domain)
	}
	if err := s.deleteSite(r.Context(), actor(r), x, args); err != nil {
		if errors.Is(err, errSiteRowKept) {
			s.serverError(w, r, err)
		} else {
			s.redirectErr(w, r, "/sites/"+strconv.FormatInt(x.ID, 10), storeErr(err))
		}
		return
	}
	s.audit(r, "site.delete", "site:"+x.Domain, "files removed: %v", removeFiles)
	if usedBy != "" {
		s.redirect(w, r, "/sites", translate(s.lang(r, userFrom(r)), "The website was deleted. Its folder ~/%s was kept because the website %s uses a folder inside it.", hosting.SiteDir(x.Domain), usedBy))
		return
	}
	s.redirect(w, r, "/sites", "The website was deleted.")
}

type logData struct {
	S    *store.Site
	Kind string
	Text string
}

func (s *Server) handleSiteLogs(w http.ResponseWriter, r *http.Request) {
	c := s.me(w, r)
	if c == nil {
		return
	}
	x := s.mySite(w, r, c)
	if x == nil {
		return
	}
	kind := r.FormValue("kind")
	if kind != "error" {
		kind = "access"
	}
	var res struct {
		Text string `json:"text"`
	}
	if err := s.call(r.Context(), actor(r), "site.log", map[string]any{"account": c.Username, "id": x.ID, "kind": kind, "lines": 300}, &res); err != nil {
		res.Text = storeErr(err)
	}
	s.render(w, r, http.StatusOK, "sitelogs", &Page{Title: "Logs", Nav: "sites", Customer: c, Crumb: x.Domain, CrumbURL: "/sites/" + strconv.FormatInt(x.ID, 10),
		Data: &logData{S: x, Kind: kind, Text: res.Text}})
}

// ---- access (SFTP / SSH)

type accessData struct {
	C    *store.Customer
	Host string
	SSH  bool
	Port int
	Keys []*store.SSHKey
}

func (s *Server) handleAccess(w http.ResponseWriter, r *http.Request) {
	c := s.me(w, r)
	if c == nil {
		return
	}
	p, _ := s.store.PackageByID(r.Context(), c.PackageID)
	host := s.hostingSettings(r.Context()).ServerName
	if host == "" {
		host, _, _ = splitHostPort(r.Host)
	}
	d := &accessData{C: c, Host: host, Port: 22, SSH: p != nil && p.Limits.SSH || s.hostingSettings(r.Context()).Mode == "dedicated"}
	d.Keys, _ = s.store.SSHKeys(r.Context(), c.ID)
	s.render(w, r, http.StatusOK, "access", &Page{Title: "SFTP and SSH", Nav: "access", Customer: c, Data: d})
}

func (s *Server) handleAccessPassword(w http.ResponseWriter, r *http.Request) {
	c := s.me(w, r)
	if c == nil {
		return
	}
	pw := r.FormValue("password")
	if pw != r.FormValue("password2") {
		s.redirectErr(w, r, "/access", "The passwords do not match.")
		return
	}
	if err := auth.CheckPasswordPolicy(pw); err != nil {
		s.redirectErr(w, r, "/access", err.Error())
		return
	}
	if err := s.call(r.Context(), actor(r), "account.password", map[string]string{"name": c.Username, "password": pw}, nil); err != nil {
		s.redirectErr(w, r, "/access", storeErr(err))
		return
	}
	s.audit(r, "access.password", "customer:"+c.Username, "SFTP/SSH password set")
	s.redirect(w, r, "/access", "The SFTP password was set.")
}

// ---- usage

type usageData struct {
	C       *store.Customer
	P       *store.Package
	Last    *store.UsageSample
	Samples []store.UsageSample
	DBs     []*store.Database
	Disk    []int64 // for the sparkline (KB)
	Mem     []int64
	CPU     []int64 // percent
	Now     *store.UsageRate
	Hits    []store.UsageRate // newest first
	History usageHistory
}

func (s *Server) handleUsage(w http.ResponseWriter, r *http.Request) {
	c := s.me(w, r)
	if c == nil {
		return
	}
	d := &usageData{C: c}
	d.P, _ = s.store.PackageByID(r.Context(), c.PackageID)
	d.Last, _ = s.store.LastUsage(r.Context(), c.ID)
	d.Samples, _ = s.store.Usage(r.Context(), c.ID, s.now().Add(-7*24*time.Hour))
	d.DBs, _ = s.store.Databases(r.Context(), c.ID)
	for _, u := range d.Samples {
		d.Disk = append(d.Disk, u.DiskKB)
		d.Mem = append(d.Mem, u.MemoryB>>20)
	}
	rates := store.Rates(d.Samples)
	for i := range rates {
		d.CPU = append(d.CPU, int64(rates[i].CPUPercent+0.5))
	}
	if n := len(rates); n > 0 {
		d.Now = &rates[n-1]
	}
	d.Hits = limitHits(rates, 50)
	d.History = s.history(r, c, d.P, "/usage")
	s.render(w, r, http.StatusOK, "usage", &Page{Title: "Usage", Nav: "usage", Customer: c, Data: d})
}

// ---- optional two-factor sign-in for customers

func (s *Server) handleAccount2FA(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r)
	if u.TOTPEnabled {
		http.Redirect(w, r, "/account", http.StatusSeeOther)
		return
	}
	d := &enrollData{}
	p := &Page{Title: "Set up two-factor sign-in", Nav: "account", Data: d}
	tf, err := s.store.GetTwoFactor(r.Context(), u.ID)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if tf.Secret == "" {
		tf.Secret = auth.NewTOTPSecret()
		if err := s.store.SetPendingTOTP(r.Context(), u.ID, tf.Secret); err != nil {
			s.serverError(w, r, err)
			return
		}
	}
	d.Secret = tf.Secret
	d.QR, _ = auth.QRFor(auth.TOTPURI(tf.Secret, u.Username))
	if r.Method == http.MethodPost {
		x := sessionFrom(r)
		if x == nil || x.ActingAdmin != "" {
			// an administrator working in the customer panel does not set
			// up the customer's authenticator
			s.forbidden(w, r)
			return
		}
		// D2: the current password first, so an open browser alone (a
		// stolen session cookie) cannot tie the account to someone
		// else's authenticator; blocked or throttled: refused before the
		// password is checked
		if s.guardBlocked(r, u) {
			p.Error = p.T(errStepUpBlocked.Error())
			s.render(w, r, http.StatusTooManyRequests, "enroll2", p)
			return
		}
		if err := s.verifyOwnPassword(r, u, r.FormValue("current")); errors.Is(err, errWrongPassword) {
			s.guard.fail(r.Context(), clientIP(r), panelOf(r), u.Username, "second factor setup")
			p.Error = p.T("The current password is wrong.")
			s.render(w, r, http.StatusBadRequest, "enroll2", p)
			return
		} else if err != nil {
			p.Error = p.T(err.Error())
			s.render(w, r, s.refusalStatus(w, err), "enroll2", p)
			return
		}
		step, ok := auth.TOTPVerify(tf.Secret, r.FormValue("code"), s.now(), 0)
		if !ok {
			s.guard.fail(r.Context(), clientIP(r), panelOf(r), u.Username, "second factor setup")
			p.Error = p.T("The code is wrong. Check that the time of your phone is correct and try again.")
			s.render(w, r, http.StatusBadRequest, "enroll2", p)
			return
		}
		plain, hashed := auth.NewRecoveryCodes()
		if err := s.store.EnableTOTP(r.Context(), u.ID, step, hashed); err != nil {
			s.serverError(w, r, err)
			return
		}
		// this session set the factor up; it did not pass it, so it is not
		// marked (D2: no amr "otp" until the next sign-in with the code).
		// Every other session ends: from now on they need the code.
		n, err := s.store.EndOtherSessions(r.Context(), u.ID, x.Hash)
		if err != nil {
			s.serverError(w, r, err)
			return
		}
		s.audit(r, "2fa.enable", "user:"+u.Username, "authenticator app set up; %d other sessions ended", n)
		s.showAccount(w, r, http.StatusOK, &accountData{Codes: plain}, "")
		return
	}
	s.render(w, r, http.StatusOK, "enroll2", p)
}

func (s *Server) handleAccount2FAOff(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r)
	if s.customer2FARequired(r.Context(), u) {
		s.redirectErr(w, r, "/account", "Two-factor sign-in is required on this server.")
		return
	}
	// blocked or throttled: refused before the password is checked
	if s.guardBlocked(r, u) {
		s.redirectErr(w, r, "/account", errStepUpBlocked.Error())
		return
	}
	if err := s.verifyOwnPassword(r, u, r.FormValue("current")); errors.Is(err, errWrongPassword) {
		s.guard.fail(r.Context(), clientIP(r), panelOf(r), u.Username, "2fa off")
		s.redirectErr(w, r, "/account", "The current password is wrong.")
		return
	} else if err != nil {
		s.redirectErr(w, r, "/account", err.Error())
		return
	}
	if err := s.store.ResetTwoFactor(r.Context(), u.ID); err != nil {
		s.serverError(w, r, err)
		return
	}
	s.audit(r, "2fa.disable", "user:"+u.Username, "two-factor sign-in switched off")
	s.redirect(w, r, "/login", "Two-factor sign-in was switched off. Sign in again.")
}

// limitHits are the newest intervals in which a limit held an account back.
func limitHits(rates []store.UsageRate, max int) []store.UsageRate {
	var out []store.UsageRate
	for i := len(rates) - 1; i >= 0 && len(out) < max; i-- {
		if rates[i].LimitHit() {
			out = append(out, rates[i])
		}
	}
	return out
}
