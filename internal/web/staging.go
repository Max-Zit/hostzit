package web

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/max-zit/hostzit/internal/auth"
	"github.com/max-zit/hostzit/internal/helper"
	"github.com/max-zit/hostzit/internal/hosting"
	"github.com/max-zit/hostzit/internal/store"
)

// WordPress staging: a full copy of a live site on staging.<domain> (own
// files and database, hidden from search engines), and "push to live",
// which first makes a snapshot of the live site.

func init() {
	customerExtra = append(customerExtra, func(s *Server, mux *http.ServeMux, c func(string, http.HandlerFunc)) {
		c("POST /wordpress/{id}/staging", s.handleStagingCreate)
		c("POST /wordpress/{id}/push", s.handleStagingPush)
		c("POST /wordpress/{id}/staging/delete", s.handleStagingDelete)
	})
}

func siteURL(x *store.Site) string {
	if x.CertStatus == "ok" || x.CertStatus == "uploaded" {
		return "https://" + x.Domain
	}
	return "http://" + x.Domain
}

// copyDatabase dumps the database of one install and loads it into
// another, then rewrites the addresses.
func (s *Server) copyDatabase(ctx context.Context, by string, c *store.Customer, from, to *store.WPInstall, fromURL, toURL string) error {
	dump := fmt.Sprintf("backups/hz-copy-%d.sql", from.ID)
	home := hosting.HomeDir(c.Username)
	if _, err := s.wpcli(ctx, by, c.Username, from.Path, "", "db", "export", home+"/"+dump); err != nil {
		return fmt.Errorf("export: %w", err)
	}
	defer func() { _, _ = s.worker2(ctx, by, c, "delete", dump) }()
	if _, err := s.wpcli(ctx, by, c.Username, to.Path, "", "db", "reset", "--yes"); err != nil {
		return fmt.Errorf("reset: %w", err)
	}
	if _, err := s.wpcli(ctx, by, c.Username, to.Path, "", "db", "import", home+"/"+dump); err != nil {
		return fmt.Errorf("import: %w", err)
	}
	for _, pair := range [][2]string{{fromURL, toURL}, {strings.Replace(fromURL, "https://", "http://", 1), toURL}} {
		if pair[0] == pair[1] {
			continue
		}
		if _, err := s.wpcli(ctx, by, c.Username, to.Path, "", "search-replace", pair[0], pair[1], "--all-tables-with-prefix", "--skip-columns=guid", "--quiet"); err != nil {
			return fmt.Errorf("addresses: %w", err)
		}
	}
	return nil
}

func (s *Server) worker2(ctx context.Context, by string, c *store.Customer, op, path string) (any, error) {
	var res map[string]any
	err := s.call(ctx, by, "files", map[string]any{"account": c.Username, "req": map[string]string{"op": op, "path": path}}, &res)
	return res, err
}

func (s *Server) createStaging(ctx context.Context, by string, c *store.Customer, live *store.WPInstall) (*store.WPInstall, error) {
	if live.StagingOf != nil {
		return nil, errors.New("this is already a staging copy")
	}
	if _, err := s.store.StagingOf(ctx, live.ID); err == nil {
		return nil, errors.New("the site already has a staging copy")
	}
	liveSite, err := s.store.SiteByID(ctx, live.SiteID)
	if err != nil {
		return nil, err
	}
	domain := "staging." + strings.TrimPrefix(liveSite.Domain, "www.")
	// The staging name must be free: the copy replaces the document root of
	// the site it lands on, so an existing site of the customer (also one
	// that has the name as an alias) would lose its files. Only the staging
	// copy of this same WordPress may be copied over again.
	st, err := s.store.SiteForName(ctx, domain)
	switch {
	case errors.Is(err, store.ErrNotFound):
		st = nil
	case err != nil:
		return nil, err
	case st.CustomerID != c.ID:
		return nil, errors.New("the staging name is used by another account on this server")
	case st.Domain != domain:
		return nil, errors.New("the staging name is an alias of another website of yours; remove the alias first")
	default:
		if in, werr := s.store.WPInstallForSite(ctx, st.ID); werr != nil || in.StagingOf == nil || *in.StagingOf != live.ID {
			return nil, errors.New("a website with the staging name already exists in your account; delete it first (its files would be replaced)")
		}
	}
	// the name must also not be a name of the server or lie below a zone or
	// website of another account (D7): a free name there would point at it
	if err := s.nameTaken(ctx, c.ID, domain); err != nil {
		return nil, fmt.Errorf("the staging name %s cannot be used: %w", domain, err)
	}
	// the staging name in the customer's DNS zone, when it is hosted here
	addedRecord := false
	if z, err := s.store.ZoneFor(ctx, liveSite.Domain); err == nil && z.CustomerID == c.ID {
		if hs := s.hostingSettings(ctx); hs.IPv4 != "" {
			rel := hosting.RelName(domain+".", z.Name)
			_, rerr := s.store.AddRecord(ctx, z, hosting.Record{Name: rel, Type: "A", Content: hs.IPv4})
			addedRecord = rerr == nil
			_ = s.applyZone(ctx, by, z)
		}
	}
	finished := false
	if st == nil {
		// Only a folder this call made is removed again when the copy
		// cannot be finished (a half copy counts against the disk space;
		// an older folder may hold the customer's files). The folder is
		// made here with mkdir-new, which never takes one that is there
		// already, so "made by this call" comes from the operation itself
		// (no check before that could be overtaken).
		folderNew := false
		var made helper.WorkerResp
		if s.call(ctx, by, "files", map[string]any{"account": c.Username, "req": helper.WorkerReq{Op: "mkdir-new", Path: hosting.SiteDir(domain)}}, &made) == nil && made.Count == 1 {
			folderNew = true
		}
		if st, err = s.addSite(ctx, by, c, domain, false); err != nil && st == nil {
			if folderNew {
				_, _ = s.worker2(context.WithoutCancel(ctx), by, c, "delete", hosting.SiteDir(domain))
			}
			return nil, err
		}
		// a staging copy that cannot be finished takes its new site away
		// again, so the name is free for the next try
		created := st
		defer func() {
			if !finished {
				bg := context.WithoutCancel(ctx)
				args := map[string]any{"account": c.Username, "id": created.ID}
				if used, uerr := s.folderUsedBy(bg, created); folderNew && uerr == nil && used == "" {
					args["remove_files"] = hosting.SiteDir(domain)
				}
				_ = s.deleteSite(bg, by, created, args)
				if addedRecord {
					s.dropStagingRecord(bg, by, c, domain)
				}
			}
		}()
	}
	st.WWW, st.Canonical, st.WordPress = false, "", true
	if err := s.store.SaveSite(ctx, st); err != nil {
		return nil, err
	}
	// files: a copy of the live folder, then its own wp-config.php
	if err := s.call(ctx, by, "site.copy", map[string]any{"account": c.Username, "from": live.Path, "to": st.DocRoot}, nil); err != nil {
		return nil, err
	}
	dbName, err := hosting.DatabaseName(c.Username, "stg"+strconv.FormatInt(live.ID, 10))
	if err != nil {
		return nil, err
	}
	// the database user of the same name: one the customer already has is
	// never dropped by the clean-up below
	users, err := s.store.DBUsers(ctx, c.ID)
	if err != nil {
		return nil, err
	}
	userExisted := slices.ContainsFunc(users, func(u *store.DBUser) bool { return u.Name == dbName })
	// The staging database does not check the package's database limit
	// (0.13 did not either: customers at their limit can still make a
	// staging copy); it counts toward the limit from then on.
	err = s.store.AddDatabase(ctx, c.ID, dbName)
	if err != nil && !errors.Is(err, store.ErrConflict) {
		return nil, err
	}
	if err == nil {
		// the staging database is new (and its user, unless it was there
		// before): a copy that cannot be finished drops them again
		defer func() {
			if !finished {
				bg := context.WithoutCancel(ctx)
				_ = s.call(bg, by, "db.drop", map[string]string{"account": c.Username, "name": dbName}, nil)
				_ = s.store.DeleteDatabase(bg, c.ID, dbName)
				if !userExisted {
					_ = s.call(bg, by, "db.user.drop", map[string]string{"account": c.Username, "user": dbName}, nil)
					_ = s.store.DeleteDBUser(bg, c.ID, dbName)
				}
			}
		}()
	}
	pw := auth.RandomToken(24)
	if err := s.call(ctx, by, "db.create", map[string]string{"account": c.Username, "name": dbName}, nil); err != nil {
		return nil, err
	}
	if err := s.call(ctx, by, "db.user", map[string]any{"account": c.Username, "user": dbName, "password": pw, "databases": []string{dbName}}, nil); err != nil {
		return nil, err
	}
	_ = s.store.SaveDBUser(ctx, c.ID, dbName, []string{dbName})
	for _, kv := range [][2]string{{"DB_NAME", dbName}, {"DB_USER", dbName}, {"DB_PASSWORD", pw}} {
		if _, err := s.wpcli(ctx, by, c.Username, st.DocRoot, pw, "config", "set", kv[0], kv[1]); err != nil {
			return nil, err
		}
	}
	stg := &store.WPInstall{SiteID: st.ID, Path: st.DocRoot, DBName: dbName, AdminUser: live.AdminUser, Version: live.Version, StagingOf: &live.ID}
	if err := s.copyDatabase(ctx, by, c, live, stg, siteURL(liveSite), siteURL(st)); err != nil {
		return nil, err
	}
	// staging is not for search engines
	_, _ = s.wpcli(ctx, by, c.Username, st.DocRoot, "", "option", "update", "blog_public", "0")
	if err := s.store.AddWPInstall(ctx, stg); err != nil {
		return nil, err
	}
	finished = true
	_ = s.applySite(ctx, by, st, false)
	s.kickCerts()
	return s.store.WPInstallByID(ctx, stg.ID)
}

// pushStaging copies the staging site over the live one (files except
// wp-config.php, and the database), after a snapshot of the live site.
func (s *Server) pushStaging(ctx context.Context, by string, c *store.Customer, stg *store.WPInstall) error {
	if stg.StagingOf == nil {
		return errors.New("this is not a staging copy")
	}
	live, err := s.store.WPInstallByID(ctx, *stg.StagingOf)
	if err != nil {
		return err
	}
	snap, err := s.snapshotWP(ctx, by, c, live, noteBeforePush)
	if err != nil {
		return err
	}
	liveSite, err := s.store.SiteByID(ctx, live.SiteID)
	if err != nil {
		return err
	}
	stgSite, err := s.store.SiteByID(ctx, stg.SiteID)
	if err != nil {
		return err
	}
	if err := s.call(ctx, by, "site.copy", map[string]any{"account": c.Username, "from": stg.Path, "to": live.Path, "keep": []string{"wp-config.php"}}, nil); err != nil {
		return err
	}
	if err := s.copyDatabase(ctx, by, c, stg, live, siteURL(stgSite), siteURL(liveSite)); err != nil {
		// the live database may be empty or half imported now: the
		// snapshot from just before brings the live site back whole
		s.log.Warn("push from staging: database copy failed, restoring the snapshot", "site", liveSite.Domain, "err", err)
		if rerr := s.call(context.WithoutCancel(ctx), by, "wp.restore", map[string]string{"account": c.Username, "path": live.Path, "name": snap}, nil); rerr != nil {
			return fmt.Errorf("the database could not be copied (%s) and the snapshot from before could not be restored (%s); restore it by hand below", storeErr(err), storeErr(rerr))
		}
		_ = s.call(ctx, by, "site.cache.purge", map[string]any{"account": c.Username, "id": live.SiteID}, nil)
		return fmt.Errorf("the database could not be copied, so the live site was restored from the snapshot made just before: %s", storeErr(err))
	}
	_, _ = s.wpcli(ctx, by, c.Username, live.Path, "", "option", "update", "blog_public", "1")
	_ = s.call(ctx, by, "site.cache.purge", map[string]any{"account": c.Username, "id": live.SiteID}, nil)
	_ = s.checkWP(ctx, by, c.Username, live)
	return nil
}

func (s *Server) handleStagingCreate(w http.ResponseWriter, r *http.Request) {
	c := s.me(w, r)
	if c == nil {
		return
	}
	in := s.myWP(w, r, c)
	if in == nil {
		return
	}
	back := "/wordpress/" + strconv.FormatInt(in.ID, 10)
	stg, err := s.createStaging(r.Context(), actor(r), c, in)
	if err != nil {
		s.redirectErr(w, r, back, storeErr(err))
		return
	}
	s.audit(r, "wp.staging", "site:"+in.Domain, "staging copy on %s", stg.Domain)
	s.redirect(w, r, "/wordpress/"+strconv.FormatInt(stg.ID, 10), "The staging copy is ready.")
}

func (s *Server) handleStagingPush(w http.ResponseWriter, r *http.Request) {
	c := s.me(w, r)
	if c == nil {
		return
	}
	in := s.myWP(w, r, c)
	if in == nil {
		return
	}
	back := "/wordpress/" + strconv.FormatInt(in.ID, 10)
	if err := s.pushStaging(r.Context(), actor(r), c, in); err != nil {
		s.redirectErr(w, r, back, storeErr(err))
		return
	}
	s.audit(r, "wp.push", "site:"+in.Domain, "staging pushed to live (snapshot made first)")
	s.redirect(w, r, "/wordpress/"+strconv.FormatInt(*in.StagingOf, 10), "The staging copy is live now. A snapshot from before is listed below.")
}

// dropStagingRecord removes the A record createStaging added for the
// staging name (the same name pointing at this server; a record the
// customer changed stays). Up to 0.9.4 it stayed behind (found on h1), a
// name of the customer pointing at this server without a website.
func (s *Server) dropStagingRecord(ctx context.Context, by string, c *store.Customer, domain string) {
	z, err := s.store.ZoneFor(ctx, domain)
	if err != nil || z.CustomerID != c.ID {
		return
	}
	ip := s.hostingSettings(ctx).IPv4
	rel := hosting.RelName(domain+".", z.Name)
	recs, err := s.store.Records(ctx, z.ID)
	if err != nil {
		return
	}
	dropped := false
	for _, rec := range recs {
		if rec.Name == rel && rec.Type == "A" && rec.Content == ip && rec.Owner == "" {
			if s.store.DeleteRecord(ctx, z.ID, rec.ID) == nil {
				dropped = true
			}
		}
	}
	if dropped {
		_ = s.applyZone(ctx, by, z)
	}
}

func (s *Server) handleStagingDelete(w http.ResponseWriter, r *http.Request) {
	c := s.me(w, r)
	if c == nil {
		return
	}
	in := s.myWP(w, r, c)
	if in == nil {
		return
	}
	if in.StagingOf == nil {
		s.redirectErr(w, r, "/wordpress/"+strconv.FormatInt(in.ID, 10), "This is not a staging copy.")
		return
	}
	x, err := s.store.SiteByID(r.Context(), in.SiteID)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	args := map[string]any{"account": c.Username, "id": x.ID, "remove_files": hosting.SiteDir(x.Domain)}
	if usedBy, err := s.folderUsedBy(r.Context(), x); err != nil || usedBy != "" {
		delete(args, "remove_files") // another website serves a folder inside it
	}
	if err := s.deleteSite(r.Context(), actor(r), x, args); err != nil && !errors.Is(err, errSiteRowKept) {
		s.redirectErr(w, r, "/wordpress/"+strconv.FormatInt(in.ID, 10), storeErr(err))
		return
	}
	s.dropStagingRecord(r.Context(), actor(r), c, x.Domain)
	if in.DBName != "" {
		_ = s.call(r.Context(), actor(r), "db.drop", map[string]string{"account": c.Username, "name": in.DBName}, nil)
		_ = s.call(r.Context(), actor(r), "db.user.drop", map[string]string{"account": c.Username, "user": in.DBName}, nil)
		_ = s.store.DeleteDatabase(r.Context(), c.ID, in.DBName)
		_ = s.store.DeleteDBUser(r.Context(), c.ID, in.DBName)
	}
	s.audit(r, "wp.staging.delete", "site:"+x.Domain, "staging copy deleted")
	s.redirect(w, r, "/wordpress/"+strconv.FormatInt(*in.StagingOf, 10), "The staging copy was deleted.")
}
