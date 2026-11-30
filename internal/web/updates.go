package web

import (
	"context"
	"net/http"
	"strings"
	"time"

	"github.com/max-zit/hostzit/internal/update"
)

// Updates: signed releases checked and installed by the helper.

const (
	settingUpdates = "updates"
	// settingUpdateCheck keeps the result of the last release check
	// (automatic or manual), so a restart neither forgets a newer release
	// nor checks again before updateCheckEvery has passed.
	settingUpdateCheck = "update_check"
)

// The panel reads the release source every updateCheckEvery, counted from
// the last check (automatic or manual, also one before a restart);
// updateStartDelay lets the panel start first. Variables for tests.
var (
	updateCheckEvery = 6 * time.Hour
	updateStartDelay = time.Minute
)

// updateNoticePause is how long the × hides the update notice for a user.
const updateNoticePause = 5 * 24 * time.Hour

// UpdateSettings choose where releases come from.
type UpdateSettings struct {
	Channel string `json:"channel"` // official or testing
	Source  string `json:"source"`  // "" = GitHub; a mirror or file:// for tests
	// NoAutoCheck stops the release check every six hours (default on);
	// the check on the Updates page still works.
	NoAutoCheck bool `json:"no_auto_check,omitempty"`
}

// updateCheck is the result of the last release check.
type updateCheck struct {
	Time    time.Time `json:"time"`
	Channel string    `json:"channel"`
	Version string    `json:"version,omitempty"` // the newest release found
	Notes   string    `json:"notes,omitempty"`
	Err     string    `json:"err,omitempty"`
}

func init() {
	adminExtra = append(adminExtra, func(s *Server, mux *http.ServeMux, app, write, admin func(string, http.HandlerFunc)) {
		admin("GET /settings/updates", s.handleUpdates)
		admin("POST /settings/updates", s.handleUpdatesSave)
		admin("POST /settings/updates/install", s.handleUpdateInstall)
		admin("POST /settings/updates/hide-notice", s.handleUpdateNoticeHide)
	})
}

type updatesData struct {
	U       UpdateSettings
	Latest  map[string]any
	Err     string
	Current string
	// Last is the last release check (nil: none yet).
	Last *updateCheck
	// Unfinished: the last update stopped before the package was set up
	Unfinished bool
}

func (s *Server) updateSettings(ctx context.Context) UpdateSettings {
	u := UpdateSettings{Channel: "official"}
	_ = s.store.GetSetting(ctx, settingUpdates, &u)
	return u
}

// lastUpdateCheck is the stored result of the last release check, or nil.
func (s *Server) lastUpdateCheck(ctx context.Context) *updateCheck {
	var c updateCheck
	if err := s.store.GetSetting(ctx, settingUpdateCheck, &c); err != nil || c.Time.IsZero() {
		return nil
	}
	return &c
}

// checkRelease asks for the newest signed release of the configured source
// and channel and keeps the result. A failed check keeps the release found
// before, so a short outage does not hide a pending update.
func (s *Server) checkRelease(ctx context.Context, by string) (map[string]any, error) {
	u := s.updateSettings(ctx)
	var latest map[string]any
	var err error
	if s.releaseCheck != nil {
		latest, err = s.releaseCheck(ctx, u, s.Version)
	} else {
		cctx, cancel := context.WithTimeout(ctx, 90*time.Second)
		defer cancel()
		err = s.call(cctx, by, "update.check", map[string]string{"source": u.Source, "channel": u.Channel, "current": s.Version}, &latest)
	}
	c := updateCheck{Time: s.now(), Channel: u.Channel}
	if err != nil {
		c.Err = storeErr(err)
		if prev := s.lastUpdateCheck(ctx); prev != nil && prev.Channel == u.Channel {
			c.Version, c.Notes = prev.Version, prev.Notes
		}
	} else {
		c.Version, _ = latest["version"].(string)
		c.Notes, _ = latest["notes"].(string)
	}
	if serr := s.store.SetSetting(ctx, settingUpdateCheck, c); serr != nil {
		s.log.Warn("save release check", "err", serr)
	}
	return latest, err
}

// autoCheckRelease runs the release check when it is due: every
// updateCheckEvery since the last check, unless switched off.
func (s *Server) autoCheckRelease(ctx context.Context) {
	if s.updateSettings(ctx).NoAutoCheck {
		return
	}
	if last := s.lastUpdateCheck(ctx); last != nil && s.now().Sub(last.Time) < updateCheckEvery {
		return
	}
	if !s.checkingRelease.CompareAndSwap(false, true) {
		return
	}
	defer s.checkingRelease.Store(false)
	if _, err := s.checkRelease(ctx, "system"); err != nil {
		s.log.Warn("release check", "err", err)
	}
}

// availableRelease is the newer release the last check found ("" = none).
// It is only offered for the channel that is configured now.
func (s *Server) availableRelease(ctx context.Context) string {
	c := s.lastUpdateCheck(ctx)
	if c == nil || c.Version == "" || c.Channel != s.updateSettings(ctx).Channel || !update.Newer(c.Version, s.Version) {
		return ""
	}
	return c.Version
}

// updateNotice is the "new version" notice at the top of the admin pages.
type updateNotice struct {
	Version   string
	Installed string
	NotesURL  string
}

// releaseNotesURL is the public page of a release.
func releaseNotesURL(version string) string {
	return "https://github.com/Max-Zit/hostzit/releases/tag/v" + version
}

// showUpdateNotice decides whether a release is shown to a user who hid
// the notice for hiddenVersion until hiddenUntil.
func showUpdateNotice(available, hiddenVersion string, hiddenUntil *time.Time, now time.Time) bool {
	switch {
	case available == "":
		return false
	case hiddenVersion == "" || hiddenUntil == nil:
		return true
	case update.Newer(available, hiddenVersion):
		return true
	default:
		return !now.Before(*hiddenUntil)
	}
}

// updateNoticeFor returns the notice for the page, or nil. Only
// administrators (who may install updates) in the admin panel see it, and
// not on the Updates page itself.
func (s *Server) updateNoticeFor(r *http.Request, p *Page) *updateNotice {
	if p.User == nil || !p.User.IsAdmin() || panelOf(r) != PanelAdmin || r.URL.Path == "/settings/updates" {
		return nil
	}
	v := s.availableRelease(r.Context())
	if v == "" {
		return nil
	}
	hv, until, err := s.store.UpdateNoticeHidden(r.Context(), p.User.ID)
	if err != nil {
		hv, until = "", nil
	}
	if !showUpdateNotice(v, hv, until, s.now()) {
		return nil
	}
	return &updateNotice{Version: v, Installed: s.Version, NotesURL: releaseNotesURL(v)}
}

// handleUpdateNoticeHide hides the notice for this user for five days and
// returns to the page it was on.
func (s *Server) handleUpdateNoticeHide(w http.ResponseWriter, r *http.Request) {
	if u, v := userFrom(r), s.availableRelease(r.Context()); u != nil && v != "" {
		if err := s.store.HideUpdateNotice(r.Context(), u.ID, v, s.now().Add(updateNoticePause)); err != nil {
			s.serverError(w, r, err)
			return
		}
	}
	back := "/"
	if ref, err := urlPath(r.Referer()); err == nil {
		back = safeNext(ref)
	}
	http.Redirect(w, r, back, http.StatusSeeOther)
}

func (s *Server) handleUpdates(w http.ResponseWriter, r *http.Request) {
	u := s.updateSettings(r.Context())
	d := &updatesData{U: u, Current: s.Version}
	var st struct {
		Unfinished bool `json:"unfinished"`
	}
	if s.call(r.Context(), actor(r), "update.state", nil, &st) == nil {
		d.Unfinished = st.Unfinished
	}
	if r.FormValue("check") != "" {
		latest, err := s.checkRelease(r.Context(), actor(r))
		if err != nil {
			d.Err = storeErr(err)
		} else {
			d.Latest = latest
		}
	} else if c := s.lastUpdateCheck(r.Context()); c != nil && c.Err == "" && c.Version != "" && c.Channel == u.Channel {
		// the result of the last check, so a newer release shown in the
		// notice can be installed here without checking again
		d.Latest = map[string]any{"version": c.Version, "notes": c.Notes, "newer": update.Newer(c.Version, s.Version)}
	}
	d.Last = s.lastUpdateCheck(r.Context())
	s.render(w, r, http.StatusOK, "updates", &Page{Title: "Updates", Nav: "settings", Data: d})
}

func (s *Server) handleUpdatesSave(w http.ResponseWriter, r *http.Request) {
	u := UpdateSettings{Channel: r.FormValue("channel"), Source: strings.TrimSpace(r.FormValue("source")), NoAutoCheck: r.FormValue("auto_check") != "on"}
	if u.Channel != "testing" {
		u.Channel = "official"
	}
	if u.Source != "" && !strings.HasPrefix(u.Source, "https://") && !strings.HasPrefix(u.Source, "file:///") {
		s.redirectErr(w, r, "/settings/updates", "The update source must start with https://")
		return
	}
	if err := s.store.SetSetting(r.Context(), settingUpdates, u); err != nil {
		s.serverError(w, r, err)
		return
	}
	s.audit(r, "settings.updates", "settings", "channel %s, source %q, automatic check %v", u.Channel, u.Source, !u.NoAutoCheck)
	s.redirect(w, r, "/settings/updates?check=1", "Saved.")
}

func (s *Server) handleUpdateInstall(w http.ResponseWriter, r *http.Request) {
	u := s.updateSettings(r.Context())
	v := strings.TrimSpace(r.FormValue("version"))
	var res map[string]string
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Minute)
	defer cancel()
	s.audit(r, "update.install", "server", "installing %s (channel %s)", v, u.Channel)
	if err := s.call(ctx, actor(r), "update.install", map[string]string{"source": u.Source, "channel": u.Channel, "version": v, "current": s.Version}, &res); err != nil {
		s.redirectErr(w, r, "/settings/updates", storeErr(err))
		return
	}
	s.redirect(w, r, "/settings/updates", "The new version is being installed; the panel restarts in a moment. Reload the page in a minute.")
}
