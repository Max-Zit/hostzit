package helper

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/max-zit/hostzit/internal/update"
)

// Self-update: the helper fetches the release manifest, checks its
// signature against the release keys built into this program (the panel
// has no say in that), downloads the Debian package, checks its SHA-256,
// saves the panel database and installs the package.

// UpdateCache keeps downloaded packages and database dumps.
const UpdateCache = "/var/cache/hostzit"

type updateArgs struct {
	Source  string `json:"source"`  // "" = the official releases on GitHub
	Channel string `json:"channel"` // official or testing
	Version string `json:"version"` // to install ("" = only check)
	Current string `json:"current"` // the running version
}

func validSource(s string) bool {
	return s == "" || (strings.HasPrefix(s, "https://") || strings.HasPrefix(s, "file:///")) && !strings.ContainsAny(s, " \r\n\"'`<>") && len(s) < 300
}

// updateCheck reports the newest release of a channel.
func (h *Helper) updateCheck(ctx context.Context, a updateArgs) (any, error) {
	if !validSource(a.Source) {
		return nil, userErr("invalid update source")
	}
	src := a.Source
	if src == "" {
		src = update.DefaultSource
	}
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	m, err := update.Latest(ctx, &http.Client{Timeout: time.Minute}, src, a.Channel)
	if err != nil {
		return nil, userErr("no release information: " + err.Error())
	}
	return map[string]any{"version": m.Version, "released": m.Released, "notes": m.Notes, "newer": a.Current == "" || update.Newer(m.Version, a.Current)}, nil
}

// updateInstall installs a signed release.
func (h *Helper) updateInstall(ctx context.Context, a updateArgs) (any, error) {
	if !validSource(a.Source) || a.Version == "" || !update.SafeName(a.Version) {
		return nil, userErr("invalid update request")
	}
	// The installed version comes from dpkg, not from the panel: a panel
	// that is taken over could otherwise send a made-up "current" version
	// and install an old signed release with known holes.
	downgrade, err := h.updateAllowed(ctx, a.Version)
	if err != nil {
		return nil, err
	}
	src := a.Source
	if src == "" {
		src = update.DefaultSource
	}
	hc := &http.Client{Timeout: 10 * time.Minute}
	// the candidates of a mirror's testing channel are in <source>/testing,
	// where updateCheck (update.Latest) found them
	m, src, err := update.FetchChannel(ctx, hc, src, a.Channel, a.Version)
	if err != nil {
		return nil, userErr("the release could not be verified: " + err.Error())
	}
	if m.Version != a.Version {
		if _, err := h.updateAllowed(ctx, m.Version); err != nil {
			return nil, err
		}
	}
	f := m.Find("server", "deb", "linux-"+runtime.GOARCH)
	if f == nil {
		return nil, userErr("the release has no package for this server")
	}
	if err := os.MkdirAll(UpdateCache, 0o700); err != nil {
		return nil, err
	}
	pkg := filepath.Join(UpdateCache, f.Name)
	if err := update.Download(ctx, hc, src, m.Version, *f, pkg); err != nil {
		return nil, userErr("download: " + err.Error())
	}
	// the panel database first, so a failed update can go back
	dump := filepath.Join(UpdateCache, "hostzit-db-before-"+m.Version+".sql")
	df, err := os.OpenFile(dump, os.O_CREATE|os.O_TRUNC|os.O_WRONLY|noFollowFile, 0o600) // #nosec G304 -- root-only cache, checked version
	if err != nil {
		return nil, err
	}
	out, err := runToFile(ctx, df, "runuser", "-u", "postgres", "--", "pg_dump", "hostzit")
	_ = df.Close()
	if err != nil {
		return nil, fmt.Errorf("database backup: %v %s", err, tail(out, 200))
	}
	pruneDBDumps(UpdateCache, keepDBDumps)
	// dpkg runs in a unit of its own: the package restarts the helper and the
	// panel, which must not stop the installation itself
	unit := "hostzit-update-" + strings.ReplaceAll(m.Version, ".", "-")
	if out, err := h.Sys.Run(ctx, nil, "systemd-run", updateCommand(unit, pkg, downgrade)...); err != nil {
		return nil, fmt.Errorf("install: %v %s", err, tail(string(out), 400))
	}
	h.logf("update to %s started (%s)", m.Version, unit)
	return map[string]string{"version": m.Version, "started": "yes"}, nil
}

// updateAllowed checks a release against the installed package (dpkg):
// only newer releases, except on a development build (a version with
// "dev", made by packaging/qa), which may go to any release; downgrade
// reports that case.
func (h *Helper) updateAllowed(ctx context.Context, version string) (downgrade bool, err error) {
	out, err := h.Sys.Run(ctx, nil, "dpkg-query", "-W", "-f=${Version}", "hostzit")
	cur := strings.TrimSpace(string(out))
	if err != nil || cur == "" {
		return false, userErr("the installed version of HostZit could not be read")
	}
	if strings.Contains(cur, "dev") {
		return true, nil
	}
	if !update.Newer(version, cur) {
		return false, userErr("this version is not newer than the installed one (" + cur + ")")
	}
	return false, nil
}

// updateCommand is the systemd-run command line of a panel update. apt-get
// installs the downloaded package (and a new dependency, if any) and waits
// up to 30 minutes while Debian's automatic updates hold the dpkg lock;
// plain dpkg gave up at once ("dpkg frontend lock was locked"). The
// configuration files the administrator changed are kept: without
// --force-confold dpkg asks, gets no answer and leaves the package
// unpacked but not set up. --allow-downgrades only when the helper found a
// development build installed (updateAllowed); otherwise apt refuses an
// older package too.
func updateCommand(unit, pkg string, downgrade bool) []string {
	args := []string{"--unit=" + unit, "--collect", "--on-active=2", "--setenv=DEBIAN_FRONTEND=noninteractive",
		"apt-get", "-y", "-q"}
	if downgrade {
		args = append(args, "--allow-downgrades")
	}
	return append(args, "-o", "DPkg::Lock::Timeout=1800",
		"-o", "Dpkg::Options::=--force-confdef", "-o", "Dpkg::Options::=--force-confold",
		"install", pkg)
}

// updateState reports whether the installed package is completely set up
// (an update that stopped half-way leaves it "unpacked").
func (h *Helper) updateState(ctx context.Context, _ struct{}) (any, error) {
	out, err := h.Sys.Run(ctx, nil, "dpkg-query", "-W", "-f=${Status}", "hostzit")
	st := strings.TrimSpace(string(out))
	return map[string]bool{"unfinished": err == nil && st != "" && st != "install ok installed"}, nil
}

// keepDBDumps: the panel database dumps made before updates that stay in
// UpdateCache (the newest, for going back after a failed update).
const keepDBDumps = 2

// pruneDBDumps deletes all but the newest keep hostzit-db-before-*.sql in
// dir (they were never deleted: one full panel database per update).
func pruneDBDumps(dir string, keep int) {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	type dump struct {
		name string
		mod  time.Time
	}
	var dumps []dump
	for _, e := range ents {
		if !e.Type().IsRegular() || !strings.HasPrefix(e.Name(), "hostzit-db-before-") || !strings.HasSuffix(e.Name(), ".sql") {
			continue
		}
		if fi, err := e.Info(); err == nil {
			dumps = append(dumps, dump{e.Name(), fi.ModTime()})
		}
	}
	sort.Slice(dumps, func(i, j int) bool {
		if !dumps[i].mod.Equal(dumps[j].mod) {
			return dumps[i].mod.After(dumps[j].mod)
		}
		return dumps[i].name > dumps[j].name
	})
	for i := keep; i < len(dumps); i++ {
		_ = os.Remove(filepath.Join(dir, dumps[i].name))
	}
}
