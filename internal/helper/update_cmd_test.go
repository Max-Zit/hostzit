package helper

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/max-zit/hostzit/internal/update"
)

// The panel update must wait for the dpkg lock (Debian's automatic updates
// right after the first start held it in the 0.9.1 → 0.9.2 upgrade test),
// keep changed configuration files and install the downloaded file.
func TestUpdateCommandWaitsForTheLock(t *testing.T) {
	c := strings.Join(updateCommand("hostzit-update-0-9-3", "/var/cache/hostzit/update/hostzit_0.9.3_amd64.deb", false), " ")
	for _, want := range []string{
		"--unit=hostzit-update-0-9-3",
		"--setenv=DEBIAN_FRONTEND=noninteractive",
		" apt-get -y ",
		"-o DPkg::Lock::Timeout=1800",
		"-o Dpkg::Options::=--force-confdef",
		"-o Dpkg::Options::=--force-confold",
		" install /var/cache/hostzit/update/hostzit_0.9.3_amd64.deb",
	} {
		if !strings.Contains(c, want) {
			t.Errorf("update command %q lacks %q", c, want)
		}
	}
	if strings.Contains(c, "dpkg -i") || strings.Contains(c, " dpkg ") {
		t.Errorf("update command still calls dpkg directly: %q", c)
	}
}

// The helper decides "newer" from the installed package, not from the
// version the panel sends: a panel that is taken over must not install an
// old signed release. Downgrades only from a development build.
func TestUpdateOnlyNewerThanInstalled(t *testing.T) {
	h, fr, _, _ := newTest(t)
	fr.out = map[string]string{"dpkg-query -W -f=${Version} hostzit": "0.11.0"}
	for v, ok := range map[string]bool{"0.10.4": false, "0.11.0": false, "0.11.1": true, "0.12.0": true} {
		down, err := h.updateAllowed(t.Context(), v)
		if (err == nil) != ok || down {
			t.Errorf("%s: allowed=%v downgrade=%v", v, err == nil, down)
		}
	}
	// the panel's "current" plays no part
	if r := call(t, h, "update.install", updateArgs{Version: "0.9.0", Current: "0.1.0"}); r.OK || !strings.Contains(r.Error, "not newer") {
		t.Fatalf("old release accepted: %+v", r)
	}
	fr.out["dpkg-query -W -f=${Version} hostzit"] = "0.12.0~dev+abc123"
	if down, err := h.updateAllowed(t.Context(), "0.11.0"); err != nil || !down {
		t.Fatalf("development build: %v %v", down, err)
	}
	fr.out["dpkg-query -W -f=${Version} hostzit"] = ""
	if _, err := h.updateAllowed(t.Context(), "0.12.0"); err == nil {
		t.Fatal("unknown installed version accepted")
	}
	if c := strings.Join(updateCommand("u", "p.deb", false), " "); strings.Contains(c, "--allow-downgrades") {
		t.Fatalf("downgrades allowed: %q", c)
	}
	if c := strings.Join(updateCommand("u", "p.deb", true), " "); !strings.Contains(c, "--allow-downgrades") {
		t.Fatalf("development build cannot go back: %q", c)
	}
}

// A candidate a mirror offers on the testing channel (in <source>/testing)
// is fetched from there: the install gets past the signed manifest of the
// asked version (and stops here only because the test manifest has no
// package).
func TestUpdateInstallMirrorTesting(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	old := update.TrustedKeys
	update.TrustedKeys = []string{base64.StdEncoding.EncodeToString(pub)}
	t.Cleanup(func() { update.TrustedKeys = old })
	dir := t.TempDir()
	put := func(sub, v string) {
		d := filepath.Join(dir, sub)
		_ = os.MkdirAll(d, 0o700)
		raw, _ := json.Marshal(update.Manifest{Product: "hostzit", Version: v})
		_ = os.WriteFile(filepath.Join(d, "manifest.json"), raw, 0o600)
		_ = os.WriteFile(filepath.Join(d, "manifest.json.sig"), update.Sign(raw, priv), 0o600)
	}
	put("", "0.5.0")
	put("testing", "0.5.1")
	src := "file://" + filepath.ToSlash(dir)
	if !validSource(src) {
		t.Skip("the temporary folder is no file:/// address here")
	}
	h, fr, _, _ := newTest(t)
	fr.out = map[string]string{"dpkg-query -W -f=${Version} hostzit": "0.5.0"}
	r := call(t, h, "update.install", updateArgs{Source: src, Channel: "testing", Version: "0.5.1"})
	if r.OK || !strings.Contains(r.Error, "no package for this server") {
		t.Fatalf("candidate of the mirror: %+v", r)
	}
	// on the official channel the candidate is not offered
	r = call(t, h, "update.install", updateArgs{Source: src, Channel: "official", Version: "0.5.1"})
	if r.OK || !strings.Contains(r.Error, "could not be verified") {
		t.Fatalf("official channel: %+v", r)
	}
}
