package helper

import (
	"strings"
	"testing"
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
