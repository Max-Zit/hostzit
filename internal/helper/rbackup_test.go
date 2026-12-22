package helper

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCleanRel(t *testing.T) {
	for in, want := range map[string]string{"": "", "/": "", "sites/a": "sites/a", "/sites//a/": "sites/a", "a/./b": "a/b"} {
		if got, err := cleanRel(in); err != nil || got != want {
			t.Errorf("cleanRel(%q) = %q, %v", in, got, err)
		}
	}
	for _, bad := range []string{"..", "../etc", "a/../../b"} {
		if _, err := cleanRel(bad); err == nil {
			t.Errorf("cleanRel(%q) accepted", bad)
		}
	}
}

func TestResticCmd(t *testing.T) {
	h := New(&OS{Root: t.TempDir(), Runner: nil})
	argv, err := h.resticCmd(RemoteDest{Type: "local", Path: "/var/backups/hostzit"}, "snapshots")
	if err != nil || !strings.Contains(strings.Join(argv, " "), "--repo /var/backups/hostzit/restic snapshots") {
		t.Fatalf("local: %v %v", argv, err)
	}
	argv, _ = h.resticCmd(RemoteDest{Type: "sftp", Host: "b.example", User: "u", Key: "k", Path: "hz", Port: 2222})
	j := strings.Join(argv, " ")
	if !strings.Contains(j, "sftp:u@b.example:hz/restic") || !strings.Contains(j, "-p 2222") || !strings.Contains(j, "StrictHostKeyChecking=accept-new") {
		t.Fatalf("sftp: %s", j)
	}
	argv, _ = h.resticCmd(RemoteDest{Type: "s3", Bucket: "bk", AccessKey: "a", SecretKey: "s", Path: "p"})
	if j := strings.Join(argv, " "); !strings.Contains(j, "s3:https://s3.amazonaws.com/bk/p/restic") || !strings.Contains(j, "AWS_SECRET_ACCESS_KEY=s") {
		t.Fatalf("s3: %s", j)
	}
	for _, bad := range []RemoteDest{{Type: "local", Path: "/"}, {Type: "local", Path: "/home/x"}, {Type: "local", Path: "/./home"}, {Type: "local", Path: "//home/x"}, {Type: "local", Path: "/a/../home"}, {Type: "local", Path: "/var/lib/hostzit"}, {Type: "local", Path: "/var/lib/hostzit/tmp"}, {Type: "local", Path: "/./var/lib/hostzit/cages"}, {Type: "local", Path: "/var/spool/hostzit"}, {Type: "local", Path: "/var/spool/hostzit/shop"}, {Type: "local", Path: "/tmp/b"}, {Type: "local", Path: "/var/tmp"}, {Type: "local", Path: "/dev/shm/b"}, {Type: "local", Path: "/run/b"}, {Type: "local", Path: "/home2/b"}, {Type: "sftp", Host: "h", User: "u"}, {Type: "s3", Bucket: "b"}, {Type: "ftp"}} {
		if _, err := h.resticCmd(bad); err == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
}

// A restore point made before the first nightly round or test installs restic
// and prepares the repository first (0.9.2 candidate: "restic: No such file").
func TestRestorePointPreparesRestic(t *testing.T) {
	h, fr, _, _ := newTest(t)
	dest := RemoteDest{Type: "local", Path: "/var/backups/hostzit"}
	if r := call(t, h, "rbackup.points", map[string]any{"dest": dest, "account": "shop"}); !r.OK || fr.has("restic") {
		t.Fatalf("points without restic: %+v %v", r, fr.calls)
	}
	fr.fail["--tag"] = true // stop at the backup itself
	call(t, h, "rbackup.run", map[string]any{"dest": dest, "account": "shop"})
	apt, first := -1, -1
	for i, c := range fr.calls {
		if apt < 0 && strings.Contains(c, "apt-get") && strings.HasSuffix(c, "install restic") {
			apt = i
		}
		if first < 0 && strings.Contains(c, "restic --repo") {
			first = i
		}
	}
	if apt < 0 || first < 0 || apt > first {
		t.Fatalf("restic not installed before use (apt %d, first restic %d): %v", apt, first, fr.calls)
	}
}

// restic splits sftp.command like a shell: a user or server starting with
// "-" (or holding spaces) became an ssh option such as ProxyCommand.
func TestSFTPTargetChecked(t *testing.T) {
	for _, ok := range [][2]string{{"backup", "nas.example.com"}, {"u_1.x-y", "192.0.2.7"}, {"b", "2001:db8::1"}, {"backup", "nas"}} {
		if err := ValidSFTPTarget(ok[0], ok[1]); err != nil {
			t.Errorf("%v refused: %v", ok, err)
		}
	}
	for _, bad := range [][2]string{{"-oProxyCommand=touch /x", "nas"}, {"backup", "-oProxyCommand=sh"}, {"a b", "nas"}, {"backup", "nas -oX=y"},
		{"backup", "-nas"}, {"backup", "fe80::1%eth0"}, {"", "nas"}, {"backup", ""}, {"backup", "nas;id"}, {"u@x", "nas"}} {
		if ValidSFTPTarget(bad[0], bad[1]) == nil {
			t.Errorf("%q accepted", bad)
		}
		h, _, _, _ := newTest(t)
		if _, err := h.resticCmd(RemoteDest{Type: "sftp", User: bad[0], Host: bad[1], Key: "k"}); err == nil {
			t.Errorf("restic command built for %q", bad)
		}
	}
}

// A local backup folder that is (or lies below) a link into a refused
// folder is refused like the folder itself.
func TestResticCmdLocalLinks(t *testing.T) {
	root := t.TempDir()
	h := New(&OS{Root: root})
	for _, d := range []string{"home/shop", "var/lib/hostzit/cages", "srv/real", "mnt"} {
		_ = os.MkdirAll(filepath.Join(root, d), 0o755)
	}
	if err := os.Symlink(filepath.Join("..", "home", "shop"), filepath.Join(root, "srv", "shop")); err != nil {
		t.Skip("no symbolic links here:", err)
	}
	_ = os.Symlink(filepath.Join("..", "var", "lib", "hostzit"), filepath.Join(root, "mnt", "hz"))
	_ = os.Symlink("real", filepath.Join(root, "srv", "fine"))
	for _, bad := range []string{"/srv/shop", "/srv/shop/backups", "/srv/shop/new/deeper", "/mnt/hz/cages", "/mnt/hz/not-yet"} {
		if _, err := h.resticCmd(RemoteDest{Type: "local", Path: bad}); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
	for _, good := range []string{"/srv/fine", "/srv/fine/new", "/srv/real", "/var/backups/hostzit"} {
		if _, err := h.resticCmd(RemoteDest{Type: "local", Path: good}); err != nil {
			t.Errorf("%s refused: %v", good, err)
		}
	}
}
