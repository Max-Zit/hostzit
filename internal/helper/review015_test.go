package helper

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// wpTest is account shop with a WordPress site and a snapshot.
func wpTest(t *testing.T) (*Helper, *fakeRun, string) {
	t.Helper()
	h, fr, root, _ := newTest(t)
	_ = os.MkdirAll(filepath.Join(root, "var/lib/hostzit/cages/shop/.hz"), 0o755)
	_ = os.MkdirAll(filepath.Join(root, "home/shop/sites/shop.test/public"), 0o755)
	return h, fr, root
}

var wpReq = snapArgs{Account: "shop", Path: "sites/shop.test/public", Name: "before-update-1"}

func steps(t *testing.T, fr *fakeRun, want ...string) {
	t.Helper()
	last := -1
	for _, s := range want {
		i := -1
		fr.mu.Lock()
		for j := last + 1; j < len(fr.calls); j++ {
			if strings.Contains(fr.calls[j], s) {
				i = j
				break
			}
		}
		fr.mu.Unlock()
		if i < 0 {
			t.Fatalf("step %q missing or out of order:\n%s", s, strings.Join(fr.calls, "\n"))
		}
		last = i
	}
}

// R-S10: a snapshot is unpacked beside the site and swapped in with mv -T;
// the old folder gets a name of its own and is removed only at the end.
func TestWPRestoreSwap(t *testing.T) {
	h, fr, _ := wpTest(t)
	if r := call(t, h, "wp.restore", wpReq); !r.OK {
		t.Fatal(r.Error)
	}
	steps(t, fr,
		"/usr/bin/mkdir -- /home/shop/sites/shop.test/public.hz-new-",
		"/usr/bin/tar -xzf /home/shop/backups/before-update-1.tar.gz -C /home/shop/sites/shop.test/public.hz-new-",
		"/usr/bin/mv -T -- /home/shop/sites/shop.test/public /home/shop/sites/shop.test/public.before-before-update-1-",
		"/usr/bin/mv -T -- /home/shop/sites/shop.test/public.hz-new-",
		"/usr/local/bin/wp --path=/home/shop/sites/shop.test/public --no-color db import /home/shop/sites/shop.test/public.hz-new-",
		"/usr/bin/rm -rf -- /home/shop/sites/shop.test/public.hz-new-",
		"/usr/bin/rm -rf -- /home/shop/sites/shop.test/public.before-before-update-1-")
	// never an rm -rf of a fixed aside name (an earlier restore's)
	if fr.has("rm -rf /home/shop/sites/shop.test/public.before-before-update-1 ") || regexp.MustCompile(`public\.before-before-update-1( |$)`).MatchString(strings.Join(fr.calls, "\n")) {
		t.Fatalf("fixed aside name used:\n%s", strings.Join(fr.calls, "\n"))
	}
}

// A full disk while unpacking changes nothing; a failed swap puts the site
// back; a failed database import keeps the old files.
func TestWPRestoreFailures(t *testing.T) {
	h, fr, _ := wpTest(t)
	fr.fail["/usr/bin/tar -xzf"] = true
	r := call(t, h, "wp.restore", wpReq)
	if r.OK || !strings.Contains(r.Error, "nothing was changed") || fr.has("/usr/bin/mv -T") {
		t.Fatalf("unpack failure: %+v\n%s", r, strings.Join(fr.calls, "\n"))
	}
	if !fr.has("/usr/bin/rm -rf -- /home/shop/sites/shop.test/public.hz-new-") {
		t.Fatal("the half unpacked copy stayed")
	}

	h, fr, _ = wpTest(t)
	fr.fail["/usr/bin/mv -T -- /home/shop/sites/shop.test/public.hz-new-"] = true
	if r := call(t, h, "wp.restore", wpReq); r.OK {
		t.Fatal("failed swap reported as done")
	}
	steps(t, fr, "/usr/bin/mv -T -- /home/shop/sites/shop.test/public /home/shop/sites/shop.test/public.before-",
		"/usr/bin/mv -T -- /home/shop/sites/shop.test/public.before-before-update-1-")

	h, fr, _ = wpTest(t)
	fr.fail["db import"] = true
	r = call(t, h, "wp.restore", wpReq)
	if r.OK || !strings.Contains(r.Error, "the files before the restore are in ~/sites/shop.test/public.before-before-update-1-") {
		t.Fatalf("db failure: %+v", r)
	}
	if fr.has("/usr/bin/rm -rf -- /home/shop/sites/shop.test/public.before-") {
		t.Fatal("the old files were removed after a failed database import")
	}
}

// The op's time is up: the way back still runs (its own context).
func TestWPRestoreRollbackAfterTimeout(t *testing.T) {
	h, fr, _ := wpTest(t)
	ctx, cancel := context.WithCancel(context.Background())
	o := h.Sys.(*OS)
	inner := o.Runner
	o.Runner = func(c context.Context, stdin []byte, name string, args ...string) ([]byte, error) {
		line := name + " " + strings.Join(args, " ")
		if strings.Contains(line, "mv -T -- /home/shop/sites/shop.test/public.hz-new-") {
			cancel() // OpTimeout reached during the swap
			_, _ = inner(c, stdin, name, args...)
			return nil, context.Canceled
		}
		if c.Err() != nil {
			return nil, c.Err()
		}
		return inner(c, stdin, name, args...)
	}
	raw, _ := json.Marshal(wpReq)
	if r := h.Do(ctx, Request{Op: "wp.restore", Args: raw}); r.OK {
		t.Fatal("done after the timeout")
	}
	steps(t, fr, "/usr/bin/mv -T -- /home/shop/sites/shop.test/public.before-before-update-1-", "/usr/bin/rm -rf -- /home/shop/sites/shop.test/public.hz-new-")
}

func writeArchive(t *testing.T, p string, files map[string][]byte) {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(zw)
	for name, b := range files {
		_ = tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(b)), Typeflag: tar.TypeReg})
		_, _ = tw.Write(b)
	}
	_ = tw.Close()
	_ = zw.Close()
	_ = os.MkdirAll(filepath.Dir(p), 0o700)
	if err := os.WriteFile(p, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
}

// R-S11: the manifest is read with a limit, not all into memory first.
func TestImportManifestLimit(t *testing.T) {
	h, fr, root, _ := newTest(t)
	dir := filepath.Join(root, "var/lib/hostzit/import")
	writeArchive(t, filepath.Join(dir, "hostzit-a.tar.gz"), map[string][]byte{"home.txt": []byte("x"), "hostzit-manifest.json": []byte(`{"product":"hostzit"}`)})
	writeArchive(t, filepath.Join(dir, "hostzit-big.tar.gz"), map[string][]byte{"hostzit-manifest.json": bytes.Repeat([]byte("a"), maxManifest+10)})
	writeArchive(t, filepath.Join(dir, "other.tar.gz"), map[string][]byte{"x": []byte("y")})
	r := call(t, h, "import.manifest", map[string]string{"file": "hostzit-a.tar.gz"})
	if !r.OK || !strings.Contains(string(r.Result), `{\"product\":\"hostzit\"}`) {
		t.Fatalf("manifest: %+v %s", r, r.Result)
	}
	if r := call(t, h, "import.manifest", map[string]string{"file": "hostzit-big.tar.gz"}); r.OK || !strings.Contains(r.Error, "too large") {
		t.Fatalf("big manifest: %+v", r)
	}
	if r := call(t, h, "import.manifest", map[string]string{"file": "other.tar.gz"}); !r.OK || !strings.Contains(string(r.Result), `"manifest":""`) {
		t.Fatalf("no manifest: %+v", r)
	}
	if fr.has("tar -xzOf") {
		t.Fatal("tar still reads the whole entry")
	}
}

// R-N10: archives go after an import, by hand, and after 30 days.
func TestImportArchivesDeleted(t *testing.T) {
	h, _, root, _ := newTest(t)
	// a test cannot set a change time: count the modification time only
	orig := importFileTime
	importFileTime = func(fi os.FileInfo) time.Time { return fi.ModTime() }
	t.Cleanup(func() { importFileTime = orig })
	dir := filepath.Join(root, "var/lib/hostzit/import")
	_ = os.MkdirAll(dir, 0o700)
	for _, n := range []string{"cpmove-shop.tar.gz", "hostzit-old.tar.gz", "hostzit-new.tar.gz", ".hostzit-x.tar.gz.part", "notes.txt"} {
		_ = os.WriteFile(filepath.Join(dir, n), []byte("x"), 0o600)
	}
	old := time.Now().Add(-31 * 24 * time.Hour)
	for _, n := range []string{"hostzit-old.tar.gz", ".hostzit-x.tar.gz.part", "notes.txt"} {
		_ = os.Chtimes(filepath.Join(dir, n), old, old)
	}
	if r := call(t, h, "import.delete", map[string]string{"file": "cpmove-shop.tar.gz"}); !r.OK {
		t.Fatal(r.Error)
	}
	for _, bad := range []string{"../etc/passwd", "x/../../y.tar.gz", "missing.tar.gz", ".hostzit-x.tar.gz.part"} {
		if r := call(t, h, "import.delete", map[string]string{"file": bad}); r.OK {
			t.Errorf("deleted %q", bad)
		}
	}
	if r := call(t, h, "import.prune", map[string]int{"days": ImportKeepDays}); !r.OK {
		t.Fatal(r.Error)
	}
	for n, want := range map[string]bool{"cpmove-shop.tar.gz": false, "hostzit-old.tar.gz": false, ".hostzit-x.tar.gz.part": false, "hostzit-new.tar.gz": true, "notes.txt": true} {
		_, err := os.Stat(filepath.Join(dir, n))
		if (err == nil) != want {
			t.Errorf("%s: present=%v, want %v", n, err == nil, want)
		}
	}
	if r := call(t, h, "import.prune", map[string]int{"days": 0}); r.OK {
		t.Fatal("0 days accepted")
	}
}

// R-N12: ~/backups is skipped, ~/backups-old and ~/backupsite are scanned.
func TestMalwareExclude(t *testing.T) {
	re := regexp.MustCompile(malwareExclude("/home/shop"))
	for p, skip := range map[string]bool{"/home/shop/backups": true, "/home/shop/backups/x": true, "/home/shop/backups-old": false,
		"/home/shop/backupsite": false, "/home/shop/sites/backups": false, "/home/shopx/backups": false} {
		if re.MatchString(p) != skip {
			t.Errorf("%s: skipped=%v", p, !skip)
		}
	}
}

// R-S6: overlapping networks are merged (nftables refuses them in an
// interval set), and a table nftables refuses never replaces firewall.nft.
func TestFirewallMergeAndCheck(t *testing.T) {
	got := MergeNets([]string{"192.0.2.7", "192.0.2.0/24", "198.51.100.1", "192.0.2.0/25", "2001:db8::/32", "2001:db8:1::1", "198.51.100.1/32", "203.0.113.0/24", "::ffff:192.0.2.9"})
	if strings.Join(got, " ") != "192.0.2.0/24 198.51.100.1 2001:db8::/32 203.0.113.0/24 ::ffff:192.0.2.9" {
		t.Fatalf("merged: %v", got)
	}
	h, fr, root, _ := newTest(t)
	if _, err := h.firewall(context.Background(), firewallArgs{Blocked: []string{"192.0.2.0/24", "192.0.2.7"}}); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(filepath.Join(root, "etc/hostzit/firewall.nft"))
	if !strings.Contains(string(b), "elements = { 192.0.2.0/24 }") {
		t.Fatalf("table:\n%s", b)
	}
	steps(t, fr, "nft -c -f /etc/hostzit/firewall.nft.new", "nft -f /etc/hostzit/firewall.nft")
	if _, err := os.Stat(filepath.Join(root, "etc/hostzit/firewall.nft.new")); !os.IsNotExist(err) {
		t.Fatal("the checked file stayed")
	}
	// nftables refuses the new table: the old file stays and nothing is loaded
	fr.fail["nft -c"] = true
	n := len(fr.calls)
	if _, err := h.firewall(context.Background(), firewallArgs{Blocked: []string{"198.51.100.0/24"}}); err == nil {
		t.Fatal("a refused table was accepted")
	}
	after, _ := os.ReadFile(filepath.Join(root, "etc/hostzit/firewall.nft"))
	if string(after) != string(b) {
		t.Fatal("firewall.nft was replaced by a table nftables refused")
	}
	for _, c := range fr.calls[n:] {
		if strings.HasPrefix(c, "nft -f") {
			t.Fatalf("loaded after a failed check: %v", fr.calls[n:])
		}
	}
}

// R-L1: EmailZit's local services are closed to the accounts only when
// EmailZit is on the server.
func TestFirewallEmailZitServices(t *testing.T) {
	h, _, root, _ := newTest(t)
	if p := h.localServicePorts(); len(p) != 1 {
		t.Fatalf("without EmailZit: %v", p)
	}
	_ = os.MkdirAll(filepath.Join(root, "usr/sbin"), 0o755)
	_ = os.WriteFile(filepath.Join(root, "usr/sbin/emailzit-sendmail"), []byte("x"), 0o755)
	got := h.localServicePorts()
	for _, p := range []int{8444, 11332, 11333, 11334, 6379, 10032} {
		if !slices.Contains(got, p) {
			t.Errorf("port %d open to accounts: %v", p, got)
		}
	}
}

// R-N11g: GoAccess runs as a throw-away user in a sandbox, never as root.
func TestGoAccessSandboxed(t *testing.T) {
	argv := goaccessArgv()
	j := strings.Join(argv, " ")
	if argv[0] != "systemd-run" || !strings.Contains(j, "--pipe") {
		t.Fatalf("not sandboxed: %s", j)
	}
	for _, p := range []string{"DynamicUser=yes", "PrivateNetwork=yes", "ProtectSystem=strict", "ProtectHome=yes", "InaccessiblePaths=-/var/lib -/var/log",
		"NoNewPrivileges=yes", "CapabilityBoundingSet=", "RestrictAddressFamilies=AF_UNIX", "RuntimeMaxSec=600", "MemoryMax="} {
		if !strings.Contains(j, "-p "+p) {
			t.Errorf("missing %s", p)
		}
	}
	if i := strings.Index(j, " -- /usr/bin/goaccess - "); i < 0 || !strings.HasSuffix(j, "-o json") {
		t.Fatalf("goaccess call: %s", j)
	}
}

// R-N9: SFTP archives check the host key against restic's known hosts:
// a new server is learned once, a changed key is refused.
func TestKnownHosts(t *testing.T) {
	file := filepath.Join(t.TempDir(), "known_hosts")
	k1 := testHostKey(t)
	k2 := testHostKey(t)
	addr := &net.TCPAddr{IP: net.ParseIP("192.0.2.5"), Port: 2222}
	if err := checkKnownHost(file, "backup.example:2222", addr, k1); err != nil {
		t.Fatalf("first connection: %v", err)
	}
	if err := checkKnownHost(file, "backup.example:2222", addr, k1); err != nil {
		t.Fatalf("same key: %v", err)
	}
	if err := checkKnownHost(file, "backup.example:2222", addr, k2); err == nil || !strings.Contains(err.Error(), "not the one") {
		t.Fatalf("changed key accepted: %v", err)
	}
	b, _ := os.ReadFile(file)
	if strings.Count(string(b), "\n") != 1 || !strings.HasPrefix(string(b), "[backup.example]:2222 ssh-ed25519 ") {
		t.Fatalf("file: %q", b)
	}
	if algos := knownHostAlgos(file, "backup.example:2222", addr); len(algos) != 1 || algos[0] != ssh.KeyAlgoED25519 {
		t.Fatalf("algorithms: %v", algos)
	}
	if algos := knownHostAlgos(file, "other.example:22", addr); len(algos) != 0 {
		t.Fatalf("algorithms of an unknown server: %v", algos)
	}
	// a line written by OpenSSH (port 22: no brackets) is honoured
	_ = os.WriteFile(file, []byte("nas.example "+strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k1)))+"\n"), 0o600)
	if err := checkKnownHost(file, "nas.example:22", addr, k2); err == nil {
		t.Fatal("a key other than the one ssh saved was accepted")
	}
	if err := checkKnownHost("", "nas.example:22", addr, k1); err == nil {
		t.Fatal("no file accepted")
	}
}

func testHostKey(t *testing.T) ssh.PublicKey {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	k, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// An archive copied with its old modification time kept (rsync -a,
// scp -p) is as new as the copy: import.prune keeps it.
func TestImportPruneKeepsFreshCopies(t *testing.T) {
	h, _, root, _ := newTest(t)
	dir := filepath.Join(root, "var/lib/hostzit/import")
	_ = os.MkdirAll(dir, 0o700)
	p := filepath.Join(dir, "cpmove-old.tar.gz")
	_ = os.WriteFile(p, []byte("x"), 0o600)
	old := time.Now().Add(-90 * 24 * time.Hour)
	_ = os.Chtimes(p, old, old)
	if r := call(t, h, "import.prune", map[string]int{"days": ImportKeepDays}); !r.OK {
		t.Fatal(r.Error)
	}
	if _, err := os.Stat(p); err != nil {
		t.Fatal("a fresh copy with an old modification time was deleted")
	}
}

// /home as a link: the read-only view shows under the resolved path and is
// found there; a missing view or an unresolvable home still fails.
func TestReadOnlyHomeSymlinkedHome(t *testing.T) {
	line := func(target, opts string) string {
		return "36 35 98:0 / " + target + " " + opts + " master:1 - ext4 /dev/root rw,errors=continue\n"
	}
	resolve := func(p string) (string, error) { return strings.Replace(p, "/home/", "/srv/home/", 1), nil }
	info := line("/", "rw") + line("/srv/home/shop", "ro,nosuid,nodev,noexec,nosymfollow")
	if err := roHomeCheck(strings.NewReader(info), "/home/shop", resolve); err != nil {
		t.Fatalf("linked /home: %v", err)
	}
	if err := roHomeCheck(strings.NewReader(line("/", "rw")), "/home/shop", resolve); err == nil {
		t.Fatal("missing view accepted")
	}
	if err := roHomeCheck(strings.NewReader(info), "/home/shop", func(string) (string, error) { return "", errors.New("gone") }); err == nil {
		t.Fatal("unresolvable home accepted")
	}
	same := func(p string) (string, error) { return p, nil }
	if err := roHomeCheck(strings.NewReader(line("/", "rw")+line("/home/shop", "ro,nosymfollow")), "/home/shop", same); err != nil {
		t.Fatalf("plain /home: %v", err)
	}
}

// The nightly run (wait) waits for a restore point of the same account
// that is still being made, instead of failing after a few seconds.
func TestNightlyRestorePointWaits(t *testing.T) {
	h, _ := ownerTest(t)
	oldShort, oldLong := backupLockWait, rbackupWaitLong
	backupLockWait, rbackupWaitLong = 20*time.Millisecond, 5*time.Second
	defer func() { backupLockWait, rbackupWaitLong = oldShort, oldLong }()
	unlock, err := lockRBackup(context.Background(), "shop", false)
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		time.Sleep(200 * time.Millisecond)
		unlock()
	}()
	dest := RemoteDest{Type: "local", Path: "/var/backups/hostzit"}
	if r := call(t, h, "rbackup.run", map[string]any{"dest": dest, "account": "shop", "wait": true}); !r.OK {
		t.Fatalf("the nightly run did not wait: %+v", r)
	}
}
