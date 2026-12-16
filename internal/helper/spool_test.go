package helper

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The helper reads the mail spools of the accounts as root: only regular
// files of the account, never through a link, never more than the cap.
func TestReadAccountFile(t *testing.T) {
	root := t.TempDir()
	o := &OS{Root: root}
	dir := filepath.Join(root, "var/spool/hostzit/shop")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	secret := filepath.Join(root, "etc-shadow")
	_ = os.WriteFile(secret, []byte("root:secret"), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "a.eml"), []byte("Subject: hi\r\n\r\nx"), 0o600)
	if b, err := o.ReadAccountFile("/var/spool/hostzit/shop/a.eml", 100); err != nil || !strings.Contains(string(b), "Subject") {
		t.Fatalf("plain file: %q %v", b, err)
	}
	if _, err := o.ReadAccountFile("/var/spool/hostzit/shop/a.eml", 5); err == nil {
		t.Fatal("file over the cap read")
	}
	_ = os.Mkdir(filepath.Join(dir, "d.eml"), 0o700)
	if _, err := o.ReadAccountFile("/var/spool/hostzit/shop/d.eml", 100); err == nil {
		t.Fatal("folder read as a file")
	}
	if err := os.Symlink(secret, filepath.Join(dir, "l.eml")); err == nil {
		if b, err := o.ReadAccountFile("/var/spool/hostzit/shop/l.eml", 100); err == nil {
			t.Fatalf("read through a link: %q", b)
		}
	}
	// the spool folder itself a link: refused too
	if err := os.Symlink(dir, filepath.Join(root, "var/spool/hostzit/link")); err == nil {
		if _, err := o.ReadAccountFile("/var/spool/hostzit/link/a.eml", 100); err == nil {
			t.Fatal("read through a linked folder")
		}
	}
}

// A message whose .eml is a link to a root-only file is never sent; the
// spool entry is removed (the link, not its target).
func TestMailerRefusesLinkedMessage(t *testing.T) {
	h, _, root, _ := newTest(t)
	f := newFakeMX(t)
	useFakeMX(t, f)
	secret := filepath.Join(root, "etc-shadow")
	_ = os.WriteFile(secret, []byte("root:secret"), 0o600)
	queueMail(t, root, "shop1", "l1", queued{To: []string{"a@example.test"}}, "x")
	eml := filepath.Join(root, "var/spool/hostzit/shop1/l1.eml")
	_ = os.Remove(eml)
	if err := os.Symlink(secret, eml); err != nil {
		t.Skip("no symlinks here:", err)
	}
	m := &mailer{h: h, sent: map[string][]time.Time{}}
	m.deliver(t.Context(), RelayConfig{Mode: "direct"}, "shop1", SpoolRoot+"/shop1", "l1")
	if _, err := os.Lstat(eml); err == nil {
		t.Fatal("linked message left in the spool")
	}
	if b, _ := os.ReadFile(secret); string(b) != "root:secret" {
		t.Fatal("the link's target was touched")
	}
	if f.all() != "" {
		t.Fatal("linked message sent")
	}
}
