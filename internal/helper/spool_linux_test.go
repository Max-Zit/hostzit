//go:build linux

package helper

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// A root-owned envelope (written by an earlier helper) next to the
// account's message is read and the mail delivered, not dropped. Needs
// root to chown; CI runs as a user and covers the rule in
// TestAccountFileOwner.
func TestMailerReadsRootOwnedEnvelope(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root to give the envelope to root and the folder to an account")
	}
	h, _, root, _ := newTest(t)
	f := newFakeMX(t)
	useFakeMX(t, f)
	queueMail(t, root, "shop1", "r1", queued{To: []string{"a@example.test"}, NextTry: time.Now().Add(-time.Minute)}, "Subject: x\r\n\r\nx")
	dir := filepath.Join(root, "var/spool/hostzit/shop1")
	for _, p := range []string{dir, filepath.Join(dir, "r1.eml")} {
		if err := os.Chown(p, 4242, 4242); err != nil {
			t.Fatal(err)
		}
	}
	b, err := h.Sys.ReadAccountFile(SpoolRoot+"/shop1/r1.json", maxEnvelope)
	if err != nil {
		t.Fatalf("root-owned envelope refused: %v", err)
	}
	var q queued
	if json.Unmarshal(b, &q) != nil {
		t.Fatal("envelope not read whole")
	}
	// a second link makes it a possible hard link to a root file: refused
	if err := os.Link(filepath.Join(dir, "r1.json"), filepath.Join(root, "r1-link")); err != nil {
		t.Fatal(err)
	}
	if _, err := h.Sys.ReadAccountFile(SpoolRoot+"/shop1/r1.json", maxEnvelope); err == nil {
		t.Fatal("root-owned file with two links read")
	}
}
