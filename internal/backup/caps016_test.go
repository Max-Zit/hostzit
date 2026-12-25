package backup

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// D5: with a passphrase the backup must be encrypted (a forged plain file
// is not restored as root), and the entries have size caps.
func TestRestorePlainWithPassphraseAndCaps(t *testing.T) {
	plain := rawBackup(t, [2]string{databaseName, "rows"}, [2]string{"files/secret.key", "KEY"})
	called := false
	db := func(context.Context, io.Reader) error { called = true; return nil }
	dst := t.TempDir()
	if _, err := Restore(context.Background(), bytes.NewReader(plain), "a passphrase", dst, db); err == nil || !strings.Contains(err.Error(), "not encrypted") || called {
		t.Fatalf("plain backup with a passphrase: %v (database restored %v)", err, called)
	}
	if _, err := Inspect(bytes.NewReader(plain), "a passphrase"); err == nil {
		t.Fatal("Inspect took a plain backup with a passphrase")
	}
	if ents, _ := os.ReadDir(dst); len(ents) != 0 {
		t.Fatalf("left behind: %v", ents)
	}
	// without a passphrase the plain backup still restores
	if _, err := Restore(context.Background(), bytes.NewReader(plain), "", t.TempDir(), db); err != nil || !called {
		t.Fatalf("plain backup without a passphrase: %v", err)
	}
	// a file of the data folder over 16 MB
	called = false
	big := rawBackup(t, [2]string{databaseName, "rows"}, [2]string{"files/secret.key", "KEY"}, [2]string{"files/tls/huge.crt", strings.Repeat("x", maxDataFileSize+1)})
	if _, err := Restore(context.Background(), bytes.NewReader(big), "", t.TempDir(), db); err == nil || !strings.Contains(err.Error(), "larger than") || called {
		t.Fatalf("huge file: %v (database restored %v)", err, called)
	}
	// encrypted still works with its passphrase
	src := t.TempDir()
	_ = os.WriteFile(filepath.Join(src, "secret.key"), []byte("KEY"), 0o600)
	var enc bytes.Buffer
	if _, err := Create(context.Background(), fakeDB("rows"), src, t.TempDir(), "0.16.0", "a passphrase", &enc); err != nil {
		t.Fatal(err)
	}
	if _, err := Restore(context.Background(), bytes.NewReader(enc.Bytes()), "a passphrase", t.TempDir(), db); err != nil {
		t.Fatalf("encrypted backup: %v", err)
	}
}
