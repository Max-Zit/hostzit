package backup

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type fakeDB string

func (f fakeDB) Dump(_ context.Context, w io.Writer) error {
	_, err := io.WriteString(w, string(f))
	return err
}

func TestCreateRestore(t *testing.T) {
	for _, pass := range []string{"", "correct horse battery"} {
		src := t.TempDir()
		_ = os.WriteFile(filepath.Join(src, "secret.key"), []byte("KEY"), 0o600)
		_ = os.MkdirAll(filepath.Join(src, "tls"), 0o700)
		_ = os.WriteFile(filepath.Join(src, "tls", "console.key"), []byte("AGENT"), 0o600)
		_ = os.MkdirAll(filepath.Join(src, "logs"), 0o700)
		_ = os.WriteFile(filepath.Join(src, "logs", "server.log"), []byte("not in a backup"), 0o600)
		big := strings.Repeat("database rows ", 20000) // several encryption chunks
		var buf bytes.Buffer
		m, err := Create(context.Background(), fakeDB(big), src, t.TempDir(), "0.11.0", pass, &buf)
		if err != nil {
			t.Fatal(err)
		}
		if len(m.Files) != 2 {
			t.Fatalf("files %v", m.Files)
		}
		if pass != "" {
			if bytes.Contains(buf.Bytes(), []byte("AGENT")) || !bytes.HasPrefix(buf.Bytes(), []byte(encMagic)) {
				t.Fatal("not encrypted")
			}
			if _, err := Inspect(bytes.NewReader(buf.Bytes()), "wrong"); !errors.Is(err, ErrPassphrase) {
				t.Fatalf("wrong passphrase: %v", err)
			}
			var gotDB string
			_, err := Restore(context.Background(), bytes.NewReader(buf.Bytes()[:buf.Len()-100]), pass, t.TempDir(), func(_ context.Context, r io.Reader) error {
				b, err := io.ReadAll(r)
				gotDB = string(b)
				return err
			})
			if err == nil {
				t.Fatalf("a cut file restored (%d bytes of database)", len(gotDB))
			}
		}
		dst := t.TempDir()
		var gotDB string
		m2, err := Restore(context.Background(), bytes.NewReader(buf.Bytes()), pass, dst, func(_ context.Context, r io.Reader) error {
			b, err := io.ReadAll(r)
			gotDB = string(b)
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
		if gotDB != big || m2.ServerVersion != "0.11.0" {
			t.Fatal("database or manifest differ")
		}
		if b, _ := os.ReadFile(filepath.Join(dst, "tls", "console.key")); string(b) != "AGENT" {
			t.Fatal("tls file not restored")
		}
		if _, err := os.Stat(filepath.Join(dst, "logs")); err == nil {
			t.Fatal("logs restored")
		}
		if ents, _ := os.ReadDir(dst); len(ents) != 2 {
			t.Fatalf("staging folder left behind: %v", ents)
		}
	}
}

func TestSafeRel(t *testing.T) {
	for p, ok := range map[string]bool{"secret.key": true, "tls/console.key": true, "library/a/b.msi": false,
		"../etc/passwd": false, "tls/../../x": false, "/etc/passwd": false, "logs/x": false, "tls\\x": false, "": false} {
		if safeRel(p) != ok {
			t.Errorf("safeRel(%q) = %v", p, !ok)
		}
	}
}

// A bad entry after the database stops the restore before the database
// or any file is touched (the whole backup is staged first).
func TestRestoreChecksAllFirst(t *testing.T) {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	now := time.Now()
	raw, _ := json.Marshal(Manifest{Format: 1, Product: "HostZit", Created: now})
	for _, e := range []struct{ name, data string }{{manifestName, string(raw)}, {databaseName, "rows"}, {"files/secret.key", "KEY"}, {"files/logs/x", "bad"}} {
		if err := addBytes(tw, e.name, []byte(e.data), now); err != nil {
			t.Fatal(err)
		}
	}
	_ = tw.Close()
	_ = gz.Close()
	dst := t.TempDir()
	called := false
	_, err := Restore(context.Background(), bytes.NewReader(buf.Bytes()), "", dst, func(context.Context, io.Reader) error {
		called = true
		return nil
	})
	if err == nil || called {
		t.Fatalf("err %v, database restored %v", err, called)
	}
	if ents, _ := os.ReadDir(dst); len(ents) != 0 {
		t.Fatalf("left behind: %v", ents)
	}
}

// rawBackup builds an unencrypted backup from entries (name, data).
func rawBackup(t *testing.T, entries ...[2]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	now := time.Now()
	raw, _ := json.Marshal(Manifest{Format: 1, Product: "HostZit", Created: now})
	if err := addBytes(tw, manifestName, raw, now); err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if err := addBytes(tw, e[0], []byte(e[1]), now); err != nil {
			t.Fatal(err)
		}
	}
	_ = tw.Close()
	_ = gz.Close()
	return buf.Bytes()
}

// A backup without secret.key is refused before anything is touched:
// restored, every stored secret would be unreadable without an error.
func TestRestoreNeedsSecretKey(t *testing.T) {
	b := rawBackup(t, [2]string{databaseName, "rows"}, [2]string{"files/tls/console.key", "NEW"})
	dst := t.TempDir()
	_ = os.WriteFile(filepath.Join(dst, "secret.key"), []byte("OLD"), 0o600)
	called := false
	_, err := Restore(context.Background(), bytes.NewReader(b), "", dst, func(context.Context, io.Reader) error {
		called = true
		return nil
	})
	if err == nil || !strings.Contains(err.Error(), "secret.key") || called {
		t.Fatalf("err %v, database restored %v", err, called)
	}
	if ents, _ := os.ReadDir(dst); len(ents) != 1 {
		t.Fatalf("files changed: %v", ents)
	}
}

// The files go first (the replaced ones stay as .old); a failed database
// puts them back as they were.
func TestRestoreFilesFirstAndBack(t *testing.T) {
	b := rawBackup(t, [2]string{databaseName, "rows"}, [2]string{"files/secret.key", "NEW KEY"}, [2]string{"files/tls/console.key", "NEW TLS"})
	dst := t.TempDir()
	_ = os.WriteFile(filepath.Join(dst, "secret.key"), []byte("OLD KEY"), 0o600)
	read := func(rel string) string {
		b, err := os.ReadFile(filepath.Join(dst, filepath.FromSlash(rel)))
		if err != nil {
			return "<" + err.Error() + ">"
		}
		return string(b)
	}
	_, err := Restore(context.Background(), bytes.NewReader(b), "", dst, func(context.Context, io.Reader) error {
		// the files are in place when the database is restored
		if read("secret.key") != "NEW KEY" || read("tls/console.key") != "NEW TLS" {
			t.Errorf("files not restored before the database: %q %q", read("secret.key"), read("tls/console.key"))
		}
		return errors.New("broken dump")
	})
	if err == nil || !strings.Contains(err.Error(), "put back") {
		t.Fatalf("broken database: %v", err)
	}
	if read("secret.key") != "OLD KEY" {
		t.Fatalf("secret.key not put back: %q", read("secret.key"))
	}
	if _, err := os.Stat(filepath.Join(dst, "tls", "console.key")); !os.IsNotExist(err) {
		t.Fatal("new file left after a failed restore")
	}
	if _, err := os.Stat(filepath.Join(dst, "secret.key.old")); !os.IsNotExist(err) {
		t.Fatal(".old left after putting back")
	}
	// a good restore removes the replaced files (old keys are not kept)
	if _, err := Restore(context.Background(), bytes.NewReader(b), "", dst, func(context.Context, io.Reader) error {
		if read("secret.key.old") != "OLD KEY" {
			t.Errorf("no .old while the database is restored: %q", read("secret.key.old"))
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if read("secret.key") != "NEW KEY" || read("tls/console.key") != "NEW TLS" {
		t.Fatalf("after restore: %q %q", read("secret.key"), read("tls/console.key"))
	}
	if _, err := os.Stat(filepath.Join(dst, "secret.key.old")); !os.IsNotExist(err) {
		t.Fatal("secret.key.old left after a good restore")
	}
}

// The data directory itself may be a link (moved to another disk): the
// restore writes into its real place.
func TestRestoreLinkedDataDir(t *testing.T) {
	b := rawBackup(t, [2]string{databaseName, "rows"}, [2]string{"files/secret.key", "NEW KEY"})
	real := t.TempDir()
	link := filepath.Join(t.TempDir(), "hostzit")
	if err := os.Symlink(real, link); err != nil {
		t.Skip("no symbolic links here:", err)
	}
	if _, err := Restore(context.Background(), bytes.NewReader(b), "", link, func(context.Context, io.Reader) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(filepath.Join(real, "secret.key")); string(got) != "NEW KEY" {
		t.Fatalf("secret.key %q", got)
	}
}

// A folder of the data directory that is a link (the service user could
// point tls/ anywhere) is refused, not followed.
func TestRestoreRefusesLinkedFolder(t *testing.T) {
	b := rawBackup(t, [2]string{databaseName, "rows"}, [2]string{"files/secret.key", "NEW KEY"}, [2]string{"files/tls/console.key", "NEW TLS"})
	dst, elsewhere := t.TempDir(), t.TempDir()
	if err := os.Symlink(elsewhere, filepath.Join(dst, "tls")); err != nil {
		t.Skip("no symbolic links here:", err)
	}
	called := false
	_, err := Restore(context.Background(), bytes.NewReader(b), "", dst, func(context.Context, io.Reader) error {
		called = true
		return nil
	})
	if err == nil || called {
		t.Fatalf("restored through a linked folder: %v", err)
	}
	if ents, _ := os.ReadDir(elsewhere); len(ents) != 0 {
		t.Fatalf("written through the link: %v", ents)
	}
	if _, err := os.Stat(filepath.Join(dst, "secret.key")); !os.IsNotExist(err) {
		t.Fatal("secret.key left after a refused restore")
	}
}
