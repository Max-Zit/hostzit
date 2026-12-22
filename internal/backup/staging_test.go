package backup

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The staging folder lies on disk next to the data folder (not in the
// tmpfs /tmp), is private and gone afterwards; old ones are cleaned.
func TestRestoreStagesNextToDataDir(t *testing.T) {
	parent := t.TempDir()
	if err := os.Chmod(parent, 0o700); err != nil {
		t.Fatal(err)
	}
	data := filepath.Join(parent, "panel")
	if err := os.Mkdir(data, 0o700); err != nil {
		t.Fatal(err)
	}
	stale := filepath.Join(parent, stagePrefix+"old")
	_ = os.Mkdir(stale, 0o700)
	old := time.Now().Add(-2 * time.Hour)
	_ = os.Chtimes(stale, old, old)
	fresh := filepath.Join(parent, stagePrefix+"running")
	_ = os.Mkdir(fresh, 0o700)

	var seen string
	b := rawBackup(t, [2]string{databaseName, "rows"}, [2]string{"files/secret.key", "KEY"})
	_, err := Restore(context.Background(), bytes.NewReader(b), "", data, func(context.Context, io.Reader) error {
		ents, _ := filepath.Glob(filepath.Join(parent, stagePrefix+"*"))
		for _, e := range ents {
			if e != fresh {
				seen = e
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if seen == "" || !strings.HasPrefix(filepath.Base(seen), stagePrefix) {
		t.Fatalf("no staging folder next to the data folder (%q)", seen)
	}
	if _, err := os.Stat(seen); !os.IsNotExist(err) {
		t.Fatal("the staging folder was left")
	}
	if _, err := os.Stat(stale); !os.IsNotExist(err) {
		t.Fatal("an old staging folder was not removed")
	}
	if _, err := os.Stat(fresh); err != nil {
		t.Fatal("a recent staging folder was removed")
	}
}
