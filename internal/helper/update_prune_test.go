package helper

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Only the newest two panel database dumps of updates stay.
func TestPruneDBDumps(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()
	files := []string{"hostzit-db-before-0.11.0.sql", "hostzit-db-before-0.12.0.sql", "hostzit-db-before-0.13.0.sql", "hostzit-db-before-0.14.0.sql", "hostzit_0.14.0_amd64.deb", "other.sql"}
	for i, n := range files {
		p := filepath.Join(dir, n)
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		mt := now.Add(time.Duration(i-10) * time.Hour)
		if err := os.Chtimes(p, mt, mt); err != nil {
			t.Fatal(err)
		}
	}
	pruneDBDumps(dir, keepDBDumps)
	for _, n := range files {
		_, err := os.Stat(filepath.Join(dir, n))
		gone := n == "hostzit-db-before-0.11.0.sql" || n == "hostzit-db-before-0.12.0.sql"
		if gone != os.IsNotExist(err) {
			t.Errorf("%s: gone %v, stat %v", n, gone, err)
		}
	}
}
