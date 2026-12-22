package store

import (
	"context"
	"testing"

	"github.com/max-zit/hostzit/internal/testdb"
)

// A database that has migration 18 but not 17 gets 17 at the next start
// (the runner used to apply only versions above the newest one).
func TestMigrateFillsGap(t *testing.T) {
	ctx := context.Background()
	s, err := Open(ctx, testdb.URL(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	if _, err := s.db.Exec(ctx, `ALTER TABLE wp_snapshots DROP COLUMN auto; DELETE FROM schema_migrations WHERE version=17`); err != nil {
		t.Fatal(err)
	}
	if err := s.migrate(ctx); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := s.db.QueryRow(ctx, `SELECT count(*) FROM schema_migrations WHERE version=17`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("17 not recorded: %d %v", n, err)
	}
	if err := s.db.QueryRow(ctx, `SELECT count(*) FROM information_schema.columns WHERE table_name='wp_snapshots' AND column_name='auto'`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("17 not applied: %d %v", n, err)
	}
	// nothing is applied twice
	if err := s.migrate(ctx); err != nil {
		t.Fatal(err)
	}
}
