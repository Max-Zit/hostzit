package store

import (
	"context"
	"os"
	"sync"
	"testing"

	"github.com/max-zit/hostzit/internal/testdb"
)

func TestMain(m *testing.M) { os.Exit(testdb.Main(m)) }

// Two administrators demoting each other at the same moment must not leave
// the server without one.
func TestLastAdministratorRace(t *testing.T) {
	ctx := context.Background()
	s, err := Open(ctx, testdb.URL(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	for i := range 10 {
		var ids [2]int64
		for j := range ids {
			u, err := s.CreateUser(ctx, NewUser{Username: "adm" + string(rune('a'+i)) + string(rune('a'+j)), Password: "long password 12345", Role: RoleAdmin})
			if err != nil {
				t.Fatal(err)
			}
			ids[j] = u.ID
		}
		var wg sync.WaitGroup
		errs := make([]error, 2)
		for j, id := range ids {
			wg.Go(func() { errs[j] = s.UpdateUser(ctx, id, "", RoleViewer, false) })
		}
		wg.Wait()
		var admins int
		if err := s.db.QueryRow(ctx, `SELECT count(*) FROM users WHERE role='admin' AND NOT disabled`).Scan(&admins); err != nil {
			t.Fatal(err)
		}
		if admins != 1 || (errs[0] == nil) == (errs[1] == nil) {
			t.Fatalf("round %d: %d administrators left, errors %v", i, admins, errs)
		}
		// the next round starts with no administrator again
		if _, err := s.db.Exec(ctx, `UPDATE users SET role='viewer'`); err != nil {
			t.Fatal(err)
		}
	}
}
