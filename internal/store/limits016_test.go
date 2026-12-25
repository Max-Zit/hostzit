package store

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/max-zit/hostzit/internal/testdb"
)

func openTest016(t *testing.T) *Store {
	t.Helper()
	ctx := context.Background()
	s, err := Open(ctx, testdb.URL(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	return s
}

func testCustomer016(t *testing.T, s *Store) *Customer {
	t.Helper()
	ctx := context.Background()
	p := &Package{Slug: "p", Name: "P"}
	p.Limits.IOWeight, p.Limits.PHPWorkers, p.Limits.PHPMemoryMB, p.Limits.UploadMB = 100, 2, 128, 8
	if err := s.SavePackage(ctx, p); err != nil {
		t.Fatal(err)
	}
	c, err := s.CreateCustomer(ctx, NewCustomer{Username: "lim1", PackageID: p.ID, Password: "long password 12345"})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// D21: the 100-job and 50-key caps hold for parallel inserts.
func TestCronAndKeyCapsInParallel(t *testing.T) {
	s := openTest016(t)
	c := testCustomer016(t, s)
	ctx := context.Background()
	for range MaxCronJobs - 5 {
		if err := s.AddCronJob(ctx, &CronJob{CustomerID: c.ID, Schedule: "0 3 * * *", Command: "true", Enabled: true}); err != nil {
			t.Fatal(err)
		}
	}
	var wg sync.WaitGroup
	var ok atomic.Int32
	for range 20 {
		wg.Go(func() {
			if s.AddCronJob(ctx, &CronJob{CustomerID: c.ID, Schedule: "0 3 * * *", Command: "true", Enabled: true}) == nil {
				ok.Add(1)
			}
		})
	}
	wg.Wait()
	jobs, _ := s.CronJobs(ctx, c.ID)
	if len(jobs) != MaxCronJobs || ok.Load() != 5 {
		t.Errorf("cron: %d jobs, %d inserts passed", len(jobs), ok.Load())
	}
	for i := range MaxSSHKeys - 3 {
		if err := s.AddSSHKey(ctx, &SSHKey{CustomerID: c.ID, Name: fmt.Sprint("k", i), Key: newKey016(t), Fingerprint: fmt.Sprint("fp", i)}); err != nil {
			t.Fatal(err)
		}
	}
	ok.Store(0)
	for i := range 20 {
		wg.Go(func() {
			if s.AddSSHKey(ctx, &SSHKey{CustomerID: c.ID, Name: fmt.Sprint("p", i), Key: newKey016(t), Fingerprint: fmt.Sprint("pfp", i)}) == nil {
				ok.Add(1)
			}
		})
	}
	wg.Wait()
	keys, _ := s.SSHKeys(ctx, c.ID)
	if len(keys) != MaxSSHKeys || ok.Load() != 3 {
		t.Errorf("keys: %d keys, %d inserts passed", len(keys), ok.Load())
	}
	if err := s.AddSSHKey(ctx, &SSHKey{CustomerID: c.ID, Name: "over", Key: newKey016(t), Fingerprint: "over"}); err == nil || !strings.Contains(err.Error(), "at most 50") {
		t.Errorf("51st key: %v", err)
	}
}

func newKey016(t *testing.T) string {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return fmt.Sprintf("ssh-ed25519 %x", pub)
}

// D21: an Idempotency-Key is reserved before the request runs: parallel
// reservations give one winner, a finished key replays its answer, a freed
// key runs again, and a reservation that never finished frees itself.
func TestIdempotencyReservation(t *testing.T) {
	s := openTest016(t)
	ctx := context.Background()
	var wg sync.WaitGroup
	var won, running atomic.Int32
	for range 10 {
		wg.Go(func() {
			st, _, _, err := s.ReserveIdempotent(ctx, 1, "k1")
			switch {
			case err != nil:
				t.Error(err)
			case st == IdemReserved:
				won.Add(1)
			case st == IdemRunning:
				running.Add(1)
			}
		})
	}
	wg.Wait()
	if won.Load() != 1 || running.Load() != 9 {
		t.Fatalf("won %d, running %d", won.Load(), running.Load())
	}
	s.FinishIdempotent(ctx, 1, "k1", 202, []byte(`{"job_id":"j1"}`))
	if st, code, body, err := s.ReserveIdempotent(ctx, 1, "k1"); err != nil || st != IdemDone || code != 202 || string(body) != `{"job_id":"j1"}` {
		t.Fatalf("replay: %v %d %s %v", st, code, body, err)
	}
	// another token, same key: its own
	if st, _, _, _ := s.ReserveIdempotent(ctx, 2, "k1"); st != IdemReserved {
		t.Fatal("key of another token", st)
	}
	// released after a server error: the retry runs
	s.ReleaseIdempotent(ctx, 2, "k1")
	if st, _, _, _ := s.ReserveIdempotent(ctx, 2, "k1"); st != IdemReserved {
		t.Fatal("released key not free", st)
	}
	// a reservation left behind frees itself after 10 minutes
	now := time.Now()
	s.SetClock(func() time.Time { return now.Add(11 * time.Minute) })
	if st, _, _, _ := s.ReserveIdempotent(ctx, 2, "k1"); st != IdemReserved {
		t.Fatal("stale reservation not taken over", st)
	}
	// the finished answer stays for 24 hours, then the key is new
	if st, _, _, _ := s.ReserveIdempotent(ctx, 1, "k1"); st != IdemDone {
		t.Fatal("answer gone early", st)
	}
	s.SetClock(func() time.Time { return now.Add(25 * time.Hour) })
	if st, _, _, _ := s.ReserveIdempotent(ctx, 1, "k1"); st != IdemReserved {
		t.Fatal("answer kept past 24 hours", st)
	}
}
