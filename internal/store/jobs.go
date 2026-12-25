package store

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/max-zit/hostzit/internal/auth"
)

// Job is background work (the API answers 202 with its id).
type Job struct {
	ID         string
	Kind       string
	CustomerID *int64
	Status     string
	Detail     string
	Error      string
	CreatedAt  time.Time
	FinishedAt *time.Time
}

// CreateJob queues a job.
func (s *Store) CreateJob(ctx context.Context, kind string, customerID *int64, detail string) (*Job, error) {
	j := &Job{ID: NewUUID(), Kind: kind, CustomerID: customerID, Status: "queued", Detail: detail, CreatedAt: s.now()}
	_, err := s.db.Exec(ctx, `INSERT INTO jobs(id, kind, customer_id, status, detail, created_at) VALUES($1,$2,$3,$4,$5,$6)`, j.ID, j.Kind, j.CustomerID, j.Status, j.Detail, j.CreatedAt)
	return j, err
}

// JobProblems ends a job as "problems": the work ran to its end, but the
// listed parts failed (an import whose databases did not all load).
type JobProblems struct{ Problems []string }

func (e *JobProblems) Error() string { return "done with problems: " + strings.Join(e.Problems, "; ") }

// FinishJob stores the outcome.
func (s *Store) FinishJob(ctx context.Context, id string, jobErr error) error {
	st, msg := "done", ""
	var p *JobProblems
	switch {
	case errors.As(jobErr, &p):
		st, msg = "problems", truncate(strings.Join(p.Problems, "; "), 1000)
	case jobErr != nil:
		st, msg = "failed", truncate(jobErr.Error(), 1000)
	}
	_, err := s.db.Exec(ctx, `UPDATE jobs SET status=$2, error=$3, finished_at=$4 WHERE id=$1`, id, st, msg, s.now())
	return err
}

// StartJob marks a job running.
func (s *Store) StartJob(ctx context.Context, id string) error {
	_, err := s.db.Exec(ctx, `UPDATE jobs SET status='running' WHERE id=$1`, id)
	return err
}

// JobByID loads a job.
func (s *Store) JobByID(ctx context.Context, id string) (*Job, error) {
	if !uuidRE.MatchString(id) {
		return nil, ErrNotFound
	}
	j := &Job{}
	err := s.db.QueryRow(ctx, `SELECT id::text, kind, customer_id, status, detail, error, created_at, finished_at FROM jobs WHERE id=$1::uuid`, id).
		Scan(&j.ID, &j.Kind, &j.CustomerID, &j.Status, &j.Detail, &j.Error, &j.CreatedAt, &j.FinishedAt)
	return j, notFound(err)
}

// Jobs lists the newest jobs.
func (s *Store) Jobs(ctx context.Context, limit int) ([]*Job, error) {
	rows, err := s.db.Query(ctx, `SELECT id::text, kind, customer_id, status, detail, error, created_at, finished_at FROM jobs ORDER BY created_at DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Job
	for rows.Next() {
		j := &Job{}
		if err := rows.Scan(&j.ID, &j.Kind, &j.CustomerID, &j.Status, &j.Detail, &j.Error, &j.CreatedAt, &j.FinishedAt); err != nil {
			return nil, err
		}
		out = append(out, j)
	}
	return out, rows.Err()
}

// FailStaleJobs marks jobs that were running when the server stopped.
func (s *Store) FailStaleJobs(ctx context.Context) error {
	_, err := s.db.Exec(ctx, `UPDATE jobs SET status='failed', error='the server was restarted while the job ran', finished_at=$1 WHERE status IN ('queued','running')`, s.now())
	return err
}

// ---- single sign-on links

// CreateSSOLink makes a one-time sign-in link token for a user (60 s).
func (s *Store) CreateSSOLink(ctx context.Context, userID int64, by string) (string, time.Time, error) {
	tok := auth.RandomToken(32)
	exp := s.now().Add(60 * time.Second)
	_, err := s.db.Exec(ctx, `INSERT INTO sso_links(token_hash, user_id, expires_at, created_by) VALUES($1,$2,$3,$4)`, auth.HashToken("sso", tok), userID, exp, truncate(by, 100))
	_, _ = s.db.Exec(ctx, `DELETE FROM sso_links WHERE expires_at < $1`, s.now())
	return tok, exp, err
}

// CreateActingSSOLink makes the one-time link of an administrator's "log
// in as": by is "admin:NAME", actingID the staff user, whom the session
// made from the link remembers (it ends when that user is disabled or can
// no longer write).
func (s *Store) CreateActingSSOLink(ctx context.Context, userID, actingID int64, by string) (string, time.Time, error) {
	tok := auth.RandomToken(32)
	exp := s.now().Add(60 * time.Second)
	_, err := s.db.Exec(ctx, `INSERT INTO sso_links(token_hash, user_id, expires_at, created_by, acting_user_id) VALUES($1,$2,$3,$4,$5)`,
		auth.HashToken("sso", tok), userID, exp, truncate(by, 100), actingID)
	_, _ = s.db.Exec(ctx, `DELETE FROM sso_links WHERE expires_at < $1`, s.now())
	return tok, exp, err
}

// UseSSOLink consumes a link and returns its user, who made it (by), and
// the staff user of a "log in as" link (0 for every other link).
func (s *Store) UseSSOLink(ctx context.Context, tok string) (*User, string, int64, error) {
	if len(tok) > 100 {
		return nil, "", 0, ErrNotFound
	}
	var uid, acting int64
	var by string
	err := s.db.QueryRow(ctx, `DELETE FROM sso_links WHERE token_hash=$1 AND expires_at > $2 RETURNING user_id, created_by, COALESCE(acting_user_id, 0)`,
		auth.HashToken("sso", tok), s.now()).Scan(&uid, &by, &acting)
	if err != nil {
		return nil, "", 0, notFound(err)
	}
	u, err := s.UserByID(ctx, uid)
	if err != nil || u.Disabled {
		return nil, "", 0, ErrNotFound
	}
	return u, by, acting, nil
}

// ---- idempotency keys

// IdemState is what ReserveIdempotent found for a key.
type IdemState int

const (
	// IdemReserved: the key is now this request's; run it, then call
	// FinishIdempotent (or ReleaseIdempotent when nothing is to be kept).
	IdemReserved IdemState = iota
	// IdemDone: a first request finished; its answer is returned.
	IdemDone
	// IdemRunning: a first request with this key is still running.
	IdemRunning
)

// idemWindow is how long an answer is kept; idemStale is how long a
// reservation counts as running (a request that never finished, e.g. the
// panel stopped, frees its key after that).
const (
	idemWindow = 24 * time.Hour
	idemStale  = 10 * time.Minute
)

// ReserveIdempotent takes the key for a request before it runs (D21):
// the row is inserted first (status 0 = running), so of two parallel
// requests with the same key only one runs. A finished key answers its
// stored status and body; a running one IdemRunning.
func (s *Store) ReserveIdempotent(ctx context.Context, tokenID int64, key string) (IdemState, int, []byte, error) {
	now := s.now()
	_, _ = s.db.Exec(ctx, `DELETE FROM idempotency WHERE created_at < $1`, now.Add(-idemWindow))
	tag, err := s.db.Exec(ctx, `INSERT INTO idempotency(token_id, key, status, body, created_at) VALUES($1,$2,0,''::bytea,$3) ON CONFLICT DO NOTHING`, tokenID, key, now)
	if err != nil {
		return 0, 0, nil, err
	}
	if tag.RowsAffected() == 1 {
		return IdemReserved, 0, nil, nil
	}
	// a reservation left behind by a request that never finished, or an
	// answer past the window: taken over (only one request wins the update)
	tag, err = s.db.Exec(ctx, `UPDATE idempotency SET status=0, body=''::bytea, created_at=$3
		WHERE token_id=$1 AND key=$2 AND (created_at < $4 OR status=0 AND created_at < $5)`, tokenID, key, now, now.Add(-idemWindow), now.Add(-idemStale))
	if err != nil {
		return 0, 0, nil, err
	}
	if tag.RowsAffected() == 1 {
		return IdemReserved, 0, nil, nil
	}
	var st int
	var body []byte
	if err := s.db.QueryRow(ctx, `SELECT status, body FROM idempotency WHERE token_id=$1 AND key=$2`, tokenID, key).Scan(&st, &body); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			// removed in between (released by a failed first request): try once more
			return s.reserveOnce(ctx, tokenID, key, now)
		}
		return 0, 0, nil, err
	}
	if st == 0 {
		return IdemRunning, 0, nil, nil
	}
	return IdemDone, st, body, nil
}

func (s *Store) reserveOnce(ctx context.Context, tokenID int64, key string, now time.Time) (IdemState, int, []byte, error) {
	tag, err := s.db.Exec(ctx, `INSERT INTO idempotency(token_id, key, status, body, created_at) VALUES($1,$2,0,''::bytea,$3) ON CONFLICT DO NOTHING`, tokenID, key, now)
	if err != nil {
		return 0, 0, nil, err
	}
	if tag.RowsAffected() == 1 {
		return IdemReserved, 0, nil, nil
	}
	return IdemRunning, 0, nil, nil
}

// FinishIdempotent stores the answer of a reserved key.
func (s *Store) FinishIdempotent(ctx context.Context, tokenID int64, key string, status int, body []byte) {
	if body == nil {
		body = []byte{}
	}
	_, _ = s.db.Exec(ctx, `UPDATE idempotency SET status=$3, body=$4 WHERE token_id=$1 AND key=$2 AND status=0`, tokenID, key, status, body)
}

// ReleaseIdempotent frees a reserved key without an answer (a server
// error: the client may send the request again and it runs again).
func (s *Store) ReleaseIdempotent(ctx context.Context, tokenID int64, key string) {
	_, _ = s.db.Exec(ctx, `DELETE FROM idempotency WHERE token_id=$1 AND key=$2 AND status=0`, tokenID, key)
}

// ---- usage

// UsageSample is a measurement of a customer.
type UsageSample struct {
	At      time.Time
	DiskKB  int64
	Inodes  int64
	DBB     int64
	MemoryB int64
	CPUUsec int64
	IOB     int64
	Tasks   int
	// counters since the slice started
	ThrottledUsec int64
	OOM           int64
}

// AddUsage stores a sample.
func (s *Store) AddUsage(ctx context.Context, customerID int64, u UsageSample) error {
	_, err := s.db.Exec(ctx, `INSERT INTO usage_samples(customer_id, at, disk_kb, inodes, db_b, memory_b, cpu_usec, io_b, tasks, throttled_usec, oom) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11) ON CONFLICT DO NOTHING`,
		customerID, u.At, u.DiskKB, u.Inodes, u.DBB, u.MemoryB, u.CPUUsec, u.IOB, u.Tasks, u.ThrottledUsec, u.OOM)
	return err
}

// Usage returns a customer's samples since a time.
func (s *Store) Usage(ctx context.Context, customerID int64, since time.Time) ([]UsageSample, error) {
	rows, err := s.db.Query(ctx, `SELECT at, disk_kb, inodes, db_b, memory_b, cpu_usec, io_b, tasks, throttled_usec, oom FROM usage_samples WHERE customer_id=$1 AND at>=$2 ORDER BY at`, customerID, since)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []UsageSample
	for rows.Next() {
		var u UsageSample
		if err := rows.Scan(&u.At, &u.DiskKB, &u.Inodes, &u.DBB, &u.MemoryB, &u.CPUUsec, &u.IOB, &u.Tasks, &u.ThrottledUsec, &u.OOM); err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

// LastUsage returns the newest sample.
func (s *Store) LastUsage(ctx context.Context, customerID int64) (*UsageSample, error) {
	var u UsageSample
	err := s.db.QueryRow(ctx, `SELECT at, disk_kb, inodes, db_b, memory_b, cpu_usec, io_b, tasks, throttled_usec, oom FROM usage_samples WHERE customer_id=$1 ORDER BY at DESC LIMIT 1`, customerID).
		Scan(&u.At, &u.DiskKB, &u.Inodes, &u.DBB, &u.MemoryB, &u.CPUUsec, &u.IOB, &u.Tasks, &u.ThrottledUsec, &u.OOM)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	return &u, err
}

// PruneUsage keeps 90 days of samples.
func (s *Store) PruneUsage(ctx context.Context) error {
	_, err := s.db.Exec(ctx, `DELETE FROM usage_samples WHERE at < $1`, s.now().Add(-90*24*time.Hour))
	return err
}

// UsageAll returns the samples of every customer since a time.
func (s *Store) UsageAll(ctx context.Context, since time.Time) (map[int64][]UsageSample, error) {
	rows, err := s.db.Query(ctx, `SELECT customer_id, at, disk_kb, inodes, db_b, memory_b, cpu_usec, io_b, tasks, throttled_usec, oom FROM usage_samples WHERE at>=$1 ORDER BY customer_id, at`, since)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64][]UsageSample{}
	for rows.Next() {
		var id int64
		var u UsageSample
		if err := rows.Scan(&id, &u.At, &u.DiskKB, &u.Inodes, &u.DBB, &u.MemoryB, &u.CPUUsec, &u.IOB, &u.Tasks, &u.ThrottledUsec, &u.OOM); err != nil {
			return nil, err
		}
		out[id] = append(out[id], u)
	}
	return out, rows.Err()
}

// UsageRate is what an account used between two samples.
type UsageRate struct {
	At         time.Time
	CPUPercent float64 // 100 = one core
	IOMBps     float64
	Throttled  float64 // share of the time the CPU limit held the account back, 0–1
	OOM        int64   // processes ended by the memory limit
	MemoryB    int64
	Tasks      int
}

// LimitHit reports a sample where a limit held the account back.
func (r UsageRate) LimitHit() bool { return r.OOM > 0 || r.Throttled >= 0.25 }

// Rates turns counters into rates (a restarted control group starts again
// from zero; that interval is skipped).
func Rates(samples []UsageSample) []UsageRate {
	var out []UsageRate
	for i := 1; i < len(samples); i++ {
		a, b := samples[i-1], samples[i]
		sec := b.At.Sub(a.At).Seconds()
		if sec <= 0 || b.CPUUsec < a.CPUUsec || b.IOB < a.IOB || b.ThrottledUsec < a.ThrottledUsec || b.OOM < a.OOM {
			continue
		}
		out = append(out, UsageRate{At: b.At, MemoryB: b.MemoryB, Tasks: b.Tasks,
			CPUPercent: float64(b.CPUUsec-a.CPUUsec) / sec / 1e4,
			IOMBps:     float64(b.IOB-a.IOB) / sec / 1e6,
			Throttled:  min(float64(b.ThrottledUsec-a.ThrottledUsec)/sec/1e6, 1), // summed over threads: may pass 1
			OOM:        b.OOM - a.OOM})
	}
	return out
}
