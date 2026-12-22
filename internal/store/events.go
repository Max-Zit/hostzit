package store

import (
	"context"
	"time"
)

// The event feed for monitoring (FullZit): short entries the panel writes
// where it sends its notices, read in id order with a cursor.

// Event is an entry of the event feed.
type Event struct {
	ID   int64
	At   time.Time
	Kind string
	// CustomerID is the hosting account the event is about (nil = the
	// server); CustomerUUID is filled when reading, "" once the account is
	// deleted (Account keeps its name).
	CustomerID   *int64
	CustomerUUID string
	Account      string
	// Subject is a domain or a service name, Reason a short fixed class,
	// Count a number (e.g. infected files).
	Subject string
	Reason  string
	Count   int
	Text    string
}

// EventKeep and EventMax limit the feed: 30 days, at most 10 000 events.
const (
	EventKeep = 30 * 24 * time.Hour
	EventMax  = 10000
)

// eventLock orders the writers, so ids become visible in their order and
// a reader that remembers the last id never misses one.
const eventLock = 7263502

// AddEvent writes an event unless one with the same key was written in the
// last period (0: always). It reports whether it wrote one.
func (s *Store) AddEvent(ctx context.Context, e Event, key string, period time.Duration) (bool, error) {
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return false, err
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, eventLock); err != nil {
		return false, err
	}
	now := s.now()
	if period > 0 {
		var seen bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM events WHERE dedup_key=$1 AND at > $2)`, key, now.Add(-period)).Scan(&seen); err != nil {
			return false, err
		}
		if seen {
			return false, nil
		}
	}
	if _, err := tx.Exec(ctx, `INSERT INTO events(at, kind, customer_id, account, subject, reason, count, text, dedup_key) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
		now, e.Kind, e.CustomerID, truncate(e.Account, 64), truncate(e.Subject, 253), truncate(e.Reason, 32), e.Count, truncate(e.Text, 300), truncate(key, 300)); err != nil {
		return false, err
	}
	return true, tx.Commit(ctx)
}

// Events lists the events after the id afterID, oldest first, at most
// limit of them.
func (s *Store) Events(ctx context.Context, afterID int64, limit int) ([]*Event, error) {
	rows, err := s.db.Query(ctx, `SELECT e.id, e.at, e.kind, e.customer_id, COALESCE(c.uuid::text, ''), e.account, e.subject, e.reason, e.count, e.text
		FROM events e LEFT JOIN customers c ON c.id=e.customer_id WHERE e.id > $1 ORDER BY e.id LIMIT $2`, afterID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Event
	for rows.Next() {
		e := &Event{}
		if err := rows.Scan(&e.ID, &e.At, &e.Kind, &e.CustomerID, &e.CustomerUUID, &e.Account, &e.Subject, &e.Reason, &e.Count, &e.Text); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// PruneEvents deletes events older than EventKeep and all but the newest
// EventMax.
func (s *Store) PruneEvents(ctx context.Context) error {
	if _, err := s.db.Exec(ctx, `DELETE FROM events WHERE at < $1`, s.now().Add(-EventKeep)); err != nil {
		return err
	}
	_, err := s.db.Exec(ctx, `DELETE FROM events WHERE id <= (SELECT id FROM events ORDER BY id DESC OFFSET $1 LIMIT 1)`, EventMax)
	return err
}
