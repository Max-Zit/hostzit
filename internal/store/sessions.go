package store

import (
	"context"
	"time"

	"github.com/max-zit/hostzit/internal/auth"
)

// Session stages.
const (
	StageMFA  = "mfa"  // password verified, second factor pending
	StageFull = "full" // signed in
)

// MFATimeout is how long a password-verified sign-in waits for the code.
const MFATimeout = 5 * time.Minute

// Session is a sign-in.
type Session struct {
	Hash      string
	UserID    int64
	Stage     string
	CreatedAt time.Time
	LastSeen  time.Time
	ExpiresAt time.Time
	IP        string
	UserAgent string
	// ActingAdmin is the administrator working in a customer panel ("log in as").
	ActingAdmin string
	// ActingUserID is that administrator's user (0: not "log in as").
	ActingUserID int64
	// SSO: opened with a one-time sign-in link (no password, no code given).
	SSO bool
	// Company: made by the company sign-in (OIDC), directly or through the
	// second factor that followed it.
	Company bool
	// MFAPassed: a second factor that existed before was checked at this
	// sign-in (not the set-up of a new one). Only then do the sign-in
	// providers claim amr "otp".
	MFAPassed bool
}

// CreateSession starts a session and returns the cookie value.
func (s *Store) CreateSession(ctx context.Context, userID int64, stage string, life time.Duration, ip, ua string) (string, *Session, error) {
	tok := auth.RandomToken(32)
	now := s.now()
	if len(ua) > 300 {
		ua = ua[:300]
	}
	x := &Session{Hash: auth.HashToken("session", tok), UserID: userID, Stage: stage, CreatedAt: now, LastSeen: now, ExpiresAt: now.Add(life), IP: ip, UserAgent: ua}
	_, err := s.db.Exec(ctx, `INSERT INTO sessions(token_hash, user_id, stage, created_at, last_seen, expires_at, ip, user_agent) VALUES($1,$2,$3,$4,$4,$5,$6,$7)`,
		x.Hash, userID, stage, now, x.ExpiresAt, ip, ua)
	return tok, x, err
}

// CreateActingSession starts a full session of a customer user for an
// administrator ("log in as"): admin is the name shown and audited,
// actingID the staff user (the session ends when that user is disabled
// or can no longer write); the panel shows a banner and every action is
// audited with both names.
func (s *Store) CreateActingSession(ctx context.Context, userID int64, admin string, actingID int64, life time.Duration, ip, ua string) (string, error) {
	if actingID <= 0 {
		return "", ErrNotFound
	}
	tok, x, err := s.CreateSession(ctx, userID, StageFull, life, ip, ua)
	if err != nil {
		return "", err
	}
	_, err = s.db.Exec(ctx, `UPDATE sessions SET acting_admin=$2, acting_user_id=$3 WHERE token_hash=$1`, x.Hash, truncate(admin, 100), actingID)
	return tok, err
}

// CreateSSOSession starts a full session of a customer user from a one-time
// sign-in link of the billing system: marked, because nobody typed a
// password or a code for it.
func (s *Store) CreateSSOSession(ctx context.Context, userID int64, life time.Duration, ip, ua string) (string, error) {
	tok, x, err := s.CreateSession(ctx, userID, StageFull, life, ip, ua)
	if err != nil {
		return "", err
	}
	_, err = s.db.Exec(ctx, `UPDATE sessions SET sso=true WHERE token_hash=$1`, x.Hash)
	return tok, err
}

// SessionByToken loads a session by cookie value; expired or idle sessions
// are deleted and reported as ErrNotFound. idle 0 disables the idle check.
func (s *Store) SessionByToken(ctx context.Context, tok string, idle time.Duration) (*Session, error) {
	if tok == "" {
		return nil, ErrNotFound
	}
	x := &Session{Hash: auth.HashToken("session", tok)}
	err := s.db.QueryRow(ctx, `SELECT user_id, stage, created_at, last_seen, expires_at, ip, user_agent, acting_admin, COALESCE(acting_user_id, 0), sso, company, mfa_passed FROM sessions WHERE token_hash=$1`, x.Hash).
		Scan(&x.UserID, &x.Stage, &x.CreatedAt, &x.LastSeen, &x.ExpiresAt, &x.IP, &x.UserAgent, &x.ActingAdmin, &x.ActingUserID, &x.SSO, &x.Company, &x.MFAPassed)
	if err != nil {
		return nil, notFound(err)
	}
	now := s.now()
	if now.After(x.ExpiresAt) || (idle > 0 && x.Stage == StageFull && now.Sub(x.LastSeen) > idle) {
		_ = s.DeleteSession(ctx, x.Hash)
		return nil, ErrNotFound
	}
	return x, nil
}

// TouchSession updates the last activity (at most once a minute).
func (s *Store) TouchSession(ctx context.Context, x *Session) error {
	now := s.now()
	if now.Sub(x.LastSeen) < time.Minute {
		return nil
	}
	x.LastSeen = now
	_, err := s.db.Exec(ctx, `UPDATE sessions SET last_seen=$2 WHERE token_hash=$1`, x.Hash, now)
	return err
}

// PromoteSession turns a second-factor-pending sign-in into a full session
// under a NEW token (the pre-auth token must not become a session token).
// The company sign-in mark (x.Company) and the second-factor mark
// (x.MFAPassed) go with it.
func (s *Store) PromoteSession(ctx context.Context, x *Session, life time.Duration) (string, error) {
	if err := s.DeleteSession(ctx, x.Hash); err != nil {
		return "", err
	}
	tok, n, err := s.CreateSession(ctx, x.UserID, StageFull, life, x.IP, x.UserAgent)
	if err == nil && (x.Company || x.MFAPassed) {
		_, err = s.db.Exec(ctx, `UPDATE sessions SET company=$2, mfa_passed=$3 WHERE token_hash=$1`, n.Hash, x.Company, x.MFAPassed)
	}
	return tok, err
}

// MarkSessionCompany notes that x was made by the company sign-in.
func (s *Store) MarkSessionCompany(ctx context.Context, x *Session) error {
	_, err := s.db.Exec(ctx, `UPDATE sessions SET company=true WHERE token_hash=$1`, x.Hash)
	if err == nil {
		x.Company = true
	}
	return err
}

// CountSessionCode notes one more code tried on a password-verified
// sign-in waiting for its second factor and returns how many were tried,
// this one included (counted before the code is checked, so parallel
// requests cannot pass the limit). ErrNotFound: no such sign-in.
func (s *Store) CountSessionCode(ctx context.Context, hash string) (int, error) {
	var n int
	err := s.db.QueryRow(ctx, `UPDATE sessions SET code_attempts=code_attempts+1 WHERE token_hash=$1 AND stage='mfa' RETURNING code_attempts`, hash).Scan(&n)
	return n, notFound(err)
}

// EndOtherSessions signs a user out everywhere but in the session keep
// (a hash, or "" for all) and returns how many sessions ended.
func (s *Store) EndOtherSessions(ctx context.Context, userID int64, keep string) (int64, error) {
	tag, err := s.db.Exec(ctx, `DELETE FROM sessions WHERE user_id=$1 AND token_hash<>$2`, userID, keep)
	return tag.RowsAffected(), err
}

// SessionAlive reports whether a full session (by hash) still exists and
// has not expired.
func (s *Store) SessionAlive(ctx context.Context, hash string) bool {
	var n int
	err := s.db.QueryRow(ctx, `SELECT count(*) FROM sessions WHERE token_hash=$1 AND stage='full' AND expires_at > $2`, hash, s.now()).Scan(&n)
	return err == nil && n == 1
}

// DeleteSession signs a session out.
func (s *Store) DeleteSession(ctx context.Context, hash string) error {
	_, err := s.db.Exec(ctx, `DELETE FROM sessions WHERE token_hash=$1`, hash)
	return err
}

// UserSessions lists the sessions of a user.
func (s *Store) UserSessions(ctx context.Context, userID int64) ([]Session, error) {
	rows, err := s.db.Query(ctx, `SELECT token_hash, stage, created_at, last_seen, expires_at, ip, user_agent FROM sessions WHERE user_id=$1 AND stage='full' ORDER BY last_seen DESC`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Session
	for rows.Next() {
		x := Session{UserID: userID}
		if err := rows.Scan(&x.Hash, &x.Stage, &x.CreatedAt, &x.LastSeen, &x.ExpiresAt, &x.IP, &x.UserAgent); err != nil {
			return nil, err
		}
		out = append(out, x)
	}
	return out, rows.Err()
}

// PurgeSessions deletes expired sessions.
func (s *Store) PurgeSessions(ctx context.Context) error {
	_, err := s.db.Exec(ctx, `DELETE FROM sessions WHERE expires_at < $1`, s.now())
	return err
}
