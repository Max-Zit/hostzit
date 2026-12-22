package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/max-zit/hostzit/internal/auth"
)

// ---- CONNECT v1: one-click connection of FullZit

// ConnectCode is a one-time code an administrator allowed on /connect.
type ConnectCode struct {
	RedirectURI string
	Origin      string // https://host[:port] of RedirectURI
	Challenge   string // base64url SHA-256 of the PKCE verifier
	Access      string // "read" or "read_act"
	UserID      int64  // the approving administrator
	Name        string // the console name FullZit sent (untrusted text)
	ValidDays   int
	ExpiresAt   time.Time
}

// ConnectCodeLife is how long a code may be exchanged.
const ConnectCodeLife = 2 * time.Minute

// CreateConnectCode stores a new code (hashed) and returns the plain code.
func (s *Store) CreateConnectCode(ctx context.Context, c ConnectCode) (string, error) {
	code := auth.RandomToken(32)
	now := s.now()
	_, err := s.db.Exec(ctx, `INSERT INTO connect_codes(code_hash, redirect_uri, origin, challenge, access, user_id, name, valid_days, created_at, expires_at)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`,
		auth.HashToken("connect", code), c.RedirectURI, c.Origin, c.Challenge, c.Access, c.UserID, truncate(c.Name, 200), c.ValidDays, now, now.Add(ConnectCodeLife))
	return code, err
}

// ErrCodeReused: the code was exchanged before, within its lifetime; what
// that exchange made has been revoked.
var ErrCodeReused = fmt.Errorf("connect code used %s", "twice")

// RedeemConnectCode takes a code for exchange: it marks the code used (a
// code works once, whatever the result of the checks that follow) and
// returns it. An unknown or expired code gives ErrNotFound. A code that
// was used before within its 2 minutes is marked as reused, the tokens its
// first exchange made are revoked, and ErrCodeReused is returned with the
// ids of the revoked tokens.
func (s *Store) RedeemConnectCode(ctx context.Context, code string) (*ConnectCode, []int64, error) {
	if code == "" || len(code) > 200 {
		return nil, nil, ErrNotFound
	}
	h := auth.HashToken("connect", code)
	now := s.now()
	var c ConnectCode
	err := s.db.QueryRow(ctx, `UPDATE connect_codes SET used_at=$2 WHERE code_hash=$1 AND used_at IS NULL AND expires_at > $2
		RETURNING redirect_uri, origin, challenge, access, user_id, name, valid_days, expires_at`, h, now).
		Scan(&c.RedirectURI, &c.Origin, &c.Challenge, &c.Access, &c.UserID, &c.Name, &c.ValidDays, &c.ExpiresAt)
	if err == nil {
		return &c, nil, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return nil, nil, err
	}
	// used before: within its lifetime that is a replay of a code that
	// leaked; revoke what the first exchange made
	var readID, actionID *int64
	err = s.db.QueryRow(ctx, `UPDATE connect_codes SET reused=true WHERE code_hash=$1 AND used_at IS NOT NULL AND expires_at > $2
		RETURNING read_token_id, action_token_id`, h, now).Scan(&readID, &actionID)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil, ErrNotFound
	}
	if err != nil {
		return nil, nil, err
	}
	var revoked []int64
	for _, id := range []*int64{readID, actionID} {
		if id != nil {
			if err := s.DeleteAPITokenByID(ctx, *id); err != nil {
				return nil, nil, err
			}
			revoked = append(revoked, *id)
		}
	}
	if len(revoked) > 0 {
		if _, err := s.db.Exec(ctx, `DELETE FROM connect_links WHERE read_token_id IS NULL AND action_token_id IS NULL`); err != nil {
			return nil, nil, err
		}
	}
	return nil, revoked, ErrCodeReused
}

// ConnectCodeMade notes the tokens an exchange made. It reports whether the
// code was used a second time meanwhile; the caller then revokes them.
func (s *Store) ConnectCodeMade(ctx context.Context, code string, readID int64, actionID *int64) (reused bool, err error) {
	err = s.db.QueryRow(ctx, `UPDATE connect_codes SET read_token_id=$2, action_token_id=$3 WHERE code_hash=$1 RETURNING reused`,
		auth.HashToken("connect", code), readID, actionID).Scan(&reused)
	return reused, notFound(err)
}

// PruneConnectCodes drops codes whose lifetime has ended (a used code
// stays for its 2 minutes, so that a second use can revoke its tokens).
func (s *Store) PruneConnectCodes(ctx context.Context) error {
	_, err := s.db.Exec(ctx, `DELETE FROM connect_codes WHERE expires_at <= $1`, s.now())
	return err
}

// ConnectLink is a connected FullZit.
type ConnectLink struct {
	ID            int64
	Origin        string // https://host[:port] of the redirect URI
	RedirectURI   string
	Name          string
	CallerIP      string // the address the exchange came from
	ReadTokenID   *int64
	ActionTokenID *int64
	CreatedBy     string
	ApprovedBy    string
	CreatedAt     time.Time
	ApprovedAt    time.Time
}

const connectLinkCols = `id, origin, redirect_uri, name, caller_ip, read_token_id, action_token_id, created_by, approved_by, created_at, approved_at`

func scanConnectLink(row pgx.Row) (*ConnectLink, error) {
	var l ConnectLink
	err := row.Scan(&l.ID, &l.Origin, &l.RedirectURI, &l.Name, &l.CallerIP, &l.ReadTokenID, &l.ActionTokenID, &l.CreatedBy, &l.ApprovedBy, &l.CreatedAt, &l.ApprovedAt)
	if err != nil {
		return nil, notFound(err)
	}
	return &l, nil
}

// ConnectLinkByOrigin finds the connection of a FullZit by its origin.
func (s *Store) ConnectLinkByOrigin(ctx context.Context, origin string) (*ConnectLink, error) {
	return scanConnectLink(s.db.QueryRow(ctx, `SELECT `+connectLinkCols+` FROM connect_links WHERE origin=$1`, origin))
}

// ConnectLinkByToken finds the connection whose read token has id.
func (s *Store) ConnectLinkByToken(ctx context.Context, readTokenID int64) (*ConnectLink, error) {
	return scanConnectLink(s.db.QueryRow(ctx, `SELECT `+connectLinkCols+` FROM connect_links WHERE read_token_id=$1`, readTokenID))
}

// ConnectLinkByID finds a connection.
func (s *Store) ConnectLinkByID(ctx context.Context, id int64) (*ConnectLink, error) {
	return scanConnectLink(s.db.QueryRow(ctx, `SELECT `+connectLinkCols+` FROM connect_links WHERE id=$1`, id))
}

// ConnectLinks lists the connections that still hold a token.
func (s *Store) ConnectLinks(ctx context.Context) ([]ConnectLink, error) {
	rows, err := s.db.Query(ctx, `SELECT `+connectLinkCols+` FROM connect_links WHERE read_token_id IS NOT NULL OR action_token_id IS NOT NULL ORDER BY origin, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ConnectLink
	for rows.Next() {
		l, err := scanConnectLink(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *l)
	}
	return out, rows.Err()
}

// SaveConnectLink creates or updates the connection of l.Origin. A new
// connection keeps CreatedBy/CreatedAt; an existing one keeps its own.
func (s *Store) SaveConnectLink(ctx context.Context, l *ConnectLink) error {
	now := s.now()
	return s.db.QueryRow(ctx, `INSERT INTO connect_links(origin, redirect_uri, name, caller_ip, read_token_id, action_token_id, created_by, approved_by, created_at, approved_at)
		VALUES($1,$2,$3,$4,$5,$6,$7,$7,$8,$8)
		ON CONFLICT (origin) DO UPDATE SET redirect_uri=EXCLUDED.redirect_uri, name=EXCLUDED.name, caller_ip=EXCLUDED.caller_ip, read_token_id=EXCLUDED.read_token_id,
			action_token_id=EXCLUDED.action_token_id, approved_by=EXCLUDED.approved_by, approved_at=EXCLUDED.approved_at
		RETURNING id`, l.Origin, l.RedirectURI, truncate(l.Name, 200), truncate(l.CallerIP, 64), l.ReadTokenID, l.ActionTokenID, l.ApprovedBy, now).Scan(&l.ID)
}

// DeleteConnectLink ends a connection: both tokens are revoked.
func (s *Store) DeleteConnectLink(ctx context.Context, id int64) (*ConnectLink, error) {
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	l, err := scanConnectLink(tx.QueryRow(ctx, `DELETE FROM connect_links WHERE id=$1 RETURNING `+connectLinkCols, id))
	if err != nil {
		return nil, err
	}
	for _, t := range []*int64{l.ReadTokenID, l.ActionTokenID} {
		if t != nil {
			if _, err := tx.Exec(ctx, `DELETE FROM api_tokens WHERE id=$1`, *t); err != nil {
				return nil, err
			}
		}
	}
	return l, tx.Commit(ctx)
}

// MarkConnectToken marks a token as one of a FullZit connection: it then
// works only while its owner is an administrator.
func (s *Store) MarkConnectToken(ctx context.Context, id int64) error {
	_, err := s.db.Exec(ctx, `UPDATE api_tokens SET connect=true WHERE id=$1`, id)
	return err
}

// DropEmptyConnectLinks removes connections whose tokens were all revoked
// (in the token list): the FullZit is unknown again.
func (s *Store) DropEmptyConnectLinks(ctx context.Context) error {
	_, err := s.db.Exec(ctx, `DELETE FROM connect_links WHERE read_token_id IS NULL AND action_token_id IS NULL`)
	return err
}

// ConnectLinkRow is a connection with what the overview shows of its tokens.
type ConnectLinkRow struct {
	ConnectLink
	ExpiresAt *time.Time // of the read token
	LastUsed  *time.Time // of either token
	Action    bool
}

// ConnectLinkRows lists the connections for Settings → FullZit connections.
func (s *Store) ConnectLinkRows(ctx context.Context) ([]ConnectLinkRow, error) {
	links, err := s.ConnectLinks(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]ConnectLinkRow, 0, len(links))
	for _, l := range links {
		row := ConnectLinkRow{ConnectLink: l, Action: l.ActionTokenID != nil}
		for _, id := range []*int64{l.ReadTokenID, l.ActionTokenID} {
			if id == nil {
				continue
			}
			t, err := s.APIToken(ctx, *id)
			if err != nil {
				continue
			}
			if id == l.ReadTokenID {
				row.ExpiresAt = t.ExpiresAt
			}
			if t.LastUsed != nil && (row.LastUsed == nil || t.LastUsed.After(*row.LastUsed)) {
				row.LastUsed = t.LastUsed
			}
		}
		out = append(out, row)
	}
	return out, nil
}
