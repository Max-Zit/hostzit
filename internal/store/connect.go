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
	// (one transaction: the mark and the revocation go together)
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var readID, actionID *int64
	err = tx.QueryRow(ctx, `UPDATE connect_codes SET reused=true WHERE code_hash=$1 AND used_at IS NOT NULL AND expires_at > $2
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
			if _, err := tx.Exec(ctx, `DELETE FROM api_tokens WHERE id=$1`, *id); err != nil {
				return nil, nil, err
			}
			revoked = append(revoked, *id)
		}
	}
	if len(revoked) > 0 {
		if _, err := tx.Exec(ctx, `DELETE FROM connect_links WHERE read_token_id IS NULL AND action_token_id IS NULL`); err != nil {
			return nil, nil, err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, nil, err
	}
	return nil, revoked, ErrCodeReused
}

// ConnectIssue is what an exchange makes the tokens of a connection from.
type ConnectIssue struct {
	Code        string // the plain code: the tokens are noted on it
	UserID      int64  // the approver, who owns the tokens
	ApprovedBy  string // the approver's user name
	Origin      string
	RedirectURI string
	Name        string // the console name FullZit sent
	CallerIP    string // the address of the exchange; the tokens work only from it
	ReadName    string // token names
	ActionName  string
	Action      bool // an action token too
	ValidDays   int
}

// ConnectIssued is the result of an exchange.
type ConnectIssued struct {
	Link        *ConnectLink
	ReadToken   string // plain secrets, returned once
	ActionToken string // "" without an action token
	Renewed     bool   // the FullZit was connected before (same token records)
	ExpiresAt   *time.Time
}

// connectLock is the class of the transaction lock on the origin of a
// connection (pg_advisory_xact_lock(class, hashtext(origin))): it also
// covers an origin that has no row yet.
const connectLock = 7263201

// IssueConnectTokens makes the tokens of a connection, or renews those of
// the same FullZit, in one transaction under a lock on the origin: two
// exchanges for one FullZit run one after the other, so the second renews
// what the first made instead of leaving it behind. A renewal gives the
// same token records a new secret, owner, lifetime and scopes (what hangs
// on a token id, such as stored idempotency answers, stays with it); an
// action token that is no longer wanted is revoked. The tokens are noted
// on the code; when the code was used a second time meanwhile the result
// is ErrCodeReused and nothing changes. Any failure changes nothing: the
// old secrets keep working.
func (s *Store) IssueConnectTokens(ctx context.Context, in ConnectIssue) (*ConnectIssued, error) {
	allowed := []string{in.CallerIP}
	readName, allowedOK, err := checkToken(in.ReadName, in.ValidDays, []string{ScopeRead}, allowed)
	if err != nil {
		return nil, err
	}
	actName := ""
	if in.Action {
		if actName, _, err = checkToken(in.ActionName, in.ValidDays, []string{ScopeSuspend}, allowed); err != nil {
			return nil, err
		}
	}
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1, hashtext($2))`, connectLock, in.Origin); err != nil {
		return nil, err
	}
	old, err := scanConnectLink(tx.QueryRow(ctx, `SELECT `+connectLinkCols+` FROM connect_links WHERE origin=$1 FOR UPDATE`, in.Origin))
	if errors.Is(err, ErrNotFound) {
		old = nil
	} else if err != nil {
		return nil, err
	}
	out := &ConnectIssued{Renewed: old != nil && (old.ReadTokenID != nil || old.ActionTokenID != nil)}
	issue := func(oldID *int64, name, scope string) (int64, string, error) {
		if oldID != nil {
			tok, err := s.renewAPIToken(ctx, tx, *oldID, in.UserID, name, in.ValidDays, []string{scope}, allowedOK)
			if err == nil {
				_, err = tx.Exec(ctx, `UPDATE api_tokens SET connect=true WHERE id=$1`, *oldID)
				return *oldID, tok, err
			}
			if !errors.Is(err, ErrNotFound) {
				return 0, "", err
			}
		}
		return s.insertAPIToken(ctx, tx, in.UserID, name, in.ValidDays, []string{scope}, allowedOK, true)
	}
	var oldRead, oldAct *int64
	if old != nil {
		oldRead, oldAct = old.ReadTokenID, old.ActionTokenID
	}
	l := &ConnectLink{Origin: in.Origin, RedirectURI: in.RedirectURI, Name: truncate(in.Name, 200), CallerIP: truncate(in.CallerIP, 64), ApprovedBy: in.ApprovedBy}
	readID, readTok, err := issue(oldRead, readName, ScopeRead)
	if err != nil {
		return nil, err
	}
	l.ReadTokenID, out.ReadToken = &readID, readTok
	if in.Action {
		actID, tok, err := issue(oldAct, actName, ScopeSuspend)
		if err != nil {
			return nil, err
		}
		l.ActionTokenID, out.ActionToken = &actID, tok
	} else if oldAct != nil {
		if _, err := tx.Exec(ctx, `DELETE FROM api_tokens WHERE id=$1`, *oldAct); err != nil {
			return nil, err
		}
	}
	now := s.now()
	err = tx.QueryRow(ctx, `INSERT INTO connect_links(origin, redirect_uri, name, caller_ip, read_token_id, action_token_id, created_by, approved_by, created_at, approved_at)
		VALUES($1,$2,$3,$4,$5,$6,$7,$7,$8,$8)
		ON CONFLICT (origin) DO UPDATE SET redirect_uri=EXCLUDED.redirect_uri, name=EXCLUDED.name, caller_ip=EXCLUDED.caller_ip, read_token_id=EXCLUDED.read_token_id,
			action_token_id=EXCLUDED.action_token_id, approved_by=EXCLUDED.approved_by, approved_at=EXCLUDED.approved_at
		RETURNING id, created_by, created_at`, l.Origin, l.RedirectURI, l.Name, l.CallerIP, l.ReadTokenID, l.ActionTokenID, l.ApprovedBy, now).
		Scan(&l.ID, &l.CreatedBy, &l.CreatedAt)
	if err != nil {
		return nil, err
	}
	l.ApprovedAt = now
	// last: note the tokens on the code. A second use that came first has
	// marked it reused (this transaction then changes nothing); one that
	// comes now waits for this row and revokes what was noted here.
	var reused bool
	err = tx.QueryRow(ctx, `UPDATE connect_codes SET read_token_id=$2, action_token_id=$3 WHERE code_hash=$1 RETURNING reused`,
		auth.HashToken("connect", in.Code), l.ReadTokenID, l.ActionTokenID).Scan(&reused)
	if err != nil {
		return nil, notFound(err)
	}
	if reused {
		return nil, ErrCodeReused
	}
	if err := tx.QueryRow(ctx, `SELECT expires_at FROM api_tokens WHERE id=$1`, readID).Scan(&out.ExpiresAt); err != nil {
		return nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	out.Link = l
	return out, nil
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
