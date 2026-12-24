package store

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/max-zit/hostzit/internal/auth"
	"github.com/max-zit/hostzit/internal/netacl"
)

// ---- REST API tokens

// APIToken is a token for the REST API; it acts as its user.
type APIToken struct {
	ID        int64
	UserID    int64
	Name      string
	CreatedAt time.Time
	ExpiresAt *time.Time
	LastUsed  *time.Time
	LastIP    string
	Scopes    []string
	// AllowedIPs: the token works only from these addresses or networks
	// (empty = from everywhere the admin port may be reached).
	AllowedIPs []string
	// Connect: a token of a FullZit connection (works only while its owner
	// is an administrator)
	Connect bool
}

// Scopes of API tokens. ScopeRead covers every reading call of the billing
// API (the GETs of customers:read and usage:read) and never a write.
// ScopeSuspend allows only suspending and unsuspending customers.
var Scopes = []string{"customers:read", "customers:write", ScopeSuspend, "usage:read", "sso:create", "dns:mail", ScopeRead}

// ScopeRead is the read-only scope for monitoring (FullZit).
const ScopeRead = "read"

// ScopeSuspend allows exactly POST /customers/{id}/suspend and /unsuspend
// (the action token of a FullZit connection); nothing else accepts it.
const ScopeSuspend = "customers:suspend"

// HasScope reports whether a token may do something.
func (t *APIToken) HasScope(sc string) bool {
	for _, x := range t.Scopes {
		if x == sc {
			return true
		}
	}
	return false
}

// AllowsIP reports whether the token may be used from ip.
func (t *APIToken) AllowsIP(ip string) bool {
	if len(t.AllowedIPs) == 0 {
		return true
	}
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	a = a.Unmap()
	ps, err := netacl.Parse(t.AllowedIPs)
	if err != nil {
		return false
	}
	for _, p := range ps {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// CleanTokenAddresses checks and normalizes the allowed addresses of a token.
func CleanTokenAddresses(list []string) ([]string, error) {
	if len(list) > 20 {
		return nil, errors.New("a token takes at most 20 addresses or networks")
	}
	ps, err := netacl.Parse(list)
	if err != nil {
		return nil, err
	}
	return netacl.Strings(ps), nil
}

// APITokenPrefix starts every API token (easy to recognise in secret scans).
const APITokenPrefix = "hzt_"

// ErrBadToken is returned for unknown, expired or disabled tokens.
var ErrBadToken = errors.New("invalid API token")

// ErrTokenExpired is the ErrBadToken of a token that exists but has
// expired (errors.Is(err, ErrBadToken) holds for it too).
var ErrTokenExpired = fmt.Errorf("expired: %w", ErrBadToken)

// ErrTokenOwner is the ErrBadToken of a FullZit connection token whose
// owner is no longer an administrator.
var ErrTokenOwner = fmt.Errorf("owner no longer an administrator: %w", ErrBadToken)

// ErrTokenOwnerDisabled is the ErrBadToken of a real token whose owner is
// disabled or gone: not a guess (an EmailZit link keeps sending it).
var ErrTokenOwnerDisabled = fmt.Errorf("owner disabled: %w", ErrBadToken)

// ErrTokenAddress: the token is valid but not allowed from this address.
var ErrTokenAddress = errors.New("the token may not be used from this address")

// CreateAPIToken makes a token for a user; the plain token is returned once.
// allowed restricts the token to addresses or networks (nil = everywhere).
// A user may hold at most 20 such tokens; the tokens of FullZit
// connections do not count toward that (each connection needs a confirmed
// Allow and holds at most two).
func (s *Store) CreateAPIToken(ctx context.Context, userID int64, name string, validDays int, scopes, allowed []string) (int64, string, error) {
	name, allowed, err := checkToken(name, validDays, scopes, allowed)
	if err != nil {
		return 0, "", err
	}
	var n int
	if err := s.db.QueryRow(ctx, `SELECT count(*) FROM api_tokens WHERE user_id=$1 AND NOT connect`, userID).Scan(&n); err != nil {
		return 0, "", err
	}
	if n >= 20 {
		return 0, "", errors.New("at most 20 API tokens per user")
	}
	return s.insertAPIToken(ctx, s.db, userID, name, validDays, scopes, allowed, false)
}

// querier is what a token change needs: the pool or a transaction.
type querier interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// insertAPIToken stores a checked new token; connect marks a token of a
// FullZit connection.
func (s *Store) insertAPIToken(ctx context.Context, q querier, userID int64, name string, validDays int, scopes, allowed []string, connect bool) (int64, string, error) {
	tok := APITokenPrefix + auth.RandomToken(30)
	var id int64
	err := q.QueryRow(ctx, `INSERT INTO api_tokens(user_id, name, token_hash, expires_at, created_at, scopes, allowed_ips, connect) VALUES($1,$2,$3,$4,$5,$6,$7,$8) RETURNING id`,
		userID, name, auth.HashToken("api", tok), s.tokenExpiry(validDays), s.now(), scopes, allowed, connect).Scan(&id)
	return id, tok, err
}

// checkToken checks the scopes, name, lifetime and addresses of a new or
// renewed token and returns the cleaned name and addresses.
func checkToken(name string, validDays int, scopes, allowed []string) (string, []string, error) {
	for _, sc := range scopes {
		ok := false
		for _, k := range Scopes {
			ok = ok || k == sc
		}
		if !ok {
			return "", nil, errors.New("unknown scope " + sc)
		}
	}
	if len(scopes) == 0 {
		return "", nil, errors.New("choose what the token may do")
	}
	var err error
	if name, err = cleanName(name); err != nil {
		return "", nil, err
	}
	if validDays < 0 || validDays > 3650 {
		return "", nil, errors.New("a token can be valid for up to 3650 days (0 = no limit)")
	}
	if allowed, err = CleanTokenAddresses(allowed); err != nil {
		return "", nil, err
	}
	return name, allowed, nil
}

// tokenExpiry is the end of a token valid for validDays (nil = no limit).
func (s *Store) tokenExpiry(validDays int) *time.Time {
	if validDays <= 0 {
		return nil
	}
	t := s.now().AddDate(0, 0, validDays)
	return &t
}

// RenewAPIToken gives the token with id a new secret, owner, name, scopes,
// addresses and lifetime but keeps its identity, so that what hangs on the
// token id (stored idempotency answers) stays with it: a FullZit
// connection made again. The plain token is returned once; ErrNotFound
// when the token no longer exists.
func (s *Store) RenewAPIToken(ctx context.Context, id, userID int64, name string, validDays int, scopes, allowed []string) (string, error) {
	name, allowed, err := checkToken(name, validDays, scopes, allowed)
	if err != nil {
		return "", err
	}
	return s.renewAPIToken(ctx, s.db, id, userID, name, validDays, scopes, allowed)
}

// renewAPIToken gives a checked token record a new secret (ErrNotFound
// when it no longer exists).
func (s *Store) renewAPIToken(ctx context.Context, q querier, id, userID int64, name string, validDays int, scopes, allowed []string) (string, error) {
	tok := APITokenPrefix + auth.RandomToken(30)
	tag, err := q.Exec(ctx, `UPDATE api_tokens SET user_id=$2, name=$3, token_hash=$4, expires_at=$5, created_at=$6, scopes=$7, allowed_ips=$8 WHERE id=$1`,
		id, userID, name, auth.HashToken("api", tok), s.tokenExpiry(validDays), s.now(), scopes, allowed)
	if err != nil {
		return "", err
	}
	if tag.RowsAffected() == 0 {
		return "", ErrNotFound
	}
	return tok, nil
}

// APIToken returns a token by id (without its secret).
func (s *Store) APIToken(ctx context.Context, id int64) (*APIToken, error) {
	var t APIToken
	err := s.db.QueryRow(ctx, `SELECT id, user_id, name, created_at, expires_at, last_used, last_ip, scopes, allowed_ips FROM api_tokens WHERE id=$1`, id).
		Scan(&t.ID, &t.UserID, &t.Name, &t.CreatedAt, &t.ExpiresAt, &t.LastUsed, &t.LastIP, &t.Scopes, &t.AllowedIPs)
	if err != nil {
		return nil, notFound(err)
	}
	return &t, nil
}

// APITokens lists a user's tokens.
func (s *Store) APITokens(ctx context.Context, userID int64) ([]APIToken, error) {
	rows, err := s.db.Query(ctx, `SELECT id, user_id, name, created_at, expires_at, last_used, last_ip, scopes, allowed_ips FROM api_tokens WHERE user_id=$1 ORDER BY created_at DESC`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []APIToken
	for rows.Next() {
		var t APIToken
		if err := rows.Scan(&t.ID, &t.UserID, &t.Name, &t.CreatedAt, &t.ExpiresAt, &t.LastUsed, &t.LastIP, &t.Scopes, &t.AllowedIPs); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// DeleteAPIToken revokes a token of a user.
func (s *Store) DeleteAPIToken(ctx context.Context, userID, id int64) (string, error) {
	var name string
	err := s.db.QueryRow(ctx, `DELETE FROM api_tokens WHERE id=$1 AND user_id=$2 RETURNING name`, id, userID).Scan(&name)
	return name, notFound(err)
}

// APITokenExists reports whether the token with id is still there (an
// EmailZit link checks its own token).
func (s *Store) APITokenExists(ctx context.Context, id int64) (bool, error) {
	var ok bool
	err := s.db.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM api_tokens WHERE id=$1)`, id).Scan(&ok)
	return ok, err
}

// DeleteAPITokenByID revokes a token whatever its user (the EmailZit link
// keeps the id of the token it handed over).
func (s *Store) DeleteAPITokenByID(ctx context.Context, id int64) error {
	_, err := s.db.Exec(ctx, `DELETE FROM api_tokens WHERE id=$1`, id)
	return err
}

// UserByAPIToken finds the enabled user of a valid token and notes its use.
// A valid token used from an address it does not allow gives
// ErrTokenAddress and is not marked as used.
func (s *Store) UserByAPIToken(ctx context.Context, token, ip string) (*User, *APIToken, error) {
	if !strings.HasPrefix(token, APITokenPrefix) || len(token) > 200 {
		return nil, nil, ErrBadToken
	}
	var t APIToken
	err := s.db.QueryRow(ctx, `SELECT id, user_id, name, created_at, expires_at, scopes, allowed_ips, connect FROM api_tokens WHERE token_hash=$1`, auth.HashToken("api", token)).
		Scan(&t.ID, &t.UserID, &t.Name, &t.CreatedAt, &t.ExpiresAt, &t.Scopes, &t.AllowedIPs, &t.Connect)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil, ErrBadToken
	}
	if err != nil {
		return nil, nil, err
	}
	// the token comes back with these errors: the caller tells a real
	// token (an EmailZit link's) from a guess
	if t.ExpiresAt != nil && s.now().After(*t.ExpiresAt) {
		return nil, &t, ErrTokenExpired
	}
	if !t.AllowsIP(ip) {
		return nil, &t, ErrTokenAddress
	}
	u, err := s.UserByID(ctx, t.UserID)
	if err != nil || u.Disabled {
		return nil, &t, ErrTokenOwnerDisabled
	}
	if t.Connect && !u.IsAdmin() {
		return nil, &t, ErrTokenOwner
	}
	_, _ = s.db.Exec(ctx, `UPDATE api_tokens SET last_used=$2, last_ip=$3 WHERE id=$1`, t.ID, s.now(), truncate(ip, 64))
	return u, &t, nil
}
