package store

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/max-zit/hostzit/internal/auth"
)

// M1 (0.17): several second factors per account. Each authenticator app
// has its own secret and its own replay guard (last accepted step). The
// oldest app is mirrored into users.totp_secret / totp_last_step so that a
// rollback to 0.16 still signs in with it.

// MaxFactors is how many second factors one account may have: each one is
// one more secret a guessed code can hit.
const MaxFactors = 5

// totpPurpose seals the secrets of authenticator apps (the same as
// users.totp_secret, so the oldest can be mirrored there byte for byte).
const totpPurpose = "users.totp_secret"

// pendingPurpose seals an authenticator app being added in a session.
const pendingPurpose = "sessions.pending_totp"

var (
	// ErrLastFactor refuses to remove the only second factor.
	ErrLastFactor = errors.New("the last authenticator app cannot be removed; add another one first")
	// ErrTooManyFactors refuses a sixth factor.
	ErrTooManyFactors = errors.New("an account can have at most 5 second factors; remove one first")
	// ErrSessionGone refuses a change from a session that ended meanwhile.
	ErrSessionGone = errors.New("your session ended; sign in again")
	// ErrNoPending refuses to add an app that was not prepared.
	ErrNoPending = errors.New("the set-up of this authenticator app expired; start again")
)

// Factor is one second factor of a user (no secret).
type Factor struct {
	ID         int64
	Kind       string
	Name       string
	RPID       string // security keys: the host name they work on
	CreatedAt  time.Time
	LastUsedAt *time.Time
}

// CleanFactorName trims a factor's name and checks its length.
func CleanFactorName(name string) (string, error) {
	name = strings.Join(strings.Fields(name), " ")
	if name == "" {
		return "", errFactorNameEmpty
	}
	if !utf8.ValidString(name) || utf8.RuneCountInString(name) > 60 {
		return "", errFactorNameLong
	}
	// control and format characters (NUL, bidi overrides …) could make a
	// name look like another one in the list, the audit and the mails
	for _, r := range name {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return "", ErrFactorNameChars
		}
	}
	return name, nil
}

// lockUser starts a transaction holding the user's row: every code check
// and every change of the user's factors runs one after the other, so
// parallel requests cannot try more codes than counted and cannot add a
// factor twice.
func (s *Store) lockUser(ctx context.Context, userID int64) (pgx.Tx, error) {
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return nil, err
	}
	var one int
	if err := tx.QueryRow(ctx, `SELECT 1 FROM users WHERE id=$1 FOR UPDATE`, userID).Scan(&one); err != nil {
		_ = tx.Rollback(ctx)
		return nil, notFound(err)
	}
	if err := s.reconcileFactors(ctx, tx, userID); err != nil {
		_ = tx.Rollback(ctx)
		return nil, err
	}
	return tx, nil
}

// reconcileFactors brings user_factors in line with the users columns when
// an older version (after a rollback) changed them: second factor off →
// no factors; another secret than the oldest app → that secret is the
// only app. The replay guard takes the later of both steps.
func (s *Store) reconcileFactors(ctx context.Context, tx pgx.Tx, userID int64) error {
	var enabled bool
	var secret string
	var step int64
	if err := tx.QueryRow(ctx, `SELECT totp_enabled, totp_secret, totp_last_step FROM users WHERE id=$1`, userID).Scan(&enabled, &secret, &step); err != nil {
		return notFound(err)
	}
	if !enabled || secret == "" {
		_, err := tx.Exec(ctx, `DELETE FROM user_factors WHERE user_id=$1`, userID)
		return err
	}
	var id int64
	var fsecret string
	err := tx.QueryRow(ctx, `SELECT id, secret FROM user_factors WHERE user_id=$1 AND kind='totp' ORDER BY id LIMIT 1`, userID).Scan(&id, &fsecret)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && fsecret != secret) {
		if _, err := tx.Exec(ctx, `DELETE FROM user_factors WHERE user_id=$1`, userID); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO user_factors (user_id, kind, name, secret, last_step, created_at) VALUES ($1,'totp','Authenticator app',$2,$3,$4)`,
			userID, secret, step, s.now())
		return err
	}
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `UPDATE user_factors SET last_step=$2 WHERE id=$1 AND last_step<$2`, id, step)
	return err
}

// mirrorOldest copies the oldest authenticator app into the users columns
// (what 0.16 reads).
func mirrorOldest(ctx context.Context, tx pgx.Tx, userID int64) error {
	_, err := tx.Exec(ctx, `UPDATE users u SET totp_secret=f.secret, totp_last_step=f.last_step
		FROM (SELECT secret, last_step FROM user_factors WHERE user_id=$1 AND kind='totp' ORDER BY id LIMIT 1) f
		WHERE u.id=$1`, userID)
	return err
}

// Factors lists the second factors of a user, oldest first.
func (s *Store) Factors(ctx context.Context, userID int64) ([]Factor, error) {
	tx, err := s.lockUser(ctx, userID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	rows, err := tx.Query(ctx, `SELECT id, kind, name, rp_id, created_at, last_used_at FROM user_factors WHERE user_id=$1 ORDER BY id`, userID)
	if err != nil {
		return nil, err
	}
	list, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (Factor, error) {
		var f Factor
		err := r.Scan(&f.ID, &f.Kind, &f.Name, &f.RPID, &f.CreatedAt, &f.LastUsedAt)
		return f, err
	})
	if err != nil {
		return nil, err
	}
	return list, tx.Commit(ctx)
}

// VerifyTOTP checks a code against every authenticator app of the user,
// one request after the other, each app with its own replay guard. It
// returns the name of the app that matched.
func (s *Store) VerifyTOTP(ctx context.Context, userID int64, code string, now time.Time) (string, bool, error) {
	tx, err := s.lockUser(ctx, userID)
	if err != nil {
		return "", false, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	type app struct {
		id     int64
		name   string
		secret string
		last   int64
	}
	rows, err := tx.Query(ctx, `SELECT id, name, secret, last_step FROM user_factors WHERE user_id=$1 AND kind='totp' ORDER BY id`, userID)
	if err != nil {
		return "", false, err
	}
	apps, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (app, error) {
		var a app
		err := r.Scan(&a.id, &a.name, &a.secret, &a.last)
		return a, err
	})
	if err != nil {
		return "", false, err
	}
	for _, a := range apps {
		secret, err := s.box.open(totpPurpose, a.secret)
		if err != nil {
			return "", false, err
		}
		step, ok := auth.TOTPVerify(secret, code, now, a.last)
		if !ok {
			continue
		}
		if _, err := tx.Exec(ctx, `UPDATE user_factors SET last_step=$2, last_used_at=$3 WHERE id=$1`, a.id, step, now); err != nil {
			return "", false, err
		}
		if err := mirrorOldest(ctx, tx, userID); err != nil {
			return "", false, err
		}
		return a.name, true, tx.Commit(ctx)
	}
	return "", false, nil
}

// TOTPCodeUsed reports whether code is the code of an app of the user that
// was already accepted (a slip, such as a code sent twice, not a guess).
func (s *Store) TOTPCodeUsed(ctx context.Context, userID int64, code string, now time.Time) bool {
	rows, err := s.db.Query(ctx, `SELECT secret, last_step FROM user_factors WHERE user_id=$1 AND kind='totp'`, userID)
	if err != nil {
		return false
	}
	type app struct {
		secret string
		last   int64
	}
	apps, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (app, error) {
		var a app
		err := r.Scan(&a.secret, &a.last)
		return a, err
	})
	if err != nil {
		return false
	}
	for _, a := range apps {
		secret, err := s.box.open(totpPurpose, a.secret)
		if err != nil || a.last == 0 {
			continue
		}
		// a code of an already used step inside the window of now
		if _, ok := auth.TOTPVerify(secret, code, now, a.last-2); ok {
			if _, fresh := auth.TOTPVerify(secret, code, now, a.last); !fresh {
				return true
			}
		}
	}
	return false
}

// PendingTTL is how long the second step of adding an app may take after
// the password and an existing code were confirmed.
const PendingTTL = 10 * time.Minute

type pendingApp struct {
	Secret string `json:"s"`
	Name   string `json:"n"`
	At     int64  `json:"t"`
}

// SetPendingFactor stores the secret of an authenticator app being added
// in this session, after the password and a code of an existing factor
// were confirmed (replacing an earlier one; "" clears it).
func (s *Store) SetPendingFactor(ctx context.Context, sessionHash, secret, name string) error {
	v := ""
	if secret != "" {
		b, _ := json.Marshal(pendingApp{Secret: secret, Name: name, At: s.now().Unix()}) // #nosec G117 -- sealed (AES-GCM) on the next line before it is stored
		v = s.box.seal(pendingPurpose, string(b))
	}
	tag, err := s.db.Exec(ctx, `UPDATE sessions SET pending_totp=$2 WHERE token_hash=$1 AND stage='full'`, sessionHash, v)
	if err == nil && tag.RowsAffected() == 0 {
		return ErrSessionGone
	}
	return err
}

// openPending reads a pending app; an expired or unreadable one is none.
func (s *Store) openPending(sealed string) (pendingApp, bool) {
	var p pendingApp
	raw, err := s.box.open(pendingPurpose, sealed)
	if err != nil || raw == "" || json.Unmarshal([]byte(raw), &p) != nil || p.Secret == "" {
		return pendingApp{}, false
	}
	if s.now().Sub(time.Unix(p.At, 0)) > PendingTTL {
		return pendingApp{}, false
	}
	return p, true
}

// PendingFactor returns the secret and name of the app being added in this
// session ("" when none or expired).
func (s *Store) PendingFactor(ctx context.Context, sessionHash string) (string, string, error) {
	var sealed string
	if err := s.db.QueryRow(ctx, `SELECT pending_totp FROM sessions WHERE token_hash=$1`, sessionHash).Scan(&sealed); err != nil {
		return "", "", notFound(err)
	}
	p, ok := s.openPending(sealed)
	if !ok {
		return "", "", nil
	}
	return p.Secret, p.Name, nil
}

// AddTOTPFactor turns the pending app of the session into a new
// authenticator app. The session is checked again inside the same
// transaction: a session that ended meanwhile (password change, sign-out,
// reset) adds nothing; secret must be the one whose code was checked, and
// step is the step of that code.
func (s *Store) AddTOTPFactor(ctx context.Context, userID int64, sessionHash, secret string, step int64) (int64, error) {
	tx, err := s.lockUser(ctx, userID)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var sealed string
	err = tx.QueryRow(ctx, `SELECT pending_totp FROM sessions WHERE token_hash=$1 AND user_id=$2 AND stage='full' AND expires_at>$3 FOR UPDATE`,
		sessionHash, userID, s.now()).Scan(&sealed)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, ErrSessionGone
	} else if err != nil {
		return 0, err
	}
	p, ok := s.openPending(sealed)
	if !ok || subtle.ConstantTimeCompare([]byte(p.Secret), []byte(secret)) != 1 {
		return 0, ErrNoPending
	}
	name, err := CleanFactorName(p.Name)
	if err != nil {
		return 0, err
	}
	var enabled bool
	var n int
	if err := tx.QueryRow(ctx, `SELECT u.totp_enabled, (SELECT count(*) FROM user_factors WHERE user_id=$1) FROM users u WHERE u.id=$1`, userID).Scan(&enabled, &n); err != nil {
		return 0, err
	}
	if !enabled || n == 0 {
		return 0, errNoTwoFactor
	}
	if n >= MaxFactors {
		return 0, ErrTooManyFactors
	}
	var id int64
	if err := tx.QueryRow(ctx, `INSERT INTO user_factors (user_id, kind, name, secret, last_step, created_at) VALUES ($1,'totp',$2,$3,$4,$5) RETURNING id`,
		userID, name, s.box.seal(totpPurpose, secret), step, s.now()).Scan(&id); err != nil {
		return 0, err
	}
	if _, err := tx.Exec(ctx, `UPDATE sessions SET pending_totp='' WHERE token_hash=$1`, sessionHash); err != nil {
		return 0, err
	}
	return id, tx.Commit(ctx)
}

// RenameFactor renames one of the user's factors.
func (s *Store) RenameFactor(ctx context.Context, userID, id int64, name string) error {
	name, err := CleanFactorName(name)
	if err != nil {
		return err
	}
	tag, err := s.db.Exec(ctx, `UPDATE user_factors SET name=$3 WHERE id=$2 AND user_id=$1`, userID, id, name)
	if err == nil && tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return err
}

// RemoveFactor removes one of the user's factors; the only one is never
// removed here (switching two-factor sign-in off is ResetTwoFactor). The
// session is checked again in the same transaction. It returns the name.
func (s *Store) RemoveFactor(ctx context.Context, userID, id int64, sessionHash string) (string, error) {
	tx, err := s.lockUser(ctx, userID)
	if err != nil {
		return "", err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var one int
	if err := tx.QueryRow(ctx, `SELECT 1 FROM sessions WHERE token_hash=$1 AND user_id=$2 AND stage='full' AND expires_at>$3 FOR UPDATE`,
		sessionHash, userID, s.now()).Scan(&one); errors.Is(err, pgx.ErrNoRows) {
		return "", ErrSessionGone
	} else if err != nil {
		return "", err
	}
	// security keys stand next to the authenticator apps: the last app
	// stays (sign-in set-up, step-up forms and a rollback to 0.16 need it)
	var apps int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM user_factors WHERE user_id=$1 AND kind='totp'`, userID).Scan(&apps); err != nil {
		return "", err
	}
	var name, kind string
	if err := tx.QueryRow(ctx, `SELECT name, kind FROM user_factors WHERE id=$2 AND user_id=$1`, userID, id).Scan(&name, &kind); err != nil {
		return "", notFound(err)
	}
	if kind == "totp" && apps <= 1 {
		return "", ErrLastFactor
	}
	if _, err := tx.Exec(ctx, `DELETE FROM user_factors WHERE id=$2 AND user_id=$1`, userID, id); err != nil {
		return "", err
	}
	if err := mirrorOldest(ctx, tx, userID); err != nil {
		return "", err
	}
	return name, tx.Commit(ctx)
}

// ---- security keys and passkeys (WebAuthn)

// ErrFactorNameChars refuses invisible characters in a name.
var ErrFactorNameChars = errors.New("the name cannot contain control characters")

// ErrKeyExists refuses a key that is registered already.
var ErrKeyExists = errors.New("this security key is registered already")

// Key is a registered security key or passkey.
type Key struct {
	FactorID  int64
	Name      string
	CredID    string // base64url
	PublicKey []byte // PKIX
	Alg       int
	SignCount uint32
	RPID      string
}

// Keys lists the security keys of a user, oldest first.
func (s *Store) Keys(ctx context.Context, userID int64) ([]Key, error) {
	tx, err := s.lockUser(ctx, userID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	rows, err := tx.Query(ctx, `SELECT id, name, cred_id, public_key, alg, sign_count, rp_id FROM user_factors WHERE user_id=$1 AND kind='webauthn' ORDER BY id`, userID)
	if err != nil {
		return nil, err
	}
	list, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (Key, error) {
		var k Key
		var n int64
		err := r.Scan(&k.FactorID, &k.Name, &k.CredID, &k.PublicKey, &k.Alg, &n, &k.RPID)
		k.SignCount = uint32(n & 0xffffffff) // #nosec G115 -- stored from a uint32
		return k, err
	})
	if err != nil {
		return nil, err
	}
	return list, tx.Commit(ctx)
}

// AddKeyFactor registers a security key. Like AddTOTPFactor it checks the
// session again in the same transaction and keeps the limit of factors.
func (s *Store) AddKeyFactor(ctx context.Context, userID int64, sessionHash string, k Key) (int64, error) {
	name, err := CleanFactorName(k.Name)
	if err != nil {
		return 0, err
	}
	tx, err := s.lockUser(ctx, userID)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var one int
	if err := tx.QueryRow(ctx, `SELECT 1 FROM sessions WHERE token_hash=$1 AND user_id=$2 AND stage='full' AND expires_at>$3 FOR UPDATE`,
		sessionHash, userID, s.now()).Scan(&one); errors.Is(err, pgx.ErrNoRows) {
		return 0, ErrSessionGone
	} else if err != nil {
		return 0, err
	}
	var enabled bool
	var n int
	if err := tx.QueryRow(ctx, `SELECT u.totp_enabled, (SELECT count(*) FROM user_factors WHERE user_id=$1) FROM users u WHERE u.id=$1`, userID).Scan(&enabled, &n); err != nil {
		return 0, err
	}
	if !enabled || n == 0 {
		return 0, errNoTwoFactor
	}
	if n >= MaxFactors {
		return 0, ErrTooManyFactors
	}
	var taken bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM user_factors WHERE kind='webauthn' AND cred_id=$1)`, k.CredID).Scan(&taken); err != nil {
		return 0, err
	}
	if taken {
		return 0, ErrKeyExists
	}
	var id int64
	if err := tx.QueryRow(ctx, `INSERT INTO user_factors (user_id, kind, name, cred_id, public_key, alg, sign_count, rp_id, created_at)
		VALUES ($1,'webauthn',$2,$3,$4,$5,$6,$7,$8) RETURNING id`,
		userID, name, k.CredID, k.PublicKey, k.Alg, int64(k.SignCount), k.RPID, s.now()).Scan(&id); err != nil {
		var pe *pgconn.PgError
		if errors.As(err, &pe) && pe.Code == "23505" {
			return 0, ErrKeyExists // the same key added by another account at the same moment
		}
		return 0, err
	}
	return id, tx.Commit(ctx)
}

// UseKey records a sign-in with a key: the new signature counter must be
// higher than the stored one (a counter that does not grow points to a
// cloned key; keys that do not count stay at 0). It reports false when
// another request used the key with that counter meanwhile.
func (s *Store) UseKey(ctx context.Context, userID, factorID int64, count uint32, now time.Time) (bool, error) {
	tx, err := s.lockUser(ctx, userID)
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	tag, err := tx.Exec(ctx, `UPDATE user_factors SET sign_count=$3, last_used_at=$4
		WHERE id=$2 AND user_id=$1 AND kind='webauthn' AND (sign_count < $3 OR ($3 = 0 AND sign_count = 0))`,
		userID, factorID, int64(count), now)
	if err != nil {
		return false, err
	}
	if tag.RowsAffected() != 1 {
		return false, nil
	}
	return true, tx.Commit(ctx)
}

var (
	errFactorNameEmpty = errors.New("enter a name, for example the phone it is on")
	errFactorNameLong  = errors.New("the name can have at most 60 characters")
	errNoTwoFactor     = errors.New("set up two-factor sign-in first")
)

// IsFactorNameError reports the refusals of CleanFactorName and of a
// change before two-factor sign-in exists (texts meant for the page).
func IsFactorNameError(err error) bool {
	return errors.Is(err, errFactorNameEmpty) || errors.Is(err, errFactorNameLong) || errors.Is(err, ErrFactorNameChars) || errors.Is(err, errNoTwoFactor)
}
