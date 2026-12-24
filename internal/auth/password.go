// Package auth holds the credential primitives of the console: argon2id
// password hashes, TOTP second factors, recovery codes and random tokens.
package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"
)

// Argon2id parameters (OWASP recommendation: m=64 MiB, t=3, p=4 is well
// above the minimum of m=19 MiB, t=2, p=1).
const (
	argonTime    = 3
	argonMemory  = 64 * 1024
	argonThreads = 4
	argonKeyLen  = 32
	saltLen      = 16
)

// MinPasswordLen is the shortest password the console accepts.
const MinPasswordLen = 12

// ErrWeakPassword is returned for passwords that are too short or too long.
var ErrWeakPassword = fmt.Errorf("the password must be between %d and 256 characters", MinPasswordLen)

// CheckPasswordPolicy validates a new password.
func CheckPasswordPolicy(pw string) error {
	if n := utf8.RuneCountInString(pw); n < MinPasswordLen || len(pw) > 256 {
		return ErrWeakPassword
	}
	return nil
}

// MaxConcurrentHashes is how many argon2id computations run at once in the
// whole process. Each one takes argonMemory (64 MiB): without a limit, a
// burst of sign-ins on the public customer port could take all memory.
const MaxConcurrentHashes = 4

// hashSlots holds one token per running argon2id computation.
var hashSlots = make(chan struct{}, MaxConcurrentHashes)

// publicSlots: password checks from ordinary addresses also take one of
// these, so one slot of hashSlots always stays free for checks marked with
// WithReservedSlot (the server itself and the never-blocked addresses): a
// flood of sign-ins from outside cannot lock the administrators out.
var publicSlots = make(chan struct{}, MaxConcurrentHashes-1)

// verifyWait is how long a password check waits for a free slot before it
// gives up with ErrBusy (a variable for the tests).
var verifyWait = 2 * time.Second

// ErrBusy: all argon2id slots stayed taken for verifyWait. The caller
// answers "try again shortly" (503) instead of checking the password.
var ErrBusy = errors.New("too many password checks at once, try again shortly")

// takeFrom waits for a free token of ch until deadline (zero: as long as
// it takes); it returns false when none became free in time.
func takeFrom(ch chan struct{}, deadline time.Time) bool {
	select {
	case ch <- struct{}{}:
		return true
	default:
	}
	if deadline.IsZero() {
		ch <- struct{}{}
		return true
	}
	t := time.NewTimer(time.Until(deadline))
	defer t.Stop()
	select {
	case ch <- struct{}{}:
		return true
	case <-t.C:
		return false
	}
}

// takeSlot waits for a free argon2id slot, at most wait (0 = as long as it
// takes); reserved may use the slot kept for the server itself and the
// never-blocked addresses. release frees what was taken.
func takeSlot(wait time.Duration, reserved bool) (release func(), ok bool) {
	var deadline time.Time
	if wait > 0 {
		deadline = time.Now().Add(wait)
	}
	if !reserved {
		if !takeFrom(publicSlots, deadline) {
			return nil, false
		}
	}
	if !takeFrom(hashSlots, deadline) {
		if !reserved {
			<-publicSlots
		}
		return nil, false
	}
	return func() {
		<-hashSlots
		if !reserved {
			<-publicSlots
		}
	}, true
}

// TakeSlotsForTesting occupies n argon2id slots until the returned
// function is called (tests of the busy answer in other packages). The
// first slots taken are those ordinary addresses may use.
func TakeSlotsForTesting(n int) (release func()) {
	var rel []func()
	for i := range n {
		r, _ := takeSlot(0, i >= MaxConcurrentHashes-1)
		rel = append(rel, r)
	}
	return func() {
		for _, r := range rel {
			r()
		}
	}
}

type reservedKey struct{}

// WithReservedSlot marks the password checks of ctx as coming from the
// server itself or a never-blocked address: they may use the slot that
// ordinary addresses leave free.
func WithReservedSlot(ctx context.Context) context.Context {
	return context.WithValue(ctx, reservedKey{}, true)
}

func reservedSlot(ctx context.Context) bool {
	v, _ := ctx.Value(reservedKey{}).(bool)
	return v
}

// HashPassword returns an encoded argon2id hash in the PHC string format.
// It waits for a free slot as long as it takes: new passwords come from
// signed-in users and the panel's own jobs, not from anonymous visitors.
func HashPassword(pw string) (string, error) {
	salt := make([]byte, saltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	release, _ := takeSlot(0, false)
	key := argon2.IDKey([]byte(pw), salt, argonTime, argonMemory, argonThreads, argonKeyLen)
	release()
	b64 := base64.RawStdEncoding
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s", argon2.Version, argonMemory, argonTime, argonThreads,
		b64.EncodeToString(salt), b64.EncodeToString(key)), nil
}

// argonHash is a parsed PHC string.
type argonHash struct {
	m, t       uint32
	p          uint8
	salt, want []byte
}

// parseHash reads an encoded argon2id hash. Its cost may not be above the
// panel's own (argonMemory, argonTime, argonThreads): a hash brought from
// elsewhere (a moved account) with m=2 GiB would make every sign-in of
// that user take as much memory, inside the hashing slots of everyone.
func parseHash(encoded string) (*argonHash, error) {
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[1] != "argon2id" {
		return nil, errors.New("unknown password hash format")
	}
	var v int
	h := &argonHash{}
	if _, err := fmt.Sscanf(parts[2], "v=%d", &v); err != nil || v != argon2.Version {
		return nil, errors.New("unsupported argon2 version")
	}
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &h.m, &h.t, &h.p); err != nil || h.m == 0 || h.t == 0 || h.p == 0 {
		return nil, errors.New("bad argon2 parameters")
	}
	if h.m > argonMemory || h.t > argonTime || h.p > argonThreads {
		return nil, fmt.Errorf("the password hash costs more than this server's own (m=%d, t=%d, p=%d at most)", argonMemory, argonTime, argonThreads)
	}
	b64 := base64.RawStdEncoding
	var err error
	if h.salt, err = b64.DecodeString(parts[4]); err != nil {
		return nil, err
	}
	h.want, err = b64.DecodeString(parts[5])
	if err != nil || len(h.want) == 0 || len(h.want) > 64 {
		return nil, errors.New("bad argon2 hash")
	}
	return h, nil
}

// CheckHash checks a hash brought from another server before it is stored
// (parseHash: a known format, no higher cost than this server's own).
func CheckHash(encoded string) error {
	_, err := parseHash(encoded)
	return err
}

// VerifyPassword reports whether pw matches the encoded hash. It returns
// ErrBusy when no argon2id slot became free within verifyWait.
func VerifyPassword(encoded, pw string) (bool, error) {
	return VerifyPasswordCtx(context.Background(), encoded, pw)
}

// VerifyPasswordCtx is VerifyPassword; a ctx of WithReservedSlot may use
// the reserved slot.
func VerifyPasswordCtx(ctx context.Context, encoded, pw string) (bool, error) {
	h, err := parseHash(encoded)
	if err != nil {
		return false, err
	}
	release, ok := takeSlot(verifyWait, reservedSlot(ctx))
	if !ok {
		return false, ErrBusy
	}
	got := argon2.IDKey([]byte(pw), h.salt, h.t, h.m, h.p, uint32(len(h.want))) // #nosec G115 -- len(want) <= 64
	release()
	return subtle.ConstantTimeCompare(got, h.want) == 1, nil
}

// dummyHash is verified against when a username does not exist, so the
// time of a failed sign-in does not tell whether the user exists;
// verifyCost is how long making it took when the process started.
var dummyHash, verifyCost = func() (string, time.Duration) {
	start := time.Now()
	h, _ := HashPassword("hostzit-no-such-user")
	return h, time.Since(start)
}()

// BurnTime spends the time and the work of one password verification (an
// unknown user looks like a known one); ErrBusy as VerifyPassword.
func BurnTime(pw string) error {
	return BurnTimeCtx(context.Background(), pw)
}

// BurnTimeCtx is BurnTime with the slot rules of VerifyPasswordCtx.
func BurnTimeCtx(ctx context.Context, pw string) error {
	_, err := VerifyPasswordCtx(ctx, dummyHash, pw)
	return err
}

// WaitLikeVerify spends about the time of one verification without its
// work: a throttled sign-in is answered as slowly as a checked one, but it
// takes no argon2id slot from the users whose passwords are checked.
func WaitLikeVerify() { time.Sleep(verifyCost) }

// RandomToken returns n random bytes, URL-safe base64 encoded.
func RandomToken(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// HashToken is the stored form of a bearer token (session, enrollment):
// tokens have 256 bits of entropy, so a plain SHA-256 is enough.
func HashToken(purpose, token string) string {
	h := sha256.Sum256([]byte("hostzit:" + purpose + ":" + token))
	return hex.EncodeToString(h[:])
}
