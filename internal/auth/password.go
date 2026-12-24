// Package auth holds the credential primitives of the console: argon2id
// password hashes, TOTP second factors, recovery codes and random tokens.
package auth

import (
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

// verifyWait is how long a password check waits for a free slot before it
// gives up with ErrBusy (a variable for the tests).
var verifyWait = 2 * time.Second

// ErrBusy: all argon2id slots stayed taken for verifyWait. The caller
// answers "try again shortly" (503) instead of checking the password.
var ErrBusy = errors.New("too many password checks at once, try again shortly")

// takeSlot waits for a free argon2id slot, at most wait (0 = as long as it
// takes); it returns false when none became free in time.
func takeSlot(wait time.Duration) bool {
	select {
	case hashSlots <- struct{}{}:
		return true
	default:
	}
	if wait <= 0 {
		hashSlots <- struct{}{}
		return true
	}
	t := time.NewTimer(wait)
	defer t.Stop()
	select {
	case hashSlots <- struct{}{}:
		return true
	case <-t.C:
		return false
	}
}

func releaseSlot() { <-hashSlots }

// TakeSlotsForTesting occupies n argon2id slots until the returned
// function is called (tests of the busy answer in other packages).
func TakeSlotsForTesting(n int) (release func()) {
	for range n {
		hashSlots <- struct{}{}
	}
	return func() {
		for range n {
			<-hashSlots
		}
	}
}

// HashPassword returns an encoded argon2id hash in the PHC string format.
// It waits for a free slot as long as it takes: new passwords come from
// signed-in users and the panel's own jobs, not from anonymous visitors.
func HashPassword(pw string) (string, error) {
	salt := make([]byte, saltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	takeSlot(0)
	key := argon2.IDKey([]byte(pw), salt, argonTime, argonMemory, argonThreads, argonKeyLen)
	releaseSlot()
	b64 := base64.RawStdEncoding
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s", argon2.Version, argonMemory, argonTime, argonThreads,
		b64.EncodeToString(salt), b64.EncodeToString(key)), nil
}

// VerifyPassword reports whether pw matches the encoded hash. It returns
// ErrBusy when no argon2id slot became free within verifyWait.
func VerifyPassword(encoded, pw string) (bool, error) {
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[1] != "argon2id" {
		return false, errors.New("unknown password hash format")
	}
	var v int
	var m uint32
	var t uint32
	var p uint8
	if _, err := fmt.Sscanf(parts[2], "v=%d", &v); err != nil || v != argon2.Version {
		return false, errors.New("unsupported argon2 version")
	}
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &m, &t, &p); err != nil || m == 0 || t == 0 || p == 0 || m > 1<<21 || t > 64 {
		return false, errors.New("bad argon2 parameters")
	}
	b64 := base64.RawStdEncoding
	salt, err := b64.DecodeString(parts[4])
	if err != nil {
		return false, err
	}
	want, err := b64.DecodeString(parts[5])
	if err != nil || len(want) == 0 || len(want) > 64 {
		return false, errors.New("bad argon2 hash")
	}
	if !takeSlot(verifyWait) {
		return false, ErrBusy
	}
	got := argon2.IDKey([]byte(pw), salt, t, m, p, uint32(len(want))) // #nosec G115 -- len(want) <= 64
	releaseSlot()
	return subtle.ConstantTimeCompare(got, want) == 1, nil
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
	_, err := VerifyPassword(dummyHash, pw)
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
