package auth

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

// Ordinary addresses leave one hashing slot free for the server itself and
// the never-blocked addresses.
func TestReservedHashSlot(t *testing.T) {
	old := verifyWait
	verifyWait = 50 * time.Millisecond
	t.Cleanup(func() { verifyWait = old })
	h, err := HashPassword("a long enough password")
	if err != nil {
		t.Fatal(err)
	}
	release := TakeSlotsForTesting(MaxConcurrentHashes - 1)
	if _, err := VerifyPassword(h, "a long enough password"); !errors.Is(err, ErrBusy) {
		t.Fatalf("an ordinary check used the reserved slot: %v", err)
	}
	if ok, err := VerifyPasswordCtx(WithReservedSlot(context.Background()), h, "a long enough password"); err != nil || !ok {
		t.Fatalf("reserved check: %v %v", ok, err)
	}
	release()
	if ok, err := VerifyPassword(h, "a long enough password"); err != nil || !ok {
		t.Fatalf("after release: %v %v", ok, err)
	}
}

// Hashes costlier than the panel's own are refused (import and check).
func TestHashCostCap(t *testing.T) {
	h, err := HashPassword("a long enough password")
	if err != nil {
		t.Fatal(err)
	}
	if err := CheckHash(h); err != nil {
		t.Fatalf("own hash: %v", err)
	}
	for _, from := range []string{"m=65536,", ",t=3,", ",p=4$"} {
		var to string
		switch from {
		case "m=65536,":
			to = "m=2097152,"
		case ",t=3,":
			to = ",t=64,"
		default:
			to = ",p=16$"
		}
		big := strings.Replace(h, from, to, 1)
		if big == h {
			t.Fatalf("no %s in %s", from, h)
		}
		if err := CheckHash(big); err == nil {
			t.Fatalf("costly hash accepted: %s", big)
		}
		if _, err := VerifyPassword(big, "a long enough password"); err == nil {
			t.Fatalf("costly hash verified: %s", big)
		}
	}
	weaker := strings.Replace(h, "m=65536,", "m=19456,", 1)
	if err := CheckHash(weaker); err != nil {
		t.Fatalf("cheaper hash refused: %v", err)
	}
}
