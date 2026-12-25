package web

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// D17: an arriving archive needs free space for itself plus a margin
// (5 %, at least 2 GiB), checked before and while it arrives, and never
// replaces an archive of the same name; failed uploads leave no part file.
func TestReceiveTransfer(t *testing.T) {
	const gib = 1 << 30
	plenty := func(string) (uint64, uint64, bool) { return 500 * gib, 1000 * gib, true }
	dir := t.TempDir()
	name := "hostzit-20261225-101010-abc.tar.gz"
	body := []byte("archive bytes")
	n, err := receiveTransfer(dir, name, bytes.NewReader(body), int64(len(body)), plenty)
	if err != nil || n != int64(len(body)) {
		t.Fatalf("receive: %d %v", n, err)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, name)); !bytes.Equal(b, body) {
		t.Fatalf("stored %q", b)
	}
	// the same name again: refused, the first archive stays as it was
	if _, err := receiveTransfer(dir, name, strings.NewReader("other"), 5, plenty); !errors.Is(err, errTransferExists) {
		t.Fatalf("second: %v", err)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, name)); !bytes.Equal(b, body) {
		t.Fatalf("replaced: %q", b)
	}

	// not enough room for the announced size plus the margin
	other := "hostzit-20261225-101010-def.tar.gz"
	tight := func(string) (uint64, uint64, bool) { return 3 * gib, 10 * gib, true }
	if _, err := receiveTransfer(dir, other, strings.NewReader("x"), 2*gib, tight); !errors.Is(err, errTransferSpace) {
		t.Fatalf("no space before: %v", err)
	}
	// unknown size with the disk already at the margin
	full := func(string) (uint64, uint64, bool) { return 1 * gib, 10 * gib, true }
	if _, err := receiveTransfer(dir, other, strings.NewReader("x"), -1, full); !errors.Is(err, errTransferSpace) {
		t.Fatalf("no space, unknown size: %v", err)
	}
	// the disk fills while the archive arrives (unknown size): stopped
	calls := 0
	filling := func(string) (uint64, uint64, bool) {
		calls++
		if calls <= 2 { // before and at the first byte
			return 100 * gib, 1000 * gib, true
		}
		return 50 * gib, 1000 * gib, true // below 5 % + the next stretch
	}
	big := io.LimitReader(zeros{}, transferCheckEvery+1024)
	if _, err := receiveTransfer(dir, other, big, -1, filling); !errors.Is(err, errTransferSpace) || calls < 3 {
		t.Fatalf("no space while receiving: %v (%d checks)", err, calls)
	}
	// a short body
	if _, err := receiveTransfer(dir, other, strings.NewReader("abc"), 10, plenty); !errors.Is(err, errTransferShort) {
		t.Fatalf("short: %v", err)
	}
	// an unknown free space refuses nothing
	unknown := func(string) (uint64, uint64, bool) { return 0, 0, false }
	if _, err := receiveTransfer(dir, other, strings.NewReader("abc"), -1, unknown); err != nil {
		t.Fatalf("unknown space: %v", err)
	}
	left, _ := filepath.Glob(filepath.Join(dir, "*.part"))
	if len(left) != 0 {
		t.Fatalf("part files left: %v", left)
	}
	if transferMargin(10*gib) != 2*gib || transferMargin(1000*gib) != 50*gib {
		t.Fatal("margin")
	}
}

type zeros struct{}

func (zeros) Read(p []byte) (int, error) { clear(p); return len(p), nil }
