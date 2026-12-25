package web

import (
	"errors"
	"io"
	"os"
	"path/filepath"
)

// Receiving a move (D17): an archive may be up to 1 TiB, so the free
// space of the transfer folder's file system is checked before the first
// byte and again while it arrives, and a margin is always left for the
// server itself (databases, logs, the unpacking of the import). An
// archive never replaces one of the same name that is already waiting.

// maxTransferSize is the largest archive a move may send.
const maxTransferSize = 1 << 40

// transferCheckEvery: how often (in bytes written) the free space is
// checked again while an archive arrives.
const transferCheckEvery = 256 << 20

var (
	errTransferSpace  = errors.New("not enough free disk space on this server for the archive")
	errTransferExists = errors.New("an archive of this name is already waiting for import on this server")
	errTransferShort  = errors.New("the archive did not arrive completely")
)

// diskSpaceFunc answers the free and total bytes of the file system of a
// folder; ok=false when it cannot tell (then nothing is refused).
type diskSpaceFunc func(dir string) (free, total uint64, ok bool)

// transferMargin is the free space that must stay after an archive: 5 %
// of the file system, at least 2 GiB.
func transferMargin(total uint64) uint64 {
	m := total / 20
	if m < 2<<30 {
		m = 2 << 30
	}
	return m
}

// spaceLeft tells whether need more bytes still leave the margin free.
func spaceLeft(space diskSpaceFunc, dir string, need uint64) bool {
	free, total, ok := space(dir)
	if !ok {
		return true
	}
	return free >= need && free-need >= transferMargin(total)
}

// receiveTransfer stores an arriving archive as dir/name: into a part file
// of its own (two uploads of one name never write into the same file),
// with the free space checked before and while it arrives, then linked
// to its name without replacing a file that is already there. It answers
// the number of bytes.
func receiveTransfer(dir, name string, body io.Reader, length int64, space diskSpaceFunc) (int64, error) {
	if length > maxTransferSize {
		return 0, errTransferSpace
	}
	if _, err := os.Lstat(filepath.Join(dir, name)); err == nil {
		return 0, errTransferExists
	}
	need := uint64(0)
	if length > 0 {
		need = uint64(length)
	}
	if !spaceLeft(space, dir, need) {
		return 0, errTransferSpace
	}
	f, err := os.CreateTemp(dir, name+".*.part")
	if err != nil {
		return 0, err
	}
	part := f.Name()
	defer func() { _ = os.Remove(part) }() // after the link, or on any error
	w := &spaceWriter{w: f, dir: dir, space: space, length: length}
	n, err := io.Copy(w, io.LimitReader(body, maxTransferSize+1))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		if errors.Is(err, errTransferSpace) {
			return n, err
		}
		return n, errTransferShort
	}
	if n > maxTransferSize || length >= 0 && n != length {
		return n, errTransferShort
	}
	// a hard link fails when the name exists: never os.Rename over an
	// archive that waits for its import
	if err := os.Link(part, filepath.Join(dir, name)); err != nil {
		if errors.Is(err, os.ErrExist) {
			return n, errTransferExists
		}
		return n, err
	}
	return n, nil
}

// spaceWriter checks the free space again every transferCheckEvery bytes.
type spaceWriter struct {
	w       io.Writer
	dir     string
	space   diskSpaceFunc
	length  int64 // the announced size, or -1
	written int64
	next    int64
}

func (s *spaceWriter) Write(p []byte) (int, error) {
	if s.written >= s.next {
		// what is still to come (for an unknown size: the next stretch)
		rest := int64(transferCheckEvery)
		if s.length >= 0 {
			rest = max(s.length-s.written, 0)
		}
		if !spaceLeft(s.space, s.dir, uint64(rest)) {
			return 0, errTransferSpace
		}
		s.next = s.written + transferCheckEvery
	}
	n, err := s.w.Write(p)
	s.written += int64(n)
	return n, err
}
