package backup

import (
	"io/fs"
	"os"
)

// noFollow: Windows has no O_NOFOLLOW (O_EXCL already refuses an existing
// name).
const noFollow = 0

// lchownLike and fchownLike: Windows has no owner ids to copy; the files
// inherit the folder's access rules.
func lchownLike(*os.Root, string, fs.FileInfo) error { return nil }

func fchownLike(*os.File, fs.FileInfo) error { return nil }

// ownerOnlyDir: Windows has no Unix modes to check.
func ownerOnlyDir(fs.FileInfo) error { return nil }

// freeBytes: not checked on Windows (development only).
func freeBytes(string) (uint64, bool) { return 0, false }
