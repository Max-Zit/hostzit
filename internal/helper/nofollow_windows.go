package helper

import "os"

const openNoFollow = 0

const noFollowFile = 0

const noBlockFile = 0

// fileOwner: Windows has no uids (the helper runs on Linux only; tests).
func fileOwner(os.FileInfo) (int, bool) { return 0, false }

// fileLinks: Windows tests only.
func fileLinks(os.FileInfo) (uint64, bool) { return 1, false }

// refusedOpen: Windows tests only.
func refusedOpen(error) bool { return false }
