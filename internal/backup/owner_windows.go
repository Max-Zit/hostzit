package backup

import "io/fs"

// chownLike: Windows has no owner ids to copy; the files inherit the
// folder's access rules.
func chownLike(string, fs.FileInfo) error { return nil }
