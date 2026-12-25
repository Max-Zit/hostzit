// Package backup writes and restores backups of a HostZit server: the
// database and the files of the data directory a new server needs to take
// over (the secret key of the stored passwords, the agent and console
// certificate with its key).
//
// A backup is a gzip-compressed tar file with manifest.json first, then
// database.hzdb (see store.Dump), then the files under files/. With a
// passphrase the whole file is encrypted (see crypt.go).
package backup

import (
	"archive/tar"
	"bufio"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// Manifest describes a backup.
type Manifest struct {
	Format        int       `json:"format"`
	Product       string    `json:"product"`
	ServerVersion string    `json:"server_version"`
	Created       time.Time `json:"created"`
	Files         []string  `json:"files"`
}

const (
	manifestName = "manifest.json"
	databaseName = "database.hzdb"
	filesPrefix  = "files/"
	// Ext is the file name ending of backups (.pzb.enc when encrypted).
	Ext = ".pzb"
)

// DataFiles are the parts of the data directory a backup holds.
var DataFiles = []string{"secret.key", "tls", "acme-account.key"}

// Dumper writes the database (store.Store).
type Dumper interface {
	Dump(ctx context.Context, w io.Writer) error
}

// Create writes a backup to w. The database is dumped to a temporary file
// in tmpDir first (tar needs the size).
func Create(ctx context.Context, db Dumper, dataDir, tmpDir, serverVersion, passphrase string, w io.Writer) (*Manifest, error) {
	tmp, err := os.CreateTemp(tmpDir, "db-*.tmp")
	if err != nil {
		return nil, err
	}
	defer os.Remove(tmp.Name())
	defer tmp.Close()
	bw := bufio.NewWriterSize(tmp, 1<<20)
	if err := db.Dump(ctx, bw); err != nil {
		return nil, fmt.Errorf("database: %w", err)
	}
	if err := bw.Flush(); err != nil {
		return nil, err
	}
	listed, err := dataFiles(dataDir)
	if err != nil {
		return nil, err
	}
	// open the files first: one that vanished since the listing (a
	// certificate renewal replaces files in tls/) is left out instead of
	// failing the whole backup, and the manifest names only what is inside
	type dataFile struct {
		rel string
		f   *os.File
	}
	var opened []dataFile
	defer func() {
		for _, x := range opened {
			_ = x.f.Close()
		}
	}()
	var files []string
	for _, rel := range listed {
		f, err := os.Open(filepath.Join(dataDir, filepath.FromSlash(rel))) // #nosec G304 -- files of our own data directory
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		opened = append(opened, dataFile{rel, f})
		files = append(files, rel)
	}
	m := &Manifest{Format: 1, Product: "HostZit", ServerVersion: serverVersion, Created: time.Now().UTC(), Files: files}

	out := w
	var enc io.WriteCloser
	if passphrase != "" {
		if enc, err = newEncWriter(w, passphrase); err != nil {
			return nil, err
		}
		out = enc
	}
	gz, _ := gzip.NewWriterLevel(out, gzip.BestSpeed)
	tw := tar.NewWriter(gz)
	raw, _ := json.MarshalIndent(m, "", "  ")
	if err := addBytes(tw, manifestName, raw, m.Created); err != nil {
		return nil, err
	}
	if _, err := tmp.Seek(0, io.SeekStart); err != nil {
		return nil, err
	}
	if err := addFile(tw, databaseName, tmp); err != nil {
		return nil, err
	}
	for _, x := range opened {
		if err := addFile(tw, filesPrefix+x.rel, x.f); err != nil {
			return nil, err
		}
	}
	if err := tw.Close(); err != nil {
		return nil, err
	}
	if err := gz.Close(); err != nil {
		return nil, err
	}
	if enc != nil {
		if err := enc.Close(); err != nil {
			return nil, err
		}
	}
	return m, nil
}

// dataFiles lists the regular files of DataFiles (slash paths relative to
// the data directory).
func dataFiles(dataDir string) ([]string, error) {
	var out []string
	for _, top := range DataFiles {
		root := filepath.Join(dataDir, top)
		if _, err := os.Lstat(root); errors.Is(err, fs.ErrNotExist) {
			continue
		}
		err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if errors.Is(err, fs.ErrNotExist) {
				return nil // gone while listing
			}
			if err != nil {
				return err
			}
			if !d.Type().IsRegular() {
				return nil // directories are implied; links are not followed
			}
			rel, err := filepath.Rel(dataDir, p)
			if err != nil {
				return err
			}
			out = append(out, filepath.ToSlash(rel))
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	return out, nil
}

func addBytes(tw *tar.Writer, name string, b []byte, mod time.Time) error {
	if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o600, Size: int64(len(b)), ModTime: mod, Typeflag: tar.TypeReg}); err != nil {
		return err
	}
	_, err := tw.Write(b)
	return err
}

func addFile(tw *tar.Writer, name string, f *os.File) error {
	st, err := f.Stat()
	if err != nil {
		return err
	}
	if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o600, Size: st.Size(), ModTime: st.ModTime(), Typeflag: tar.TypeReg}); err != nil {
		return err
	}
	_, err = io.Copy(tw, f)
	return err
}

// open returns the tar reader of a backup, decrypting it when needed.
func open(r io.Reader, passphrase string) (*tar.Reader, error) {
	br := bufio.NewReader(r)
	head, _ := br.Peek(len(encMagic))
	var in io.Reader = br
	if passphrase != "" && string(head) != encMagic {
		// a passphrase was given, so the backup must be encrypted (D5): a
		// plain file in its place was not made with that passphrase, and its
		// admins, secret.key and TLS keys would be restored as root
		return nil, errors.New("this backup is not encrypted, but a passphrase was given: it was not made with that passphrase (nothing was restored; for a backup made without a passphrase give an empty one)")
	}
	if string(head) == encMagic {
		if passphrase == "" {
			return nil, errors.New("this backup is encrypted; give its passphrase")
		}
		_, _ = br.Discard(len(encMagic))
		dr, err := newDecReader(br, passphrase)
		if err != nil {
			return nil, err
		}
		in = dr
	}
	gz, err := gzip.NewReader(in)
	if err != nil {
		if errors.Is(err, ErrPassphrase) {
			return nil, err
		}
		return nil, errors.New("not a HostZit backup")
	}
	return tar.NewReader(gz), nil
}

// readManifest reads the first entry.
func readManifest(tr *tar.Reader) (*Manifest, error) {
	h, err := tr.Next()
	if err != nil || h.Name != manifestName || h.Size > 1<<20 {
		if errors.Is(err, ErrPassphrase) {
			return nil, err
		}
		return nil, errors.New("not a HostZit backup")
	}
	var m Manifest
	if err := json.NewDecoder(io.LimitReader(tr, 1<<20)).Decode(&m); err != nil || m.Product != "HostZit" {
		return nil, errors.New("not a HostZit backup")
	}
	if m.Format != 1 {
		return nil, fmt.Errorf("backup format %d is not known to this version", m.Format)
	}
	return &m, nil
}

// Inspect reads the manifest of a backup (and checks the passphrase).
func Inspect(r io.Reader, passphrase string) (*Manifest, error) {
	tr, err := open(r, passphrase)
	if err != nil {
		return nil, err
	}
	return readManifest(tr)
}

// RestoreDB restores a database dump (store.RestoreDump).
type RestoreDB func(ctx context.Context, r io.Reader) error

// Restore puts a backup back. The whole backup is read into a staging
// folder first, so a cut file or an unexpected entry stops the restore
// before anything is touched. A backup without secret.key is refused: the
// stored passwords and keys could not be read without it. Then the files
// go into dataDir (the ones they replace are kept as <name>.old until the
// end) and the database is restored (one transaction); when the database
// fails, the files are put back as they were, else the .old files are
// removed.
//
// The command is usually run as root, while dataDir belongs to the service
// user (hostzit): the staging folder is a new private folder on disk next to
// dataDir (see stagingDir), not in dataDir and not in the tmpfs /tmp, and the files are written through an
// os.Root of dataDir (nothing can lead outside it), as new files (never
// through a link) that get the owner of dataDir; folders on the way that
// are links are refused. The server must not run meanwhile.
func Restore(ctx context.Context, r io.Reader, passphrase, dataDir string, restoreDB RestoreDB) (*Manifest, error) {
	// the data folder itself may be a link (moved to another disk): its
	// real place is used; links inside it are still refused below
	dataDir, err := filepath.EvalSymlinks(filepath.Clean(dataDir))
	if err != nil {
		return nil, err
	}
	tr, err := open(r, passphrase)
	if err != nil {
		return nil, err
	}
	m, err := readManifest(tr)
	if err != nil {
		return nil, err
	}
	h, err := tr.Next()
	if err != nil || h.Name != databaseName {
		return nil, errors.New("the backup has no database")
	}
	stage, err := stagingDir(dataDir)
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(stage)
	dbFile := filepath.Join(stage, databaseName)
	if h.Size > maxDatabaseSize {
		return nil, fmt.Errorf("the database of the backup is larger than %d GB", maxDatabaseSize>>30)
	}
	total := h.Size
	if err := writeFile(dbFile, tr, h.Size); err != nil {
		return nil, err
	}
	var files []string
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
		if strings.Contains(h.Name, "..") {
			return nil, fmt.Errorf("the backup holds an unexpected entry %q", h.Name)
		}
		rel, ok := strings.CutPrefix(h.Name, filesPrefix)
		if !ok || h.Typeflag != tar.TypeReg || !safeRel(rel) || slices.Contains(files, rel) {
			return nil, fmt.Errorf("the backup holds an unexpected entry %q", h.Name)
		}
		if len(files) >= maxDataFiles {
			return nil, fmt.Errorf("the backup holds more than %d files", maxDataFiles)
		}
		if h.Size > maxDataFileSize {
			return nil, fmt.Errorf("the backup holds a file larger than %d MB: %q", maxDataFileSize>>20, h.Name)
		}
		if total += h.Size; total > maxDatabaseSize+maxDataFilesTotal {
			return nil, errors.New("the backup is larger than a panel backup can be")
		}
		if err := writeFile(filepath.Join(stage, "files", filepath.FromSlash(rel)), tr, h.Size); err != nil {
			return nil, err
		}
		files = append(files, rel)
	}
	if !slices.Contains(files, "secret.key") {
		return nil, errors.New("the backup has no secret.key (the key of the stored passwords): nothing was restored")
	}
	owner, err := os.Lstat(dataDir)
	if err != nil {
		return nil, err
	}
	if !owner.IsDir() {
		return nil, fmt.Errorf("%s is not a folder", dataDir)
	}
	root, err := os.OpenRoot(dataDir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	// the files first: a database without its secret.key would leave every
	// stored secret unreadable
	var placed []placedFile
	for _, rel := range files {
		p, err := placeFile(root, filepath.Join(stage, "files", filepath.FromSlash(rel)), rel, owner)
		if p.rel != "" {
			placed = append(placed, p)
		}
		if err != nil {
			_ = putBack(root, placed)
			return nil, fmt.Errorf("%s: %w (the files were put back)", rel, err)
		}
	}
	db, err := os.Open(dbFile) // #nosec G304 -- our own staging file
	if err != nil {
		_ = putBack(root, placed)
		return nil, err
	}
	err = restoreDB(ctx, db)
	_ = db.Close()
	if err != nil {
		if perr := putBack(root, placed); perr != nil {
			return nil, fmt.Errorf("database: %w (putting the files back failed too: %v; the earlier files are the *.old ones)", err, perr)
		}
		return nil, fmt.Errorf("database: %w (the files were put back)", err)
	}
	// the replaced files (the old secret.key, TLS keys) are not kept: the
	// database they belonged to is gone, and a key left lying around is
	// one more key to protect
	for _, p := range placed {
		if p.old {
			_ = root.Remove(p.rel + ".old")
		}
	}
	return m, nil
}

// stagePrefix names Restore's staging folders next to the data folder.
const stagePrefix = ".hostzit-restore-"

// stagingDir makes Restore's private staging folder on disk, next to
// dataDir (/var/lib/hostzit/.hostzit-restore-…): the system temporary
// folder is a small tmpfs on Debian 13, too small for a panel backup. The
// folder above dataDir must be a real folder that only its owner (root, or
// the user running the command) can write; the new folder is 0700 and
// made by this process (never an existing one or a link). Staging folders
// left by a restore that was killed more than an hour ago are removed.
// When that folder is not safe or not writable (run as the service user),
// the system temporary folder is used, as before.
func stagingDir(dataDir string) (string, error) {
	parent := filepath.Dir(filepath.Clean(dataDir))
	st, err := os.Lstat(parent)
	if err != nil {
		return "", err
	}
	if !st.IsDir() {
		return "", fmt.Errorf("%s is not a folder", parent)
	}
	if err := ownerOnlyDir(st); err != nil {
		// not a safe place (or not ours): the system temporary folder, as
		// before
		return os.MkdirTemp("", stagePrefix)
	}
	if old, err := filepath.Glob(filepath.Join(parent, stagePrefix+"*")); err == nil {
		for _, p := range old {
			if fi, err := os.Lstat(p); err == nil && fi.IsDir() && time.Since(fi.ModTime()) > time.Hour {
				_ = os.RemoveAll(p)
			}
		}
	}
	stage, err := os.MkdirTemp(parent, stagePrefix)
	if errors.Is(err, fs.ErrPermission) {
		// run as the service user, who cannot write there
		return os.MkdirTemp("", stagePrefix)
	}
	if err != nil {
		return "", err
	}
	// MkdirTemp made it 0700, as this process's user
	fi, err := os.Lstat(stage)
	if err != nil || !fi.IsDir() {
		_ = os.RemoveAll(stage)
		return "", fmt.Errorf("the staging folder %s could not be made", stage)
	}
	return stage, nil
}

// placedFile is a file Restore put into dataDir; old: the file it replaced
// was kept as rel+".old".
type placedFile struct {
	rel string
	old bool
}

// placeFile copies a staged file to rel below root: the folders on the way
// must be real folders (made when missing), an existing file is renamed to
// rel+".old", and the new file is created (O_EXCL, so never through a link)
// with the owner of dataDir. The answer names what was changed, also when
// the copy failed half-way.
func placeFile(root *os.Root, src, rel string, owner fs.FileInfo) (placedFile, error) {
	parts := strings.Split(rel, "/")
	for i := 1; i < len(parts); i++ {
		dir := strings.Join(parts[:i], "/")
		st, err := root.Lstat(dir)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			if err := root.Mkdir(dir, 0o700); err != nil {
				return placedFile{}, err
			}
			if err := lchownLike(root, dir, owner); err != nil {
				return placedFile{}, err
			}
		case err != nil:
			return placedFile{}, err
		case !st.IsDir():
			return placedFile{}, fmt.Errorf("%s is not a folder (a link?)", dir)
		}
	}
	p := placedFile{rel: rel}
	if st, err := root.Lstat(rel); err == nil {
		if st.IsDir() {
			return placedFile{}, errors.New("a folder of that name is in the way")
		}
		if err := root.Rename(rel, rel+".old"); err != nil {
			return placedFile{}, err
		}
		p.old = true
	} else if !errors.Is(err, fs.ErrNotExist) {
		return placedFile{}, err
	}
	in, err := os.Open(src) // #nosec G304 -- our own staging file
	if err != nil {
		return p, err
	}
	defer in.Close()
	f, err := root.OpenFile(rel, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return p, err
	}
	if err := fchownLike(f, owner); err != nil {
		_ = f.Close()
		return p, err
	}
	if _, err := io.Copy(f, in); err != nil {
		_ = f.Close()
		return p, err
	}
	return p, f.Close()
}

// putBack undoes placeFile, newest first: the restored file goes, the one
// it replaced comes back.
func putBack(root *os.Root, placed []placedFile) error {
	var first error
	for i := len(placed) - 1; i >= 0; i-- {
		p := placed[i]
		if err := root.Remove(p.rel); err != nil && !errors.Is(err, fs.ErrNotExist) && first == nil {
			first = err
		}
		if p.old {
			if err := root.Rename(p.rel+".old", p.rel); err != nil && first == nil {
				first = err
			}
		}
	}
	return first
}

// safeRel accepts a clean relative slash path inside one of DataFiles.
func safeRel(rel string) bool {
	if rel == "" || path.Clean(rel) != rel || path.IsAbs(rel) || strings.HasPrefix(rel, "../") || rel == ".." || strings.Contains(rel, "\\") {
		return false
	}
	top, _, _ := strings.Cut(rel, "/")
	for _, d := range DataFiles {
		if top == d {
			return true
		}
	}
	return false
}

// Size caps of a panel backup (D5): the database dump, each file of the
// data folder (keys and certificates), and the files together.
const (
	maxDatabaseSize   = 64 << 30
	maxDataFileSize   = 16 << 20
	maxDataFilesTotal = 256 << 20
	maxDataFiles      = 10000
	// freeReserve is left free on the disk of the staging folder
	freeReserve = 512 << 20
)

// writeFile writes a staged file in Restore's private staging folder: a
// new file, never through a link, of at most size bytes (the size of its
// tar entry), and only when the disk has room for it.
func writeFile(dst string, r io.Reader, size int64) error {
	if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
		return err
	}
	if free, ok := freeBytes(filepath.Dir(dst)); ok && size >= 0 && uint64(size)+freeReserve > free {
		return fmt.Errorf("not enough free disk space for the backup next to the data folder (%d MB needed, %d MB free)", (uint64(size)+freeReserve)>>20, free>>20)
	}
	f, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL|noFollow, 0o600) // #nosec G304 -- checked by safeRel, private staging folder
	if err != nil {
		return err
	}
	if _, err := io.Copy(f, io.LimitReader(r, size)); err != nil { // #nosec G110 -- capped by the size checks above
		_ = f.Close()
		_ = os.Remove(dst)
		return err
	}
	return f.Close()
}
