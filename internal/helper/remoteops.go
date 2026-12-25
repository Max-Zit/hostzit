package helper

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"github.com/max-zit/hostzit/internal/hosting"
)

type remoteDestArgs struct {
	Dest    RemoteDest `json:"dest"`
	Account string     `json:"account,omitempty"`
	Key     string     `json:"key,omitempty"`
}

// backupRemoteTest writes and deletes a small file at the destination.
func (h *Helper) backupRemoteTest(ctx context.Context, a remoteDestArgs) (any, error) {
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	store, hostKey, err := a.Dest.open(ctx, h.realPath(resticHosts))
	if err != nil {
		return map[string]string{"host_key": hostKey}, err
	}
	defer store.Close()
	k := a.Dest.key(".hostzit-test")
	err = store.Put(ctx, k, strings.NewReader("HostZit\n"), 8)
	if s3, ok := store.(*s3Store); ok && err != nil && strings.Contains(err.Error(), "NoSuchBucket") {
		// a new bucket (MinIO, a fresh account): make it
		if err = s3.createBucket(ctx); err == nil {
			err = store.Put(ctx, k, strings.NewReader("HostZit\n"), 8)
		}
	}
	if err != nil {
		return nil, userErr("writing failed: " + err.Error())
	}
	_ = store.Delete(ctx, k)
	return map[string]string{"host_key": hostKey}, nil
}

// backupRemoteList lists the archives of an account (or of all accounts).
func (h *Helper) backupRemoteList(ctx context.Context, a remoteDestArgs) (any, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	store, _, err := a.Dest.open(ctx, h.realPath(resticHosts))
	if err != nil {
		return nil, err
	}
	defer store.Close()
	if a.Account != "" {
		if err := hosting.ValidAccount(a.Account); err != nil {
			return nil, userErr(err.Error())
		}
		objs, err := store.List(ctx, a.Dest.key(a.Account)+"/")
		return objs, err
	}
	return nil, userErr("choose an account")
}

// backupRemoteFetch downloads an archive into the import folder, where the
// Import page restores it.
func (h *Helper) backupRemoteFetch(ctx context.Context, a remoteDestArgs) (any, error) {
	if err := hosting.ValidAccount(a.Account); err != nil {
		return nil, userErr(err.Error())
	}
	base := path.Base(a.Key)
	if !strings.HasPrefix(a.Key, a.Dest.key(a.Account)+"/") || !strings.HasSuffix(base, ".tar.gz") || strings.Contains(a.Key, "..") {
		return nil, userErr("not a backup of this account")
	}
	store, _, err := a.Dest.open(ctx, h.realPath(resticHosts))
	if err != nil {
		return nil, err
	}
	defer store.Close()
	if err := h.Sys.Mkdir(ImportDir, 0o700, 0, 0); err != nil {
		return nil, err
	}
	// the size from the listing, checked against the cap and the free
	// space before a byte is written, and the download stops at it (D4):
	// the storage owner decides what it sends
	var size int64 = -1
	if objs, err := store.List(ctx, path.Dir(a.Key)+"/"); err == nil {
		for _, o := range objs {
			if o.Key == a.Key {
				size = o.Size
			}
		}
	}
	if size < 0 {
		return nil, userErr("the archive is not at the destination")
	}
	if size > maxFetchSize {
		return nil, userErr(fmt.Sprintf("the archive is larger than %d GB", maxFetchSize>>30))
	}
	if free, ok := diskFreeFetch(ImportDir); ok && uint64(size)+fetchReserve > free { // #nosec G115 -- size checked >= 0
		return nil, userErr(fmt.Sprintf("not enough free disk space for the archive (%d MB needed, %d MB free)", (uint64(size)+fetchReserve)>>20, free>>20)) // #nosec G115 -- size checked >= 0
	}
	name := base
	if !strings.HasPrefix(name, "hostzit-") {
		name = "hostzit-" + name
	}
	tmp := filepath.Join(ImportDir, "."+name+".part")
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY|noFollowFile, 0o600) // #nosec G304 -- root-only import folder
	if err != nil {
		return nil, err
	}
	lw := &limitWriter{w: f, left: size}
	if err := store.Get(ctx, a.Key, lw); err != nil || lw.over || lw.left != 0 {
		_ = f.Close()
		_ = os.Remove(tmp)
		switch {
		case err != nil:
			return nil, userErr("download failed: " + err.Error())
		case lw.over:
			return nil, userErr("download failed: the destination sent more than the listed size")
		default:
			return nil, userErr("download failed: the archive did not arrive completely")
		}
	}
	if err := f.Close(); err != nil {
		return nil, err
	}
	if err := os.Rename(tmp, filepath.Join(ImportDir, name)); err != nil {
		return nil, err
	}
	return map[string]string{"file": name}, nil
}

func init() {
	moreOps = append(moreOps, func(h *Helper) {
		h.ops["backup.remote.test"] = op{handle(h.backupRemoteTest), false}
		h.ops["backup.remote.list"] = op{handle(h.backupRemoteList), false}
		h.ops["backup.remote.fetch"] = op{handle(h.backupRemoteFetch), false}
	})
}

// maxFetchSize is the largest archive fetched from a backup destination;
// fetchReserve stays free on the disk of the import folder.
const (
	maxFetchSize = 512 << 30
	fetchReserve = 1 << 30
)

// limitWriter writes at most left bytes; more marks over and fails.
type limitWriter struct {
	w    io.Writer
	left int64
	over bool
}

func (l *limitWriter) Write(p []byte) (int, error) {
	if int64(len(p)) > l.left {
		l.over = true
		return 0, errors.New("more than the listed size")
	}
	n, err := l.w.Write(p)
	l.left -= int64(n)
	return n, err
}
