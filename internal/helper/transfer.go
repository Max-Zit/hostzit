package helper

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/max-zit/hostzit/internal/hosting"
)

// Moving an account to another HostZit server: the source helper sends the
// account's archive to the target panel's API; the target panel stores it
// in its own folder and the target helper adopts it into the import folder.

// TransferDir is where the panel (user hostzit) receives archives.
const TransferDir = "/var/lib/hostzit/panel/transfer"

var transferNameRE = regexp.MustCompile(`^hostzit-[a-z0-9-]{1,80}\.tar\.gz$`)

type dbHashArgs struct {
	Account string `json:"account"`
}

// dbHashes returns the password hashes of the account's database users
// (account_…), so a move keeps the passwords.
func (h *Helper) dbHashes(ctx context.Context, a dbHashArgs) (any, error) {
	if err := hosting.ValidAccount(a.Account); err != nil {
		return nil, userErr(err.Error())
	}
	out, err := h.sql(ctx, "SELECT User, authentication_string FROM mysql.user WHERE Host='localhost' AND User LIKE '"+strings.ReplaceAll(a.Account, "_", `\_`)+`\_%'`)
	if err != nil {
		return nil, err
	}
	m := map[string]string{}
	for _, l := range strings.Split(strings.TrimSpace(out), "\n") {
		u, hsh, ok := strings.Cut(l, "\t")
		if ok && strings.HasPrefix(u, a.Account+"_") && nativeHashRE.MatchString(hsh) {
			m[u] = hsh
		}
	}
	return m, nil
}

type adoptArgs struct {
	Name string `json:"name"`
}

// importAdopt moves an archive the panel received into the import folder.
func (h *Helper) importAdopt(_ context.Context, a adoptArgs) (any, error) {
	if !transferNameRE.MatchString(a.Name) {
		return nil, userErr("invalid archive name")
	}
	return nil, adoptArchive(TransferDir, ImportDir, a.Name)
}

// adoptArchive moves from/name into to/name, never over a file that is
// already there (an archive waiting for its import), and makes it root's.
func adoptArchive(from, to, name string) error {
	src := filepath.Join(from, name)
	fi, err := os.Lstat(src)
	if err != nil || !fi.Mode().IsRegular() {
		return userErr("archive not found")
	}
	if err := os.MkdirAll(to, 0o700); err != nil {
		return err
	}
	dst := filepath.Join(to, name)
	// never over an archive that already waits for its import (D17): a
	// hard link fails when the name exists, where os.Rename replaced it
	if err := os.Link(src, dst); err != nil {
		if errors.Is(err, os.ErrExist) {
			return userErr("an archive of this name is already waiting for import on this server; import or delete it first")
		}
		return err
	}
	if err := os.Remove(src); err != nil {
		_ = os.Remove(dst)
		return err
	}
	// the panel's folder could have swapped the file meanwhile
	if fi, err := os.Lstat(dst); err != nil || !fi.Mode().IsRegular() {
		_ = os.Remove(dst)
		return userErr("archive not found")
	}
	_ = os.Chown(dst, 0, 0)
	return os.Chmod(dst, 0o600)
}

type sendArgs struct {
	Account     string `json:"account"`
	Name        string `json:"name"` // archive in the account's private tmp
	URL         string `json:"url"`  // the target's admin panel, https://host:8442
	Token       string `json:"token"`
	Fingerprint string `json:"fingerprint"` // SHA-256 of the target's certificate (hex), or "" for normal checks
}

// TransferClient is an HTTPS client for the target panel: with a
// fingerprint it accepts exactly that certificate (self-signed panels),
// without one the usual checks apply.
func TransferClient(fingerprint string, timeout time.Duration) *http.Client {
	cfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if fp := strings.ToLower(strings.ReplaceAll(fingerprint, ":", "")); fp != "" {
		cfg.InsecureSkipVerify = true // #nosec G402 -- replaced by the fingerprint check below
		// VerifyConnection also runs for resumed sessions
		cfg.VerifyConnection = func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return errors.New("no certificate")
			}
			sum := sha256.Sum256(cs.PeerCertificates[0].Raw)
			if hex.EncodeToString(sum[:]) != fp {
				return errors.New("the target's certificate does not match the confirmed fingerprint")
			}
			return nil
		}
	}
	return &http.Client{Timeout: timeout, Transport: &http.Transport{TLSClientConfig: cfg, Proxy: http.ProxyFromEnvironment}}
}

// CheckTargetURL accepts https://host[:port] without a path.
func CheckTargetURL(raw string) (string, error) {
	u, err := url.Parse(strings.TrimRight(strings.TrimSpace(raw), "/"))
	if err != nil || u.Scheme != "https" || u.Host == "" || (u.Path != "" && u.Path != "/") || u.User != nil || u.RawQuery != "" {
		return "", errors.New("enter the target's admin panel as https://host:port")
	}
	return "https://" + u.Host, nil
}

// transferSend streams the archive to the target and deletes it here.
func (h *Helper) transferSend(ctx context.Context, a sendArgs) (any, error) {
	if err := hosting.ValidAccount(a.Account); err != nil {
		return nil, userErr(err.Error())
	}
	if !transferNameRE.MatchString(a.Name) {
		return nil, userErr("invalid archive name")
	}
	base, err := CheckTargetURL(a.URL)
	if err != nil {
		return nil, userErr(err.Error())
	}
	if a.Token == "" || len(a.Token) > 200 || strings.ContainsAny(a.Token, "\r\n ") {
		return nil, userErr("invalid API token")
	}
	path := filepath.Join(hosting.TmpDir(a.Account), a.Name)
	defer os.Remove(path)
	f, err := os.OpenFile(path, os.O_RDONLY|noFollowFile, 0) // #nosec G304 -- checked name in the account's tmp
	if err != nil {
		return nil, userErr("archive not found")
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, userErr("archive not found")
	}
	uid, _ := h.lookupID(ctx, "passwd", a.Account)
	if owner, ok := fileOwner(fi); !fi.Mode().IsRegular() || !ok || owner != uid {
		return nil, userErr("archive not found")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, base+"/api/v1/transfers/"+a.Name, f)
	if err != nil {
		return nil, err
	}
	req.ContentLength = fi.Size()
	req.Header.Set("Authorization", "Bearer "+a.Token)
	req.Header.Set("Content-Type", "application/gzip")
	resp, err := TransferClient(a.Fingerprint, 12*time.Hour).Do(req)
	if err != nil {
		return nil, userErr("sending failed: " + err.Error())
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if resp.StatusCode/100 != 2 {
		return nil, userErr(fmt.Sprintf("the target refused the archive (%s): %s", resp.Status, strings.TrimSpace(string(body))))
	}
	return map[string]any{"size": fi.Size()}, nil
}

func init() {
	moreOps = append(moreOps, func(h *Helper) {
		h.ops["db.hashes"] = op{handle(h.dbHashes), false}
		h.ops["import.adopt"] = op{handle(h.importAdopt), false}
		h.ops["transfer.send"] = op{handle(h.transferSend), false} // hours of upload must not block other changes
		h.ops["backup.transfer"] = op{handle(h.backupTransfer), false}
		h.ops["import.manifest"] = op{handle(h.importManifest), false}
	})
}

// backupTransfer makes the account's archive in its private tmp for
// transferSend (name = hostzit-….tar.gz).
func (h *Helper) backupTransfer(ctx context.Context, a backupArgs) (any, error) {
	a.toTmp = true
	if _, err := h.backupCreate(ctx, a); err != nil {
		return nil, err
	}
	return map[string]string{"name": a.Name + ".tar.gz"}, nil
}

type manifestArgs struct {
	File string `json:"file"`
}

// importManifest reads hostzit-manifest.json out of an archive in the
// import folder (nothing is unpacked to disk).
func (h *Helper) importManifest(ctx context.Context, a manifestArgs) (any, error) {
	if !importNameRE.MatchString(a.File) {
		return nil, userErr("invalid archive name")
	}
	p := h.realPath(filepath.Join(ImportDir, a.File))
	if fi, err := os.Lstat(p); err != nil || !fi.Mode().IsRegular() {
		return nil, userErr("archive not found")
	}
	// A cPanel archive starts with its one folder (cpmove-USER or
	// backup-…_USER): answer from the first entry instead of reading the
	// whole archive for a manifest that is not there (≈8 minutes for 6 GB,
	// found on the first real import).
	if u, ok := hosting.CPanelUser(archiveTop(p)); ok {
		return map[string]string{"manifest": "", "cpanel_user": u}, nil
	}
	m, err := archiveManifest(ctx, p)
	if err != nil {
		return nil, err
	}
	return map[string]string{"manifest": m}, nil // "" = not a HostZit archive
}

// maxManifest is the largest manifest an archive may hold.
const maxManifest = 1 << 20

// archiveManifest reads hostzit-manifest.json (added without ./, see
// backupCreate) out of a tar(.gz) archive. At most maxManifest+1 bytes of
// it are read: tar -O used to put the whole entry into memory before its
// size was checked, and an archive can claim any size. "" when the
// archive has no manifest or cannot be read.
func archiveManifest(ctx context.Context, p string) (string, error) {
	f, err := os.Open(p) // #nosec G304 -- checked name in the root-only import folder
	if err != nil {
		return "", userErr("archive not found")
	}
	defer f.Close()
	var r io.Reader = f
	if !strings.HasSuffix(p, ".tar") {
		z, err := gzip.NewReader(f)
		if err != nil {
			return "", nil
		}
		defer z.Close()
		r = z
	}
	tr := tar.NewReader(r)
	for {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		hdr, err := tr.Next()
		if err != nil {
			return "", nil // the end, or not a readable archive
		}
		if hdr.Name != "hostzit-manifest.json" || hdr.Typeflag != tar.TypeReg {
			continue
		}
		if hdr.Size > maxManifest {
			return "", userErr("manifest too large")
		}
		b, err := io.ReadAll(io.LimitReader(tr, maxManifest+1))
		if len(b) > maxManifest {
			return "", userErr("manifest too large")
		}
		if err != nil {
			return "", nil
		}
		return string(b), nil
	}
}

// TransferName reports a valid name of a received archive.
func TransferName(n string) bool { return transferNameRE.MatchString(n) }

// archiveTop returns the top folder of the first entry of a tar(.gz)
// archive ("" when it cannot be read); only the first header is read.
func archiveTop(p string) string {
	f, err := os.Open(p) // #nosec G304 -- checked name in the root-only import folder
	if err != nil {
		return ""
	}
	defer f.Close()
	var r io.Reader = f
	if !strings.HasSuffix(p, ".tar") {
		z, err := gzip.NewReader(f)
		if err != nil {
			return ""
		}
		defer z.Close()
		r = z
	}
	hdr, err := tar.NewReader(r).Next()
	if err != nil {
		return ""
	}
	top, _, _ := strings.Cut(strings.TrimPrefix(hdr.Name, "./"), "/")
	return top
}
