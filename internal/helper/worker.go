package helper

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/max-zit/hostzit/internal/hosting"
)

// The worker does file work inside an account. The helper starts it with
// systemd-run as the account user, with the account's cage as root
// directory and in the account's slice; it reads one WorkerReq from stdin
// and writes one WorkerResp to stdout. Because it runs as the account, a
// symlink or path trick can only ever reach what the account itself can.

// WorkerReq is one file operation (paths relative to the home).
type WorkerReq struct {
	Op    string `json:"op"` // list, stat, read, write, mkdir, mkdir-new, delete, rename, chmod, du, ensure-site
	Path  string `json:"path"`
	To    string `json:"to,omitempty"`
	Data  []byte `json:"data,omitempty"`
	Mode  string `json:"mode,omitempty"` // octal, e.g. "644"
	Limit int64  `json:"limit,omitempty"`
	// Index is written as index.html by ensure-site when the folder is new.
	Index string `json:"index,omitempty"`
}

// FileInfo describes a file.
type FileInfo struct {
	Name    string    `json:"name"`
	Size    int64     `json:"size"`
	Mode    string    `json:"mode"`
	Dir     bool      `json:"dir"`
	Link    string    `json:"link,omitempty"`
	ModTime time.Time `json:"mod_time"`
}

// WorkerResp is the answer.
type WorkerResp struct {
	OK    bool       `json:"ok"`
	Error string     `json:"error,omitempty"`
	Files []FileInfo `json:"files,omitempty"`
	File  *FileInfo  `json:"file,omitempty"`
	Data  []byte     `json:"data,omitempty"`
	Bytes int64      `json:"bytes,omitempty"`
	Count int64      `json:"count,omitempty"`
}

// MaxFileData is the largest file the worker reads or writes in one call.
const MaxFileData = 48 << 20

// RunWorker is the worker's main (hostzit-helper files-worker).
func RunWorker(home string, in io.Reader, out io.Writer) error {
	var req WorkerReq
	if err := json.NewDecoder(io.LimitReader(in, MaxRequest)).Decode(&req); err != nil {
		return json.NewEncoder(out).Encode(WorkerResp{Error: "invalid request"})
	}
	resp, err := workerDo(home, req)
	if err != nil {
		resp = WorkerResp{Error: err.Error()}
	} else {
		resp.OK = true
	}
	return json.NewEncoder(out).Encode(resp)
}

func workerPath(home, rel string) (string, error) {
	p, err := hosting.CleanRelPath(rel)
	if err != nil {
		return "", err
	}
	if p == "" {
		return home, nil
	}
	return filepath.Join(home, filepath.FromSlash(p)), nil
}

func infoOf(name string, fi fs.FileInfo, full string) FileInfo {
	f := FileInfo{Name: name, Size: fi.Size(), Mode: fmt.Sprintf("%o", fi.Mode().Perm()), Dir: fi.IsDir(), ModTime: fi.ModTime().UTC()}
	if fi.Mode()&os.ModeSymlink != 0 {
		f.Link, _ = os.Readlink(full)
	}
	return f
}

func workerDo(home string, r WorkerReq) (WorkerResp, error) {
	p, err := workerPath(home, r.Path)
	if err != nil {
		return WorkerResp{}, err
	}
	switch r.Op {
	case "list":
		ents, err := os.ReadDir(p)
		if err != nil {
			return WorkerResp{}, cleanErr(err, home)
		}
		out := make([]FileInfo, 0, len(ents))
		for _, e := range ents {
			fi, err := e.Info()
			if err != nil {
				continue
			}
			out = append(out, infoOf(e.Name(), fi, filepath.Join(p, e.Name())))
		}
		sort.Slice(out, func(i, j int) bool {
			if out[i].Dir != out[j].Dir {
				return out[i].Dir
			}
			return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name)
		})
		return WorkerResp{Files: out}, nil
	case "stat":
		fi, err := os.Lstat(p)
		if err != nil {
			return WorkerResp{}, cleanErr(err, home)
		}
		f := infoOf(filepath.Base(p), fi, p)
		return WorkerResp{File: &f}, nil
	case "read":
		limit := r.Limit
		if limit <= 0 || limit > MaxFileData {
			limit = MaxFileData
		}
		// without waiting: a FIFO in place of the file must not hold the
		// worker (and the helper operation that called it)
		f, err := os.OpenFile(p, os.O_RDONLY|noBlockFile, 0) // #nosec G304 -- runs as the account inside its cage
		if err != nil {
			return WorkerResp{}, cleanErr(err, home)
		}
		defer f.Close()
		fi, err := f.Stat()
		if err != nil || !fi.Mode().IsRegular() {
			return WorkerResp{}, errors.New("not a file")
		}
		if fi.Size() > limit {
			return WorkerResp{}, fmt.Errorf("the file is larger than %d MB; use SFTP", limit>>20)
		}
		b, err := io.ReadAll(io.LimitReader(f, limit))
		return WorkerResp{Data: b, Bytes: int64(len(b))}, err
	case "write":
		if len(r.Data) > MaxFileData {
			return WorkerResp{}, errors.New("the file is too large; use SFTP")
		}
		if p == home {
			return WorkerResp{}, errors.New("choose a file name")
		}
		if err := workerWriteFile(p, r.Data, 0o644); err != nil { // website files must be readable by the web server group
			return WorkerResp{}, cleanErr(err, home)
		}
		return WorkerResp{Bytes: int64(len(r.Data))}, nil
	case "cron-scripts":
		// all scripts of the scheduled jobs at once (Data: JSON name → body);
		// scripts of removed jobs are deleted
		if filepath.Base(p) != ".hz-cron" {
			return WorkerResp{}, errors.New("cron-scripts works on .hz-cron only")
		}
		var scripts map[string]string
		if err := json.Unmarshal(r.Data, &scripts); err != nil {
			return WorkerResp{}, errors.New("bad script list")
		}
		if err := os.MkdirAll(p, 0o700); err != nil {
			return WorkerResp{}, cleanErr(err, home)
		}
		for name, body := range scripts {
			if !cronScriptName(name) {
				return WorkerResp{}, errors.New("bad script name")
			}
			// the job script must be executable by the account
			if err := workerWriteFile(filepath.Join(p, name), []byte(body), 0o700); err != nil {
				return WorkerResp{}, cleanErr(err, home)
			}
		}
		ents, _ := os.ReadDir(p)
		for _, e := range ents {
			n := e.Name()
			// left-overs of earlier helpers (<id>.sh.hz-new) and of a
			// worker that was ended half-way go too (a remove never opens)
			old, _ := strings.CutSuffix(n, ".hz-new")
			if _, keep := scripts[n]; (!keep && cronScriptName(n)) || (old != n && cronScriptName(old)) || strings.HasPrefix(n, ".hz-new-") {
				_ = os.Remove(filepath.Join(p, n))
			}
		}
		return WorkerResp{Count: int64(len(scripts))}, nil
	case "mkdir":
		return WorkerResp{}, cleanErr(os.MkdirAll(p, 0o755), home) // #nosec G301 -- website folders must be readable by the web server group
	case "mkdir-new":
		// one new folder, never one that is there already (Count 1 = made
		// now): what a caller made itself it may remove again
		if err := os.Mkdir(p, 0o755); err != nil { // #nosec G301 -- website folders must be readable by the web server group
			return WorkerResp{}, cleanErr(err, home)
		}
		return WorkerResp{Count: 1}, nil
	case "delete":
		if p == home {
			return WorkerResp{}, errors.New("the home folder cannot be deleted")
		}
		return WorkerResp{}, cleanErr(os.RemoveAll(p), home)
	case "rename":
		to, err := workerPath(home, r.To)
		if err != nil {
			return WorkerResp{}, err
		}
		if p == home || to == home {
			return WorkerResp{}, errors.New("the home folder cannot be moved")
		}
		return WorkerResp{}, cleanErr(os.Rename(p, to), home)
	case "chmod":
		if p == home {
			return WorkerResp{}, errors.New("the permissions of the home folder cannot be changed")
		}
		m, err := strconv.ParseUint(r.Mode, 8, 32)
		if err != nil || m > 0o777 {
			return WorkerResp{}, errors.New("the permissions must be octal, e.g. 644")
		}
		return WorkerResp{}, cleanErr(os.Chmod(p, os.FileMode(m)), home)
	case "du":
		var n, c int64
		err := filepath.WalkDir(p, func(_ string, d fs.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			if fi, err := d.Info(); err == nil && !d.IsDir() {
				n += fi.Size()
			}
			c++
			return nil
		})
		return WorkerResp{Bytes: n, Count: c}, err
	case "ensure-site":
		// The site folder and its document root; a first page when new.
		if _, err := os.Stat(p); err == nil {
			return WorkerResp{}, nil
		}
		if err := os.MkdirAll(p, 0o755); err != nil { // #nosec G301 -- website folders must be readable by the web server group
			return WorkerResp{}, cleanErr(err, home)
		}
		if r.Index != "" {
			// a page the account put there in the meantime stays (a FIFO
			// or link too: it is never opened)
			index := filepath.Join(p, "index.html")
			if _, err := os.Lstat(index); errors.Is(err, fs.ErrNotExist) {
				if err := workerWriteFile(index, []byte(r.Index), 0o644); err != nil { // a website page, served by nginx
					return WorkerResp{}, cleanErr(err, home)
				}
			}
		}
		return WorkerResp{Count: 1}, nil
	}
	return WorkerResp{}, errors.New("unknown file operation")
}

// workerWriteFile replaces dst with data. The account owns the folder and
// may have put anything at any name in it: a FIFO at a fixed temporary
// name made os.WriteFile wait forever for a reader, and with it the helper
// operation (cron.apply holds the helper's config lock). So the data goes
// into a new file with a random name, opened with O_CREAT|O_EXCL (never an
// existing file), O_NOFOLLOW (never through a link) and O_NONBLOCK (never
// waiting), checked to be a regular file, then renamed over dst (a rename
// replaces a FIFO or link at dst without opening it).
func workerWriteFile(dst string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(dst)
	var f *os.File
	var tmp string
	for i := 0; ; i++ {
		var rnd [12]byte
		if _, err := rand.Read(rnd[:]); err != nil {
			return err
		}
		tmp = filepath.Join(dir, ".hz-new-"+hex.EncodeToString(rnd[:]))
		var err error
		f, err = os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL|noFollowFile|noBlockFile, mode) // #nosec G304 G302 -- runs as the account inside its cage; modes of website files and job scripts
		if err == nil {
			break
		}
		if !errors.Is(err, fs.ErrExist) || i >= 4 {
			return err
		}
	}
	fail := func(err error) error {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	fi, err := f.Stat()
	if err != nil {
		return fail(err)
	}
	if !fi.Mode().IsRegular() {
		return fail(fmt.Errorf("%s: not a regular file", tmp))
	}
	if _, err := f.Write(data); err != nil {
		return fail(err)
	}
	// the umask may have removed bits (a job script must be executable)
	if err := f.Chmod(mode); err != nil {
		return fail(err)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, dst); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

// cleanErr hides the absolute paths in error messages.
func cleanErr(err error, home string) error {
	if err == nil {
		return nil
	}
	var pe *fs.PathError
	if errors.As(err, &pe) {
		rel := strings.TrimPrefix(strings.TrimPrefix(filepath.ToSlash(pe.Path), filepath.ToSlash(home)), "/")
		switch {
		case errors.Is(err, fs.ErrNotExist):
			return fmt.Errorf("%s: not found", rel)
		case errors.Is(err, fs.ErrPermission):
			return fmt.Errorf("%s: permission denied", rel)
		case errors.Is(err, fs.ErrExist):
			return fmt.Errorf("%s: already exists", rel)
		}
		return fmt.Errorf("%s: %v", rel, pe.Err)
	}
	return err
}

// cageArgs are the systemd-run options that put a command into an
// account's cage and slice, as that account.
func (h *Helper) cageArgs(account string) []string {
	// a fixed description: without it systemd logs the whole command line,
	// which may hold a secret (a Git token in a remote address, a password)
	return []string{"--quiet", "--wait", "--pipe", "--collect", "--service-type=exec", "--description=Command of hosting account " + account,
		"-p", "User=" + account, "-p", "Group=" + account, "-p", "Slice=" + hosting.SliceName(account),
		"-p", "RootDirectory=" + hosting.CageDir(account), "-p", "MountAPIVFS=yes", "-p", "BindPaths=-/run/mysqld", "-p", "ProtectProc=invisible", "-p", "ProcSubset=pid",
		"-p", "PrivateDevices=yes", "-p", "NoNewPrivileges=yes", "-p", "RestrictSUIDSGID=yes", "-p", "CapabilityBoundingSet=",
		"-p", "ProtectKernelTunables=yes", "-p", "ProtectKernelModules=yes", "-p", "ProtectControlGroups=yes", "-p", "LockPersonality=yes",
		"-p", "RestrictNamespaces=yes", "-p", "UMask=0022", "-p", "WorkingDirectory=" + hosting.HomeDir(account),
		"-p", "Environment=HOME=" + hosting.HomeDir(account) + " TMPDIR=/tmp PATH=/usr/local/bin:/usr/bin:/bin LANG=C.UTF-8"}
}

// inCage runs a program as the account inside its cage.
func (h *Helper) inCage(ctx context.Context, account string, stdin []byte, argv ...string) ([]byte, error) {
	return h.inCageProps(ctx, account, stdin, nil, argv...)
}

// inCageProps is inCage with more unit properties ("-p", "RuntimeMaxSec=150").
func (h *Helper) inCageProps(ctx context.Context, account string, stdin []byte, props []string, argv ...string) ([]byte, error) {
	if err := hosting.ValidAccount(account); err != nil {
		return nil, err
	}
	if !h.Sys.Exists(hosting.CageDir(account) + "/.hz") {
		return nil, userErr("the account's file system view is not ready")
	}
	args := append(append(h.cageArgs(account), props...), "--")
	return h.Sys.Run(ctx, stdin, "systemd-run", append(args, argv...)...)
}

type filesArgs struct {
	Account string    `json:"account"`
	Req     WorkerReq `json:"req"`
}

// files runs one file operation through the worker.
func (h *Helper) files(ctx context.Context, a filesArgs) (any, error) {
	if err := hosting.ValidAccount(a.Account); err != nil {
		return nil, userErr(err.Error())
	}
	if _, err := hosting.CleanRelPath(a.Req.Path); err != nil {
		return nil, userErr(err.Error())
	}
	in, err := json.Marshal(a.Req)
	if err != nil {
		return nil, err
	}
	// RuntimeMaxSec ends a worker that hangs anyway: the deadline of the
	// operation ends only systemd-run, not the caged process
	out, err := h.inCageProps(ctx, a.Account, in, []string{"-p", "RuntimeMaxSec=" + strconv.Itoa(workerMaxSec(a.Req.Op))}, h.HelperBin, "files-worker")
	if err != nil {
		return nil, err
	}
	var resp WorkerResp
	if err := json.Unmarshal(out, &resp); err != nil {
		return nil, fmt.Errorf("worker answer: %w", err)
	}
	if !resp.OK {
		return nil, userErr(resp.Error)
	}
	return resp, nil
}

// workerMaxSec is how long one worker run may take: deleting or measuring
// a large tree takes long, one file or folder never does.
func workerMaxSec(op string) int {
	switch op {
	case "delete", "du", "list":
		return 1500
	}
	return 300
}

// cronScriptName: "<job id>.sh", the scripts cron.apply writes.
func cronScriptName(n string) bool {
	id, ok := strings.CutSuffix(n, ".sh")
	if !ok || id == "" || len(id) > 19 {
		return false
	}
	for _, c := range id {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}
