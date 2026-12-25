//go:build linux

package helper

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// within runs f and fails when it does not return in time (a FIFO that is
// opened for writing without O_NONBLOCK waits for a reader forever).
func within(t *testing.T, what string, f func()) {
	t.Helper()
	done := make(chan struct{})
	go func() { f(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatalf("%s: hangs on a FIFO", what)
	}
}

func mkfifo(t *testing.T, p string) {
	t.Helper()
	if err := syscall.Mkfifo(p, 0o600); err != nil {
		t.Skip("no FIFO:", err)
	}
}

// D1: a FIFO at the old temporary name or at the script itself must not
// hold cron-scripts (cron.apply holds the helper's config lock).
func TestWorkerCronScriptsFIFO(t *testing.T) {
	home := t.TempDir()
	dir := filepath.Join(home, ".hz-cron")
	_ = os.MkdirAll(dir, 0o700)
	mkfifo(t, filepath.Join(dir, "7.sh.hz-new"))
	mkfifo(t, filepath.Join(dir, "8.sh"))
	b, _ := json.Marshal(map[string]string{"7.sh": "#!/bin/bash\necho a\n", "8.sh": "#!/bin/bash\necho b\n"})
	var err error
	within(t, "cron-scripts", func() {
		_, err = workerDo(home, WorkerReq{Op: "cron-scripts", Path: ".hz-cron", Data: b})
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"7.sh", "8.sh"} {
		fi, err := os.Lstat(filepath.Join(dir, n))
		if err != nil || !fi.Mode().IsRegular() || fi.Mode().Perm() != 0o700 {
			t.Fatalf("%s: %v %v", n, fi, err)
		}
	}
	ents, _ := os.ReadDir(dir)
	for _, e := range ents {
		if strings.Contains(e.Name(), "hz-new") {
			t.Fatalf("left over: %s", e.Name())
		}
	}
}

// D1: write and read with a FIFO in place of the file.
func TestWorkerWriteReadFIFO(t *testing.T) {
	home := t.TempDir()
	mkfifo(t, filepath.Join(home, "f.txt"))
	var err error
	within(t, "read", func() { _, err = workerDo(home, WorkerReq{Op: "read", Path: "f.txt"}) })
	if err == nil {
		t.Fatal("a FIFO was read")
	}
	within(t, "write", func() { _, err = workerDo(home, WorkerReq{Op: "write", Path: "f.txt", Data: []byte("x")}) })
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(home, "f.txt")); string(b) != "x" {
		t.Fatalf("%q", b)
	}
}

// D1: a FIFO at the target of workerWriteFile (ensure-site's index.html,
// a cron script) is replaced, never opened; a temporary name is random and
// opened with O_EXCL, so a FIFO there cannot matter.
func TestWorkerWriteFileFIFOTarget(t *testing.T) {
	home := t.TempDir()
	_ = os.MkdirAll(filepath.Join(home, "sites"), 0o755)
	p := filepath.Join(home, "sites", "index.html")
	mkfifo(t, p)
	var err error
	within(t, "workerWriteFile", func() { err = workerWriteFile(p, []byte("b"), 0o644) })
	if err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Lstat(p); fi == nil || !fi.Mode().IsRegular() {
		t.Fatal("the FIFO was not replaced")
	}
}

// D1: Run does not wait forever for output a left-over child still holds.
func TestRunWaitDelay(t *testing.T) {
	if _, err := os.Stat("/bin/sh"); err != nil {
		t.Skip("no /bin/sh")
	}
	old := runWaitDelay
	runWaitDelay = 500 * time.Millisecond
	defer func() { runWaitDelay = old }()
	o := &OS{}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	start := time.Now()
	// the shell ends at once, its child keeps the output open for 20 s
	_, _ = o.Run(ctx, nil, "/bin/sh", "-c", "sleep 20 & echo started")
	if d := time.Since(start); d > 10*time.Second {
		t.Fatalf("Run waited %v", d)
	}
}
