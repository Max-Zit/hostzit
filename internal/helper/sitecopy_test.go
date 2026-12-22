package helper

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func copyTest(t *testing.T) (*Helper, *fakeRun) {
	t.Helper()
	h, fr, root, _ := newTest(t)
	_ = os.MkdirAll(filepath.Join(root, "var/lib/hostzit/cages/shop/.hz"), 0o755)
	live := filepath.Join(root, "home/shop/sites/shop.test/public")
	_ = os.MkdirAll(live, 0o755)
	_ = os.WriteFile(filepath.Join(live, "wp-config.php"), []byte("<?php"), 0o600)
	return h, fr
}

func (f *fakeRun) index(sub string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	for i, c := range f.calls {
		if strings.Contains(c, sub) {
			return i
		}
	}
	return -1
}

var copyReq = copyArgs{Account: "shop", From: "sites/staging.shop.test/public", To: "sites/shop.test/public", Keep: []string{"wp-config.php"}}

// The copy is built next to the live folder and swapped in only when it is
// complete; the kept files go into the copy.
func TestSiteCopySwap(t *testing.T) {
	h, fr := copyTest(t)
	if r := call(t, h, "site.copy", copyReq); !r.OK {
		t.Fatal(r.Error)
	}
	steps := []string{
		"/usr/bin/cp -a -- /home/shop/sites/staging.shop.test/public /home/shop/sites/shop.test/public.hz-new-",
		"/usr/bin/cp -a -- /home/shop/sites/shop.test/public/wp-config.php /home/shop/sites/shop.test/public.hz-new-",
		"/usr/bin/mv -T -- /home/shop/sites/shop.test/public /home/shop/sites/shop.test/public.hz-old-",
		"/usr/bin/mv -T -- /home/shop/sites/shop.test/public.hz-new-",
		"/usr/bin/rm -rf -- /home/shop/sites/shop.test/public.hz-old-",
	}
	last := -1
	for _, s := range steps {
		i := fr.index(s)
		if i <= last {
			t.Fatalf("step %q missing or out of order (%d after %d):\n%s", s, i, last, strings.Join(fr.calls, "\n"))
		}
		last = i
	}
	if fr.has(".hz-keep") {
		t.Fatal("the shared keep folder is still used")
	}
}

// A copy that fails (disk quota) leaves the live folder untouched.
func TestSiteCopyFailureKeepsLive(t *testing.T) {
	h, fr := copyTest(t)
	fr.fail["/usr/bin/cp -a -- /home/shop/sites/staging.shop.test/public"] = true
	r := call(t, h, "site.copy", copyReq)
	if r.OK || !strings.Contains(r.Error, "nothing was changed") {
		t.Fatalf("failed copy answered %+v", r)
	}
	if fr.has("/usr/bin/mv") || fr.has("rm -rf -- /home/shop/sites/shop.test/public ") || fr.index("rm -rf -- /home/shop/sites/shop.test/public.hz-new-") < 0 {
		t.Fatalf("the live folder was touched or the half copy left:\n%s", strings.Join(fr.calls, "\n"))
	}
	// a failure while keeping wp-config.php changes nothing either
	h, fr = copyTest(t)
	fr.fail["/usr/bin/cp -a -- /home/shop/sites/shop.test/public/wp-config.php"] = true
	if r := call(t, h, "site.copy", copyReq); r.OK || fr.has("/usr/bin/mv") {
		t.Fatalf("keep failure: %+v\n%s", r, strings.Join(fr.calls, "\n"))
	}
	// the swap fails half way: the old folder comes back
	h, fr = copyTest(t)
	fr.fail["/usr/bin/mv -T -- /home/shop/sites/shop.test/public.hz-new-"] = true
	if r := call(t, h, "site.copy", copyReq); r.OK || fr.index("/usr/bin/mv -T -- /home/shop/sites/shop.test/public.hz-old-") < 0 {
		t.Fatalf("swap failure: %+v\n%s", r, strings.Join(fr.calls, "\n"))
	}
}

// The op's time runs out during the swap: the way back (old folder back
// in place) and the clean-up still run, with their own time.
func TestSiteCopyRollbackAfterTimeout(t *testing.T) {
	h, fr := copyTest(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	o := h.Sys.(*OS)
	next := o.Runner
	var canceled []string
	o.Runner = func(c context.Context, stdin []byte, name string, args ...string) ([]byte, error) {
		line := name + " " + strings.Join(args, " ")
		if c.Err() != nil {
			canceled = append(canceled, line)
			return nil, c.Err()
		}
		if strings.Contains(line, "/usr/bin/mv -T -- /home/shop/sites/shop.test/public.hz-new-") {
			cancel() // OpTimeout reached
			_, _ = next(c, stdin, name, args...)
			return nil, errors.New("killed")
		}
		return next(c, stdin, name, args...)
	}
	raw, _ := json.Marshal(copyReq)
	if r := h.Do(ctx, Request{Op: "site.copy", Args: raw}); r.OK {
		t.Fatal("copy reported as done")
	}
	if len(canceled) > 0 {
		t.Fatalf("clean-up skipped after the time ran out: %v", canceled)
	}
	back := fr.index("/usr/bin/mv -T -- /home/shop/sites/shop.test/public.hz-old-")
	gone := fr.index("/usr/bin/rm -rf -- /home/shop/sites/shop.test/public.hz-new-")
	if back < 0 || gone < 0 {
		t.Fatalf("no way back (%d) or clean-up (%d):\n%s", back, gone, strings.Join(fr.calls, "\n"))
	}
}

// A snapshot whose archive fails (disk quota) leaves neither the dump nor
// the cut archive in ~/backups.
func TestWPSnapshotFailureCleansUp(t *testing.T) {
	h, fr := copyTest(t)
	fr.fail["/usr/bin/tar -czf /home/shop/backups/wp-1-x.tar.gz"] = true
	r := call(t, h, "wp.snapshot", snapArgs{Account: "shop", Path: "sites/shop.test/public", Name: "wp-1-x"})
	if r.OK {
		t.Fatal("failed archive reported as done")
	}
	if !fr.has("/usr/bin/rm -f -- /home/shop/backups/wp-1-x.tar.gz") || !fr.has("/usr/bin/rm -f -- /home/shop/backups/wp-1-x.sql") {
		t.Fatalf("leftovers not removed:\n%s", strings.Join(fr.calls, "\n"))
	}
	// a failed export removes its cut dump
	h, fr = copyTest(t)
	fr.fail["db export"] = true
	if r := call(t, h, "wp.snapshot", snapArgs{Account: "shop", Path: "sites/shop.test/public", Name: "wp-1-x"}); r.OK || !fr.has("/usr/bin/rm -f -- /home/shop/backups/wp-1-x.sql") || fr.has("/usr/bin/tar") {
		t.Fatalf("export failure: %+v\n%s", r, strings.Join(fr.calls, "\n"))
	}
}
