package helper

import (
	"context"
	"strings"
	"testing"
)

// D20: a restore point with a time limit (the nightly round) is stopped
// when the limit passes, and the error says so (the round looks for it).
func TestRestorePointTimeLimit(t *testing.T) {
	h, fr := ownerTest(t)
	o := h.Sys.(*OS)
	next := o.Runner
	o.Runner = func(ctx context.Context, stdin []byte, name string, args ...string) ([]byte, error) {
		if name == "nice" && strings.Contains(strings.Join(args, " "), " backup --json") {
			<-ctx.Done() // restic reading the holes of a huge sparse file
			return nil, ctx.Err()
		}
		return next(ctx, stdin, name, args...)
	}
	dest := RemoteDest{Type: "local", Path: "/var/backups/hostzit"}
	r := call(t, h, "rbackup.run", map[string]any{"dest": dest, "account": "shop", "limit": 1})
	if r.OK || !strings.HasPrefix(r.Error, RBTimeLimitMsg) {
		t.Fatalf("limit: %+v", r)
	}
	// without a limit the run is the same as before
	o.Runner = next
	if r := call(t, h, "rbackup.run", map[string]any{"dest": dest, "account": "shop"}); !r.OK {
		t.Fatalf("no limit: %+v", r)
	}
	_ = fr
}
