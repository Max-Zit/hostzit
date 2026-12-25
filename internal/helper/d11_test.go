package helper

import (
	"slices"
	"strings"
	"sync"
	"testing"
)

// D11: the S3 keys of a backup destination reach restic through its
// environment, never through its arguments (/proc/PID/cmdline is readable
// by every local user outside the cages).
func TestResticKeysNotInArgv(t *testing.T) {
	d := RemoteDest{Type: "s3", Bucket: "bk", AccessKey: "AKIAEXAMPLEKEY", SecretKey: "s3cr3t-value", Path: "p"}
	if env := resticEnv(d); !slices.Contains(env, "AWS_SECRET_ACCESS_KEY=s3cr3t-value") || !slices.Contains(env, "AWS_ACCESS_KEY_ID=AKIAEXAMPLEKEY") {
		t.Fatalf("env: %v", env)
	}
	if env := resticEnv(RemoteDest{Type: "sftp"}); env != nil {
		t.Fatalf("sftp env: %v", env)
	}
	h, fr := ownerTest(t)
	var mu sync.Mutex
	var seen []string
	h.Sys.(*OS).EnvSeen = func(env []string, name string, args ...string) {
		mu.Lock()
		defer mu.Unlock()
		if strings.Contains(strings.Join(args, " "), " backup --json") {
			seen = append(seen, env...)
		}
	}
	r := call(t, h, "rbackup.run", map[string]any{"dest": d, "account": "shop"})
	if !r.OK {
		t.Fatal(r.Error)
	}
	for _, c := range fr.calls {
		if strings.Contains(c, "s3cr3t-value") || strings.Contains(c, "AKIAEXAMPLEKEY") {
			t.Fatalf("a key in the arguments: %s", c)
		}
	}
	if !slices.Contains(seen, "AWS_SECRET_ACCESS_KEY=s3cr3t-value") {
		t.Fatalf("the backup did not get the keys: %v", seen)
	}
}
