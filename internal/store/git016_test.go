package store

import (
	"bytes"
	"context"
	"strings"
	"testing"
)

// D15: Git remote addresses (they can carry a token) are sealed in the
// database; plain rows from before still read, and SealGitRemotes seals
// them.
func TestGitRemoteSealed(t *testing.T) {
	s := openTest016(t)
	if err := s.UseSecretKey(bytes.Repeat([]byte{7}, 32)); err != nil {
		t.Fatal(err)
	}
	c := testCustomer016(t, s)
	ctx := context.Background()
	const remote = "https://deploy:ghp_secret123@github.com/acme/site.git"
	g := &GitRepo{CustomerID: c.ID, Name: "site", Branch: "main", Target: "sites/a/public", Remote: remote, HookToken: "hooktokenhooktokenhooktoken"}
	if err := s.SaveGitRepo(ctx, g); err != nil {
		t.Fatal(err)
	}
	var raw string
	if err := s.db.QueryRow(ctx, `SELECT remote FROM git_repos WHERE id=$1`, g.ID).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(raw, "v1:") || strings.Contains(raw, "ghp_secret123") {
		t.Fatalf("stored unsealed: %q", raw)
	}
	back, err := s.GitRepoByID(ctx, g.ID)
	if err != nil || back.Remote != remote {
		t.Fatalf("read back: %v %+v", err, back)
	}
	// a row written by an older version
	if _, err := s.db.Exec(ctx, `INSERT INTO git_repos(customer_id, name, branch, target, remote, hook_token) VALUES($1,'old','main','sites/a/public',$2,'oldhooktokenoldhooktoken')`, c.ID, remote); err != nil {
		t.Fatal(err)
	}
	list, err := s.GitRepos(ctx, c.ID)
	if err != nil || len(list) != 2 || list[0].Remote != remote || list[1].Remote != remote {
		t.Fatalf("plain row not read: %v %+v", err, list)
	}
	if n, err := s.SealGitRemotes(ctx); err != nil || n != 1 {
		t.Fatalf("sealed %d: %v", n, err)
	}
	if n, _ := s.SealGitRemotes(ctx); n != 0 {
		t.Fatalf("sealed again: %d", n)
	}
	var plain int
	if err := s.db.QueryRow(ctx, `SELECT count(*) FROM git_repos WHERE remote LIKE '%ghp_secret123%'`).Scan(&plain); err != nil || plain != 0 {
		t.Fatalf("%d plain rows left: %v", plain, err)
	}
	if list, _ := s.GitRepos(ctx, c.ID); list[0].Remote != remote {
		t.Fatal("sealed row not read")
	}
	// no remote: stays empty
	e := &GitRepo{CustomerID: c.ID, Name: "local", Branch: "main", Target: "sites/a/public", HookToken: "localhooktokenlocalhooktoken"}
	if err := s.SaveGitRepo(ctx, e); err != nil {
		t.Fatal(err)
	}
	if back, _ := s.GitRepoByID(ctx, e.ID); back.Remote != "" {
		t.Fatalf("empty remote: %q", back.Remote)
	}
}
