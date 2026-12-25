package web

import (
	"testing"

	"github.com/max-zit/hostzit/internal/store"
)

// D15: archives and moves carry the remote address without its token.
func TestManifestGitWithoutToken(t *testing.T) {
	for in, want := range map[string]string{
		"https://deploy:ghp_x@github.com/acme/site.git": "https://github.com/acme/site.git",
		"https://ghp_x@github.com/acme/site.git":        "https://github.com/acme/site.git",
		"https://github.com/acme/site.git":              "https://github.com/acme/site.git",
		"git@github.com:acme/site.git":                  "git@github.com:acme/site.git",
		"":                                              "",
	} {
		if got := manifestGit(&store.GitRepo{Name: "site", Remote: in}).Remote; got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}
