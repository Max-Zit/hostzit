package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestReadSetupToken(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "setup-token.txt")
	if got := readSetupToken(p); got != "" {
		t.Fatalf("missing file: got %q", got)
	}
	good := "AbCdEfGhIjKlMnOpQrStUv-_"
	for _, c := range []struct{ body, want string }{
		{good + "\n", good},
		{good, good},
		{"short\n", ""},
		{good + "x\n", ""},
		{"AbCdEfGhIjKlMnOpQrStUv!_\n", ""},
	} {
		if err := os.WriteFile(p, []byte(c.body), 0o600); err != nil {
			t.Fatal(err)
		}
		if got := readSetupToken(p); got != c.want {
			t.Errorf("%q: got %q, want %q", c.body, got, c.want)
		}
	}
}
