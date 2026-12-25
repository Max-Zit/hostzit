package hosting

import (
	"strings"
	"testing"
)

// systemdDQ undoes one double-quoted value the way systemd's
// EnvironmentFile= parser does (env-file.c): a backslash before one of
// " \ ` $ gives that character, before anything else both stay.
func systemdDQ(t *testing.T, s string) string {
	t.Helper()
	if len(s) < 2 || s[0] != '"' || s[len(s)-1] != '"' {
		t.Fatalf("not double-quoted: %q", s)
	}
	in := s[1 : len(s)-1]
	var b strings.Builder
	for i := 0; i < len(in); i++ {
		c := in[i]
		if c == '"' {
			t.Fatalf("unescaped quote in %q", s)
		}
		if c == '\\' && i+1 < len(in) {
			if strings.IndexByte("\"\\`$", in[i+1]) >= 0 {
				b.WriteByte(in[i+1])
				i++
				continue
			}
		}
		b.WriteByte(c)
	}
	return b.String()
}

// D12: every value comes out of the environment file as it went in.
func TestAppEnvFileRoundTrip(t *testing.T) {
	vals := []string{"plain", `p$a"s%s`, `back\slash\`, "`cmd` $(x) ${HOME}", "  spaces  ", "#hash ;semi", `\"`, `'single'`, "%h %n", ""}
	env := map[string]string{}
	for i, v := range vals {
		env["V"+string(rune('A'+i))] = v
	}
	out, err := AppEnvFile(App{Name: "x", Kind: "node", Root: "a", Command: "x", Env: env})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, l := range strings.Split(strings.TrimSpace(out), "\n") {
		if strings.HasPrefix(l, "#") {
			continue
		}
		k, v, ok := strings.Cut(l, "=")
		if !ok {
			t.Fatalf("line %q", l)
		}
		got[k] = systemdDQ(t, v)
	}
	for k, v := range env {
		if got[k] != v {
			t.Errorf("%s: %q came back as %q", k, v, got[k])
		}
	}
}
