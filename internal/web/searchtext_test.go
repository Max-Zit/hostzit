package web

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestSearchText(t *testing.T) {
	for in, want := range map[string]string{
		" shop ":                "shop",
		"a\x00b":                "ab",
		"x\xffy":                "xy",
		strings.Repeat("ž", 60): strings.Repeat("ž", 50),
	} {
		got := searchText(in, 100)
		if got != want || !utf8.ValidString(got) {
			t.Errorf("searchText(%q) = %q, want %q", in, got, want)
		}
	}
}

// ZAP on the 0.16 candidate: a NUL byte in a search box or a huge page id
// answered 500.
func TestSearchBoxesNo500(t *testing.T) {
	e := newEnv(t)
	a := e.setupAdmin()
	for _, p := range []string{
		"/audit?q=a%00b", "/audit?before=82496733063847608884774624649475017476294518", "/audit?before=-5",
		"/audit?q=" + strings.Repeat("%C5%BE", 150), "/customers?q=a%00b", "/customers?q=%FF",
		"/customers?q=" + strings.Repeat("%C5%BE", 80), "/docs/search?q=a%00b",
	} {
		if st, _, _ := a.get(p); st != 200 {
			t.Errorf("%s: %d", p, st)
		}
	}
}
