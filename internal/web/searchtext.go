package web

import (
	"strings"
	"unicode/utf8"
)

// searchText cleans a search box value before it reaches PostgreSQL: a NUL
// byte or invalid UTF-8 (also from cutting a long value in the middle of a
// character) made the query fail with a 500 (ZAP, 0.16 candidate).
func searchText(s string, max int) string {
	s = strings.TrimSpace(strings.ToValidUTF8(strings.ReplaceAll(s, "\x00", ""), ""))
	if len(s) > max {
		s = s[:max]
		for len(s) > 0 && !utf8.ValidString(s) {
			s = s[:len(s)-1]
		}
	}
	return s
}
