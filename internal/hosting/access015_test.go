package hosting

import (
	"strings"
	"testing"
)

// R-N4: nginx takes the first matching line, so the most specific network
// comes first: an address blocked inside an allowed network is refused.
func TestAccessRulesMostSpecificFirst(t *testing.T) {
	got := accessRules([]string{"203.0.113.0/24", "2001:db8::/32", "198.51.100.9"}, []string{"203.0.113.7", "203.0.113.0/24", "10.0.0.0/8", "2001:db8::1"})
	var lines []string
	for _, r := range got {
		lines = append(lines, r.verb+" "+r.net)
	}
	want := "deny 203.0.113.7|deny 2001:db8::1|allow 198.51.100.9|deny 203.0.113.0/24|allow 203.0.113.0/24|deny 10.0.0.0/8|allow 2001:db8::/32"
	if strings.Join(lines, "|") != want {
		t.Fatalf("got  %s\nwant %s", strings.Join(lines, "|"), want)
	}
}
