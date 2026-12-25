package helper

import (
	"strings"
	"testing"
)

// D27: hosting accounts cannot reach PostgreSQL over loopback, firewall on
// or off and whatever the panel ports; MariaDB (3306) stays reachable.
func TestFirewallPostgresLoopback(t *testing.T) {
	const rule = "meta skuid 1000001-1999999 oif lo tcp dport { 5432 } counter reject with tcp reset"
	for name, c := range map[string]string{
		"off":        FirewallConf(nil, nil, nil, nil),
		"inbound":    FirewallConf(nil, &Inbound{TCP: []int{22}}, []int{8442, 8443}, nil),
		"panel addr": FirewallConf(nil, nil, nil, []string{"10.0.0.5:443"}),
	} {
		out := c[strings.Index(c, "chain output"):]
		if !strings.Contains(out, rule) {
			t.Errorf("%s: missing %q in\n%s", name, rule, out)
		}
		if strings.Contains(c, "3306") {
			t.Errorf("%s: MariaDB refused\n%s", name, c)
		}
	}
}
