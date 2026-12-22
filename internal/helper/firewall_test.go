package helper

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestFirewallConfOpenByDefault(t *testing.T) {
	c := FirewallConf([]string{"198.51.100.0/24", "2001:db8::/32"}, nil, nil, nil)
	for _, want := range []string{"policy accept;", "elements = { 198.51.100.0/24 }", "elements = { 2001:db8::/32 }", "ip saddr @blocked4 drop",
		"tcp dport { 25, 465, 587 } counter reject"} {
		if !strings.Contains(c, want) {
			t.Errorf("missing %q in\n%s", want, c)
		}
	}
	if strings.Contains(c, "policy drop") || strings.Contains(c, "ct state") {
		t.Errorf("default-deny without inbound rule:\n%s", c)
	}
}

func TestFirewallConfInbound(t *testing.T) {
	c := FirewallConf(nil, &Inbound{TCP: []int{22, 53, 80, 443, 8442, 8443}, UDP: []int{53, 443}}, []int{8442, 8443}, nil)
	in := c[strings.Index(c, "chain input"):strings.Index(c, "chain output")]
	for _, want := range []string{"policy drop;", "iif lo accept", "ct state established,related accept", "meta l4proto { icmp, ipv6-icmp } accept",
		"tcp dport { 22, 53, 80, 443, 8442, 8443 } accept", "udp dport { 53, 443 } accept", "udp dport { 68, 546 } accept"} {
		if !strings.Contains(in, want) {
			t.Errorf("missing %q in\n%s", want, in)
		}
	}
	// blocked addresses are dropped before anything is accepted
	if strings.Index(in, "@blocked4 drop") > strings.Index(in, "iif lo accept") {
		t.Errorf("blocked addresses after the accept rules:\n%s", in)
	}
}

func TestFirewallOpPorts(t *testing.T) {
	h, fr, _, _ := newTest(t)
	ctx := context.Background()
	r, err := h.firewall(ctx, firewallArgs{Inbound: true, TCP: []int{8443, 8442, 443, 3000}, UDP: []int{51820}})
	if err != nil {
		t.Fatal(err)
	}
	res := r.(firewallResult)
	if got := joinPorts(res.TCP); got != "22, 53, 80, 443, 3000, 8442, 8443" {
		t.Errorf("tcp %s", got)
	}
	if got := joinPorts(res.UDP); got != "53, 443, 51820" {
		t.Errorf("udp %s", got)
	}
	if !fr.has("nft -f /etc/hostzit/firewall.nft") {
		t.Error(fr.calls)
	}
	for _, bad := range [][]int{{0}, {65536}, {-1}} {
		if _, err := h.firewall(ctx, firewallArgs{Inbound: true, TCP: bad}); err == nil {
			t.Errorf("port %v accepted", bad)
		}
	}
	// off: no port list, policy accept
	if r, err := h.firewall(ctx, firewallArgs{}); err != nil || r.(firewallResult).Inbound || len(r.(firewallResult).TCP) != 0 {
		t.Fatal(r, err)
	}
}

func TestParseSSHDPorts(t *testing.T) {
	got := parseSSHDPorts([]byte("port 2222\nport 22\nlistenaddress 0.0.0.0:2222\npermitrootlogin no\nport x\n"))
	if joinPorts(got) != "2222, 22" {
		t.Errorf("%v", got)
	}
}

// With EmailZit on the server its mail and panel ports stay open.
func TestFirewallKeepsEmailZitPorts(t *testing.T) {
	h, _, root, _ := newTest(t)
	full := filepath.Join(root, filepath.FromSlash(emailzitMarker))
	_ = os.MkdirAll(filepath.Dir(full), 0o755)
	if err := os.WriteFile(full, []byte("x"), 0o755); err != nil {
		t.Fatal(err)
	}
	r, err := h.firewall(context.Background(), firewallArgs{Inbound: true, TCP: []int{8442, 8443}})
	if err != nil {
		t.Fatal(err)
	}
	if got := joinPorts(r.(firewallResult).TCP); got != "22, 25, 53, 80, 443, 465, 587, 993, 995, 8442, 8443, 8444" {
		t.Errorf("tcp %s", got)
	}
}

// Hosting accounts cannot reach the panels through loopback (or the
// server's own address), whether the inbound firewall is on or off; the
// rule covers the whole account uid range, so new accounts need no rewrite.
func TestFirewallPanelLoopback(t *testing.T) {
	const rule = "meta skuid 1000001-1999999 oif lo tcp dport { 8442, 8443 } counter reject with tcp reset"
	for name, c := range map[string]string{
		"off":     FirewallConf(nil, nil, nil, nil),
		"inbound": FirewallConf(nil, &Inbound{TCP: []int{22}}, []int{8442, 8443}, nil),
	} {
		out := c[strings.Index(c, "chain output"):]
		if !strings.Contains(out, rule) {
			t.Errorf("%s: missing %q in\n%s", name, rule, out)
		}
		// nothing in the input chain stops local connections of the panel itself
		if strings.Contains(c[:strings.Index(c, "chain output")], "8442 } counter reject") {
			t.Errorf("%s: panel rule in the input chain\n%s", name, c)
		}
	}
	// other panel ports (Settings → Network) are what is refused
	c := FirewallConf(nil, nil, []int{9442, 9443, 8443}, nil)
	if !strings.Contains(c, "oif lo tcp dport { 9442, 9443, 8443 } counter reject") {
		t.Errorf("custom ports:\n%s", c)
	}

	h, _, root, _ := newTest(t)
	if _, err := h.firewall(context.Background(), firewallArgs{Panel: []int{9443, 9442, 9443}}); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(root, "etc", "hostzit", "firewall.nft"))
	if err != nil {
		t.Fatal(err)
	}
	// the PowerDNS API (8081) is always refused to hosting accounts as well
	if !strings.Contains(string(b), "oif lo tcp dport { 8081, 9442, 9443 } counter reject") || !strings.Contains(string(b), "policy accept;") {
		t.Errorf("written table:\n%s", b)
	}
	if _, err := h.firewall(context.Background(), firewallArgs{Panel: []int{70000}}); err == nil {
		t.Error("invalid panel port accepted")
	}
}

// A panel on one address only closes that address and port, not the port
// on every address: a panel on 10.0.0.5:443 must leave the accounts'
// loopback HTTPS to their own websites alone.
func TestFirewallPanelSpecificAddress(t *testing.T) {
	h, _, root, _ := newTest(t)
	if _, err := h.firewall(context.Background(), firewallArgs{Panel: []int{8443}, PanelAddrs: []string{"10.0.0.5:443", "[2001:db8::5]:8442", "0.0.0.0:9000"}}); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(filepath.Join(root, "etc", "hostzit", "firewall.nft"))
	c := string(b)
	for _, want := range []string{
		"meta skuid 1000001-1999999 oif lo tcp dport { 8081, 8443, 9000 } counter reject with tcp reset",
		"meta skuid 1000001-1999999 oif lo ip daddr 10.0.0.5 tcp dport 443 counter reject with tcp reset",
		"meta skuid 1000001-1999999 oif lo ip6 daddr 2001:db8::5 tcp dport 8442 counter reject with tcp reset",
	} {
		if !strings.Contains(c, want) {
			t.Errorf("missing %q in\n%s", want, c)
		}
	}
	if strings.Contains(c, "dport { 443") || strings.Contains(c, ", 443") {
		t.Errorf("port 443 closed on every address:\n%s", c)
	}
	// only panels on one address: no default ports added
	if _, err := h.firewall(context.Background(), firewallArgs{PanelAddrs: []string{"10.0.0.5:8442", "10.0.0.5:8443"}}); err != nil {
		t.Fatal(err)
	}
	b, _ = os.ReadFile(filepath.Join(root, "etc", "hostzit", "firewall.nft"))
	if strings.Contains(string(b), "8442,") || !strings.Contains(string(b), "dport { 8081 }") || !strings.Contains(string(b), "ip daddr 10.0.0.5 tcp dport 8443") {
		t.Errorf("addresses only:\n%s", b)
	}
	if _, err := h.firewall(context.Background(), firewallArgs{PanelAddrs: []string{"example.com:443"}}); err == nil {
		t.Error("a name accepted as a panel address")
	}
}
