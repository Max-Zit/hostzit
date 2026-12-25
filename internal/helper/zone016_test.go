package helper

import (
	"context"
	"testing"
)

// D6: an IPv6 zone in a panel address must never reach the nft file; netip
// takes any text after the %, also line breaks and an include line.
func TestFirewallRefusesIPv6Zone(t *testing.T) {
	h, _, _, _ := newTest(t)
	for _, a := range []string{"[fe80::1%x\n}\ninclude \"/etc/shadow\"]:8443", "[fe80::1%eth0]:8443"} {
		if _, err := h.firewall(context.Background(), firewallArgs{PanelAddrs: []string{a}}); err == nil {
			t.Errorf("panel address with a zone accepted: %q", a)
		}
	}
}
