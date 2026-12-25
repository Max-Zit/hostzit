package web

import "testing"

// D6: an IPv6 zone is refused in the panel listen address, the hosting IPv6
// setting and imported AAAA records. The first string parsed before and
// would have written an include line into the root nft file.
func TestIPv6ZoneRefused(t *testing.T) {
	bad := []string{"fe80::1%x\n}\ninclude \"/etc/shadow\"", "fe80::1%eth0"}
	for _, z := range bad {
		if _, _, err := splitListen("[" + z + "]:8443"); err == nil {
			t.Errorf("listen address with a zone accepted: %q", z)
		}
		h := defaultHosting()
		h.IPv6 = z
		if err := h.Validate(); err == nil {
			t.Errorf("hosting IPv6 with a zone accepted: %q", z)
		}
	}
	if _, _, err := splitListen("[2001:db8::1]:8443"); err != nil {
		t.Errorf("plain IPv6 listen refused: %v", err)
	}
	h := defaultHosting()
	h.IPv6 = "2001:db8::1"
	if err := h.Validate(); err != nil {
		t.Errorf("plain IPv6 refused: %v", err)
	}
	zone := "$TTL 3600\n@ IN AAAA fe80::1%eth0\nwww IN AAAA 2001:db8::2\n"
	recs := parseZone(zone, "main.test", "", "")
	if len(recs) != 1 || recs[0].Content != "2001:db8::2" {
		t.Errorf("parseZone kept a zoned AAAA: %+v", recs)
	}
}
