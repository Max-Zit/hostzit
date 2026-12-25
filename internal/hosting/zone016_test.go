package hosting

import "testing"

// D6: AAAA records refuse an IPv6 zone.
func TestCleanRecordRefusesIPv6Zone(t *testing.T) {
	for _, c := range []string{"fe80::1%x\n}\ninclude \"/etc/shadow\"", "fe80::1%eth0", "2001:db8::1%x"} {
		if _, err := CleanRecord(Record{Name: "@", Type: "AAAA", TTL: 3600, Content: c}, "example.com"); err == nil {
			t.Errorf("AAAA with a zone accepted: %q", c)
		}
	}
	if _, err := CleanRecord(Record{Name: "@", Type: "AAAA", TTL: 3600, Content: "2001:db8::1"}, "example.com"); err != nil {
		t.Errorf("plain AAAA refused: %v", err)
	}
}
