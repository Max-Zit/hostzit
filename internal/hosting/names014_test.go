package hosting

import "testing"

// Names of common system users cannot be taken by a new account; an
// existing account with such a name keeps working.
func TestValidNewAccount(t *testing.T) {
	for _, n := range []string{"clamav", "redis", "opendkim", "postfix", "dovecot", "mysql", "postgres", "nginx", "pdns", "emailzit", "hostzit", "git", "sudo"} {
		if ValidNewAccount(n) == nil {
			t.Errorf("%s accepted for a new account", n)
		}
	}
	for _, n := range []string{"www-data", "debian-tor", "systemd-network", "_apt"} {
		if ValidNewAccount(n) == nil || ValidAccount(n) == nil {
			t.Errorf("%s accepted", n)
		}
	}
	if err := ValidAccount("redis"); err != nil {
		t.Errorf("an existing account named redis stops working: %v", err)
	}
	if err := ValidNewAccount("shop1"); err != nil {
		t.Errorf("shop1: %v", err)
	}
}
