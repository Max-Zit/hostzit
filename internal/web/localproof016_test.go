package web

import "testing"

// D22: the local proof goes only to a link whose address is this server;
// the only link of a server with EmailZit, or one whose reported mail host
// is the server name, may be another server.
func TestLinkOnThisServer(t *testing.T) {
	hs := HostingSettings{ServerName: "host1.example.com", IPv4: "203.0.113.5", IPv6: "2001:db8::5"}
	for u, want := range map[string]bool{
		"https://127.0.0.1:8443":             true,
		"https://[::1]:8443":                 true,
		"https://localhost:8443":             true,
		"https://host1.example.com:8443":     true,
		"https://HOST1.example.com":          true,
		"https://203.0.113.5:8443":           true,
		"https://[2001:db8::5]:8443":         true,
		"https://mail.other.example:8443":    false,
		"https://198.51.100.7:8443":          false,
		"https://host1.example.com.evil.net": false,
		"not a url":                          false,
		"":                                   false,
	} {
		if got := linkOnThisServer(hs, EmailZitLink{URL: u, MailHost: "host1.example.com"}); got != want {
			t.Errorf("%q: %v, want %v", u, got, want)
		}
	}
}
