package web

import (
	"net/url"
	"strings"
	"testing"
)

func TestHTTP2Switch(t *testing.T) {
	e := newEnv(t)
	a := e.setupAdmin()
	form := url.Values{"mode": {"shared"}, "server_name": {"host1.hostzit.test"}, "ipv4": {"192.0.2.10"}, "nameservers": {"ns1.hostzit.test\nns2.hostzit.test"},
		"default_php": {"8.4"}, "grace_days": {"14"}, "spf": {"v=spf1 a mx ~all"}, "http2": {"on"}}
	a.ok("/settings/hosting", form)
	if e.srv.hostingSettings(t.Context()).NoHTTP2 || !strings.Contains(a.page("/settings/hosting"), `name="http2" checked`) {
		t.Fatal("HTTP/2 not on by default")
	}
	form.Del("http2")
	a.ok("/settings/hosting", form)
	if !e.srv.hostingSettings(t.Context()).NoHTTP2 || strings.Contains(a.page("/settings/hosting"), `name="http2" checked`) {
		t.Fatal("HTTP/2 not switched off")
	}
	if !strings.Contains(a.page("/audit"), "HTTP/2 on the websites: off") {
		t.Error("switch not in the audit log")
	}
}
