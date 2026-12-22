package web

import (
	"context"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/max-zit/hostzit/internal/store"
)

// The server object (F1) and the event feed (F2) of API 1.2.

func TestAPIServerObject(t *testing.T) {
	e, a, _ := apiFixture(t)
	ctx := context.Background()
	hs := e.srv.hostingSettings(ctx)
	hs.ServerName, hs.IPv6 = "host1.hostzit.test", "2001:db8::10"
	if err := e.st.SetSetting(ctx, settingHosting, hs); err != nil {
		t.Fatal(err)
	}
	tok := e.makeToken(a, "monitor", "read")
	want := `{"ipv4":"192.0.2.10","ipv6":"2001:db8::10","name":"host1.hostzit.test"}`
	_, st, _ := e.apiCall(tok, "GET", "/api/v1/server/status", nil)
	if toJSON(st["server"]) != want {
		t.Fatal("status", st["server"])
	}
	_, info, _ := e.apiCall(tok, "GET", "/api/v1/zit/info", nil)
	if toJSON(info["server"]) != want || info["api_version"] != "1.3" || !strings.Contains(info["_body"].(string), `"events"`) {
		t.Fatal("info", info["_body"])
	}
	if _, plain, _ := e.apiCall("", "GET", "/api/v1/zit/info", nil); plain["server"] != nil {
		t.Fatal("server without a token", plain["server"])
	}
	_, sites, _ := e.apiCall(tok, "GET", "/api/v1/customers/acmeco/sites", nil)
	items, _ := sites["items"].([]any)
	if len(items) == 0 {
		t.Fatal("no sites", sites["_body"])
	}
	for _, it := range items {
		if toJSON(it.(map[string]any)["server"]) != want {
			t.Fatal("site", it)
		}
	}
	// private and NAT addresses are not shown
	hs.IPv4, hs.IPv6 = "10.0.0.5", "fd00::5"
	_ = e.st.SetSetting(ctx, settingHosting, hs)
	_, st, _ = e.apiCall(tok, "GET", "/api/v1/server/status", nil)
	if toJSON(st["server"]) != `{"ipv4":null,"ipv6":null,"name":"host1.hostzit.test"}` {
		t.Fatal("private addresses shown", st["server"])
	}
	for _, v := range []string{"192.168.1.2", "172.16.0.1", "100.64.0.9", "127.0.0.1", "169.254.1.1", "0.0.0.0", "::ffff:198.51.100.1", "fe80::1", "::1"} {
		four := !strings.Contains(v, ":")
		if p := publicAddr(v, four); p != nil {
			t.Errorf("%s shown as public", v)
		}
	}
	if p := publicAddr("198.51.100.7", true); p == nil || *p != "198.51.100.7" {
		t.Error("public IPv4 left out")
	}
	if publicAddr("198.51.100.7", false) != nil || publicAddr("2001:db8::1", true) != nil {
		t.Error("address of the other family shown")
	}
}

func TestAPIEvents(t *testing.T) {
	e, a, c := apiFixture(t)
	ctx := context.Background()
	read := e.makeToken(a, "monitor", "read")
	old := e.makeToken(a, "billing", "customers:read", "usage:read")

	// scope: read only (trusted API clients and token checks as for every call)
	if st, _, _ := e.apiCall("", "GET", "/api/v1/events", nil); st != http.StatusUnauthorized {
		t.Fatalf("no token: %d", st)
	}
	if st, _, _ := e.apiCall(old, "GET", "/api/v1/events", nil); st != http.StatusForbidden {
		t.Fatalf("customers:read token: %d", st)
	}
	_, out, _ := e.apiCall(read, "GET", "/api/v1/events", nil)
	if out["_body"] == nil || toJSON(out["items"]) != `[]` || out["next_after"] != float64(0) || out["has_more"] != false {
		t.Fatal("empty feed", out["_body"])
	}

	// a certificate that fails, written where the notice is sent; the stored
	// error carries a path, the event only the class
	sites, _ := e.st.Sites(ctx, c.ID)
	x := sites[0]
	if err := e.st.SetCert(ctx, x.ID, "failed", `acme: urn:ietf:params:acme:error:unauthorized: 403 /home/acmeco/sites/acme.example.org/public/.well-known/acme-challenge/abc not found`, nil, nil); err != nil {
		t.Fatal(err)
	}
	e.srv.SetClock(func() time.Time { return time.Now().Add(48 * time.Hour) })
	e.srv.checkNotices(ctx)
	e.srv.checkNotices(ctx) // once a day per subject
	e.srv.SetClock(time.Now)
	// malware: the account and the number of files only
	e.srv.malwareEvent(ctx, c, 3)
	e.srv.serviceEvent(ctx, "nginx")
	e.srv.serviceEvent(ctx, "nginx")

	_, out, _ = e.apiCall(read, "GET", "/api/v1/events", nil)
	items, _ := out["items"].([]any)
	if len(items) != 3 {
		t.Fatal("events", out["_body"])
	}
	body := out["_body"].(string)
	if strings.Contains(body, "/home") || strings.Contains(body, "acme-challenge") || strings.Contains(body, "urn:") {
		t.Fatal("a path or raw error in the feed", body)
	}
	cert, mal, svc := items[0].(map[string]any), items[1].(map[string]any), items[2].(map[string]any)
	cu, _ := cert["customer"].(map[string]any)
	if cert["kind"] != "cert.renew_failed" || cert["domain"] != "acme.example.org" || cert["reason"] != "unauthorized" || cu["username"] != "acmeco" || cu["id"] != c.UUID {
		t.Fatal("cert event", cert)
	}
	if mal["kind"] != "malware.found" || mal["files"] != float64(3) || !strings.Contains(mal["text"].(string), "3 infected files") {
		t.Fatal("malware event", mal)
	}
	if svc["kind"] != "service.down" || svc["service"] != "nginx" || svc["customer"] != nil || svc["files"] != nil {
		t.Fatal("service event", svc)
	}
	if _, err := time.Parse(time.RFC3339, cert["time"].(string)); err != nil {
		t.Fatal("time", cert["time"])
	}

	// cursor and limit
	for i := range 4 {
		if _, err := e.st.AddEvent(ctx, store.Event{Kind: eventServiceDown, Subject: "pdns", Text: "x"}, "k"+strconv.Itoa(i), 0); err != nil {
			t.Fatal(err)
		}
	}
	var seen []float64
	after := "0"
	for range 10 {
		_, page, _ := e.apiCall(read, "GET", "/api/v1/events?limit=2&after="+after, nil)
		for _, it := range page["items"].([]any) {
			seen = append(seen, it.(map[string]any)["id"].(float64))
		}
		after = strconv.FormatInt(int64(page["next_after"].(float64)), 10)
		if page["has_more"] != true {
			break
		}
	}
	if len(seen) != 7 {
		t.Fatal("pages", seen)
	}
	for i := 1; i < len(seen); i++ {
		if seen[i] <= seen[i-1] {
			t.Fatal("not ascending", seen)
		}
	}
	_, page, _ := e.apiCall(read, "GET", "/api/v1/events?after="+after, nil)
	if toJSON(page["items"]) != `[]` || page["next_after"].(float64) != seen[6] {
		t.Fatal("after the last", page["_body"])
	}
	for _, q := range []string{"limit=0", "limit=x", "after=-1", "after=x"} {
		if st, _, _ := e.apiCall(read, "GET", "/api/v1/events?"+q, nil); st != http.StatusBadRequest {
			t.Errorf("%s: %d", q, st)
		}
	}
	if _, err := e.st.Pool().Exec(ctx, `INSERT INTO events(at, kind, text, dedup_key) SELECT now(), 'service.down', 'x', 'bulk' FROM generate_series(1, 250)`); err != nil {
		t.Fatal(err)
	}
	if _, page, _ := e.apiCall(read, "GET", "/api/v1/events?limit=1000", nil); len(page["items"].([]any)) != 200 || page["has_more"] != true {
		t.Fatal("limit not capped at 200")
	}

	// a deleted account keeps its name, its id becomes null
	if _, err := e.st.Pool().Exec(ctx, `UPDATE events SET customer_id=NULL WHERE account='acmeco'`); err != nil {
		t.Fatal(err)
	}
	_, page, _ = e.apiCall(read, "GET", "/api/v1/events?limit=1", nil)
	if cu, _ := page["items"].([]any)[0].(map[string]any)["customer"].(map[string]any); cu["username"] != "acmeco" || cu["id"] != nil {
		t.Fatal("deleted account", cu)
	}
}

func TestEventRetention(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	base := time.Now()
	e.st.SetClock(func() time.Time { return base.Add(-31 * 24 * time.Hour) })
	if _, err := e.st.AddEvent(ctx, store.Event{Kind: eventServiceDown, Subject: "ssh", Text: "old"}, "old", 0); err != nil {
		t.Fatal(err)
	}
	e.st.SetClock(func() time.Time { return base })
	if _, err := e.st.AddEvent(ctx, store.Event{Kind: eventServiceDown, Subject: "ssh", Text: "new"}, "new", 0); err != nil {
		t.Fatal(err)
	}
	if err := e.st.PruneEvents(ctx); err != nil {
		t.Fatal(err)
	}
	list, _ := e.st.Events(ctx, 0, 10)
	if len(list) != 1 || list[0].Text != "new" {
		t.Fatal("30 days", len(list))
	}
	// at most 10 000, the newest kept
	if _, err := e.st.Pool().Exec(ctx, `INSERT INTO events(at, kind, text, dedup_key) SELECT now(), 'service.down', 'n'||g, 'bulk' FROM generate_series(1, $1) g`, store.EventMax+50); err != nil {
		t.Fatal(err)
	}
	if err := e.st.PruneEvents(ctx); err != nil {
		t.Fatal(err)
	}
	var n int
	var first string
	_ = e.st.Pool().QueryRow(ctx, `SELECT count(*), (SELECT text FROM events ORDER BY id DESC LIMIT 1) FROM events`).Scan(&n, &first)
	if n != store.EventMax || first != "n"+strconv.Itoa(store.EventMax+50) {
		t.Fatal("cap", n, first)
	}
	// the same subject again within a day is not written twice
	if ok, _ := e.st.AddEvent(ctx, store.Event{Kind: eventServiceDown, Subject: "ssh", Text: "x"}, "dup", time.Hour); !ok {
		t.Fatal("first not written")
	}
	if ok, _ := e.st.AddEvent(ctx, store.Event{Kind: eventServiceDown, Subject: "ssh", Text: "x"}, "dup", time.Hour); ok {
		t.Fatal("written twice")
	}
}

func TestCertReason(t *testing.T) {
	for msg, want := range map[string]string{
		"": "unknown",
		"shop.example.org does not point to this server yet (DNS A record 192.0.2.1)": "dns",
		"acme: urn:ietf:params:acme:error:rateLimited: too many certificates":         "rate_limited",
		"acme: urn:ietf:params:acme:error:caa: CAA record forbids":                    "caa",
		"acme: urn:ietf:params:acme:error:connection: Fetching http://x/":             "connection",
		"context deadline exceeded":                                                   "timeout",
		"something /home/a/b went wrong":                                              "other",
	} {
		if got := certReason(msg); got != want {
			t.Errorf("%q: %s, want %s", msg, got, want)
		}
	}
}
