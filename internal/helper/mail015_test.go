package helper

import (
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func writeMailLimit(t *testing.T, root, account string, perHour int) {
	t.Helper()
	_ = os.MkdirAll(filepath.Join(root, "etc/hostzit/accounts"), 0o700)
	b := `{"name":"` + account + `","number":1,"limits":{"mail_per_hour":` + strconv.Itoa(perHour) + `}}`
	if err := os.WriteFile(filepath.Join(root, "etc/hostzit/accounts/"+account+".json"), []byte(b), 0o600); err != nil {
		t.Fatal(err)
	}
}

func rcpts(n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = "r" + strconv.Itoa(i) + "@dest.test"
	}
	return out
}

// R-S4: a spool entry written without sendmail may list more than 50
// recipients; the mailer refuses it.
func TestMailerRefusesTooManyRecipients(t *testing.T) {
	h, _, root, _ := newTest(t)
	f := newFakeMX(t)
	useFakeMX(t, f)
	writeMailLimit(t, root, "shop1", 100000)
	if r := call(t, h, "mail.account", mailAccountArgs{Account: "shop1", Mail: MailAccount{Primary: "shop.test", Domains: []string{"shop.test"}}}); !r.OK {
		t.Fatal(r.Error)
	}
	queueMail(t, root, "shop1", "a1", queued{To: rcpts(MaxRecipients + 1), At: time.Now(), Subject: "Mass"}, "From: info@shop.test\nSubject: Mass\n\nx\n")
	queueMail(t, root, "shop1", "a2", queued{To: rcpts(MaxRecipients), At: time.Now(), Subject: "Fifty"}, "From: info@shop.test\nSubject: Fifty\n\nx\n")
	m := &mailer{h: h, sent: map[string][]time.Time{}}
	m.round(t.Context())
	m.wait()
	if strings.Contains(f.all(), "r50@dest.test") {
		t.Fatal("the 51st recipient was sent to")
	}
	var refused bool
	for _, e := range mailLogOf(t, h, "shop1") {
		if e.Subject == "Mass" {
			refused = e.Status == "refused" && strings.Contains(e.Detail, "51 recipients") && len(e.To) <= 5
		}
	}
	if !refused {
		t.Fatalf("not refused: %+v", mailLogOf(t, h, "shop1"))
	}
	var q []QueueItem
	_ = json.Unmarshal(call(t, h, "mail.queue", mailQueueArgs{Account: "shop1"}).Result, &q)
	if len(q) != 0 {
		t.Fatalf("queue %+v", q)
	}
	if n := len(m.sent["shop1"]); n != MaxRecipients {
		t.Fatalf("counted %d, want %d (one per recipient)", n, MaxRecipients)
	}
}

// R-S4: the hourly limit counts recipients; a message waits until the
// hour has room for all of them, and one with more recipients than the
// whole hour allows is refused.
func TestMailerLimitCountsRecipients(t *testing.T) {
	h, _, root, _ := newTest(t)
	f := newFakeMX(t)
	useFakeMX(t, f)
	writeMailLimit(t, root, "shop1", 3)
	if r := call(t, h, "mail.account", mailAccountArgs{Account: "shop1", Mail: MailAccount{Primary: "shop.test", Domains: []string{"shop.test"}}}); !r.OK {
		t.Fatal(r.Error)
	}
	queueMail(t, root, "shop1", "a1", queued{To: []string{"a@dest.test", "b@dest.test"}, At: time.Now(), Subject: "Two"}, "From: one@shop.test\nSubject: x\n\nx\n")
	queueMail(t, root, "shop1", "a2", queued{To: []string{"c@dest.test", "d@dest.test"}, At: time.Now(), Subject: "Two more"}, "From: two@shop.test\nSubject: x\n\nx\n")
	queueMail(t, root, "shop1", "a3", queued{To: rcpts(4), At: time.Now(), Subject: "Four"}, "From: three@shop.test\nSubject: x\n\nx\n")
	m := &mailer{h: h, sent: map[string][]time.Time{}}
	m.round(t.Context())
	m.wait()
	all := f.all()
	if !strings.Contains(all, "MAIL FROM:<one@shop.test>") || strings.Contains(all, "two@shop.test") || strings.Contains(all, "three@shop.test") {
		t.Fatalf("deliveries:\n%s", all)
	}
	if n := len(m.sent["shop1"]); n != 2 {
		t.Fatalf("counted %d recipients, want 2", n)
	}
	var q []QueueItem
	_ = json.Unmarshal(call(t, h, "mail.queue", mailQueueArgs{Account: "shop1"}).Result, &q)
	if len(q) != 1 || q[0].Subject != "Two more" || q[0].Tries != 0 {
		t.Fatalf("queue %+v", q)
	}
	status := map[string]string{}
	for _, e := range mailLogOf(t, h, "shop1") {
		status[e.Subject] = e.Status
	}
	if status["Four"] != "refused" || status["Two"] != "sent" {
		t.Fatalf("log %v", status)
	}
}

// R-S5: the administrator's smarthost gets the same checked and signed
// message as the other routes; a From on another domain is refused.
func TestSmarthostPreparesTheMessage(t *testing.T) {
	for _, domain := range []string{"relay.test", ""} {
		h, _, root, _ := newTest(t)
		f := newFakeMX(t)
		_, port, _ := net.SplitHostPort(f.ln.Addr().String())
		p, _ := strconv.Atoi(port)
		if r := call(t, h, "mail.relay", relayArgs{Relay: RelayConfig{Mode: "relay", Host: "127.0.0.1", Port: p, Security: "none", Domain: domain, Helo: "host1.hostzit.test"}}); !r.OK {
			t.Fatal(r.Error)
		}
		priv, record, _ := NewDKIMKey()
		if r := call(t, h, "mail.account", mailAccountArgs{Account: "shop1", Mail: MailAccount{Primary: "shop.test", Domains: []string{"shop.test"}, DKIM: []DKIMKey{{Domain: "shop.test", Selector: DKIMSelector, Key: priv}}}}); !r.OK {
			t.Fatal(r.Error)
		}
		writeMailLimit(t, root, "shop1", 10)
		queueMail(t, root, "shop1", "b1", queued{To: []string{"ok@dest.test"}, At: time.Now(), Subject: "Contact"}, "From: visitor@gmail.test\nSubject: Contact\n\nx\n")
		queueMail(t, root, "shop1", "b2", queued{To: []string{"ok@dest.test"}, At: time.Now(), Subject: "Order"}, "From: info@shop.test\nBcc: hidden@dest.test\nSubject: Order\n\nx\n")
		m := &mailer{h: h, sent: map[string][]time.Time{}}
		m.round(t.Context())
		m.wait()
		got := f.all()
		wantFrom := "MAIL FROM:<shop1@relay.test>"
		if domain == "" {
			wantFrom = "MAIL FROM:<info@shop.test>"
		}
		if strings.Contains(got, "gmail.test") || !strings.Contains(got, wantFrom) || !strings.Contains(got, "DKIM-Signature") || strings.Contains(got, "Bcc:") {
			t.Fatalf("smarthost (domain %q) got:\n%s", domain, got)
		}
		if strings.Count(got, "X-HostZit-Account: shop1") != 1 {
			t.Fatalf("account header (domain %q):\n%s", domain, got)
		}
		verifyDKIM(t, []byte(got[strings.Index(got, "DATA\n")+5:]), record)
		status := map[string]string{}
		for _, e := range mailLogOf(t, h, "shop1") {
			status[e.Subject] = e.Status + " " + e.Via
		}
		if status["Contact"] != "refused relay" || status["Order"] != "sent relay" {
			t.Fatalf("log (domain %q): %v", domain, status)
		}
	}
}
