package helper

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/max-zit/hostzit/internal/hosting"
)

// One From header with one address; anything else is not sent.
func TestPrepareOneFrom(t *testing.T) {
	ma := MailAccount{Primary: "shop.test", Domains: []string{"shop.test"}}
	q := queued{To: []string{"a@dest.test"}}
	cases := map[string]string{
		"From: a@shop.test\r\nFrom: b@shop.test\r\nSubject: x\r\n\r\nx\r\n": "more than one From header",
		"From: a@shop.test\r\nfrom: boss@bank.test\r\n\r\nx\r\n":            "more than one From header",
		"From: a@shop.test, boss@bank.test\r\nSubject: x\r\n\r\nx\r\n":      "more than one address",
	}
	for msg, want := range cases {
		if p := prepare("shop1", ma, q, []byte(msg), false, time.Now()); !strings.Contains(p.Refusal, want) {
			t.Errorf("%q: refusal %q, want %q", msg, p.Refusal, want)
		}
	}
	if p := prepare("shop1", ma, q, []byte("From: Shop <a@shop.test>\r\n\r\nx\r\n"), false, time.Now()); p.Refusal != "" || p.Header != "a@shop.test" {
		t.Fatalf("one From: %+v", p)
	}
}

// Direct delivery goes only to public addresses.
func TestPublicMailTargets(t *testing.T) {
	for ip, want := range map[string]bool{
		"8.8.8.8": true, "2a00:1450:4001:80b::201b": true, "192.0.2.10": true,
		"127.0.0.1": false, "10.1.2.3": false, "172.16.0.1": false, "192.168.1.1": false, "169.254.169.254": false,
		"100.64.0.1": false, "100.127.255.254": false, "0.0.0.0": false, "0.1.2.3": false, "::": false, "::1": false,
		"fd00::1": false, "fe80::1": false, "::ffff:127.0.0.1": false, "::ffff:10.0.0.1": false, "224.0.0.1": false, "255.255.255.255": false,
	} {
		if got := publicIP(net.ParseIP(ip)); got != want {
			t.Errorf("publicIP(%s) = %v", ip, got)
		}
	}
	for host, want := range map[string]bool{
		"localhost": true, "LOCALHOST.": true, "mx.localhost": true, "printer.local": true, "db.internal": true, "intranet": true,
		"127.0.0.1": true, "10.0.0.5": true, "mx.example.com": false, "8.8.8.8": false,
	} {
		if got := localName(host); got != want {
			t.Errorf("localName(%s) = %v", host, got)
		}
	}
	// the real dialer refuses such names before any lookup
	if _, err := directDialer(context.Background(), "localhost"); err == nil {
		t.Fatal("dialed localhost")
	}
	// a recipient on such a domain is refused at once (not retried for 48 h)
	res := deliverDirect(context.Background(), "host1.test", "a@shop.test", []string{"root@localhost", "x@printer.local"}, []byte("x"))
	if len(res.Bounced) != 2 || len(res.Sent) != 0 {
		t.Fatalf("local recipients: %+v", res)
	}
}

// An account whose receivers never answer does not hold up the others;
// its message gives up after the message time and waits for a later try.
func TestMailerAccountsInParallel(t *testing.T) {
	h, _, root, _ := newTest(t)
	f := newFakeMX(t)
	oldMX, oldDial, oldTime := directMX, directDialer, mailMessageTime
	t.Cleanup(func() { directMX, directDialer, mailMessageTime = oldMX, oldDial, oldTime })
	mailMessageTime = 2 * time.Second
	directMX = func(_ context.Context, domain string) ([]string, error, error) {
		return []string{"mx." + domain}, nil, nil
	}
	directDialer = func(ctx context.Context, host string) (net.Conn, error) {
		if host == "mx.blackhole.test" {
			<-ctx.Done() // a server that never answers
			return nil, ctx.Err()
		}
		var d net.Dialer
		return d.DialContext(ctx, "tcp", f.ln.Addr().String())
	}
	_ = os.MkdirAll(filepath.Join(root, "etc/hostzit/accounts"), 0o700)
	for _, acc := range []string{"slow1", "fast1"} {
		_ = os.WriteFile(filepath.Join(root, "etc/hostzit/accounts/"+acc+".json"), []byte(`{"name":"`+acc+`","number":1,"limits":{"mail_per_hour":10}}`), 0o600)
		d := acc + ".test"
		if r := call(t, h, "mail.account", mailAccountArgs{Account: acc, Mail: MailAccount{Primary: d, Domains: []string{d}}}); !r.OK {
			t.Fatal(r.Error)
		}
	}
	queueMail(t, root, "slow1", "s1", queued{To: []string{"a@blackhole.test"}, At: time.Now(), Subject: "Slow"}, "From: info@slow1.test\nSubject: x\n\nx\n")
	queueMail(t, root, "fast1", "f1", queued{To: []string{"ok@dest.test"}, At: time.Now(), Subject: "Fast"}, "From: info@fast1.test\nSubject: x\n\nx\n")
	m := &mailer{h: h, sent: map[string][]time.Time{}}
	start := time.Now()
	m.round(t.Context())
	// the fast account is delivered while the slow one still waits
	for !strings.Contains(f.all(), "MAIL FROM:<info@fast1.test>") {
		if time.Since(start) > 1500*time.Millisecond {
			t.Fatalf("the fast account waited for the slow one:\n%s", f.all())
		}
		time.Sleep(20 * time.Millisecond)
	}
	m.wait()
	if d := time.Since(start); d > 10*time.Second {
		t.Fatalf("the slow message took %s", d)
	}
	var q []QueueItem
	_ = json.Unmarshal(call(t, h, "mail.queue", mailQueueArgs{Account: "slow1"}).Result, &q)
	if len(q) != 1 || q[0].Tries != 1 {
		t.Fatalf("slow queue %+v", q)
	}
}

// Every try counts against the hourly limit, also a deferred one.
func TestMailerCountsTries(t *testing.T) {
	h, _, root, _ := newTest(t)
	f := newFakeMX(t)
	useFakeMX(t, f) // nowhere.test: a DNS timeout (deferred)
	_ = os.MkdirAll(filepath.Join(root, "etc/hostzit/accounts"), 0o700)
	_ = os.WriteFile(filepath.Join(root, "etc/hostzit/accounts/shop1.json"), []byte(`{"name":"shop1","number":1,"limits":{"mail_per_hour":1}}`), 0o600)
	if r := call(t, h, "mail.account", mailAccountArgs{Account: "shop1", Mail: MailAccount{Primary: "shop.test", Domains: []string{"shop.test"}}}); !r.OK {
		t.Fatal(r.Error)
	}
	queueMail(t, root, "shop1", "a1", queued{To: []string{"x@nowhere.test"}, At: time.Now(), Subject: "One"}, "From: info@shop.test\nSubject: x\n\nx\n")
	queueMail(t, root, "shop1", "a2", queued{To: []string{"ok@dest.test"}, At: time.Now(), Subject: "Two"}, "From: info@shop.test\nSubject: x\n\nx\n")
	m := &mailer{h: h, sent: map[string][]time.Time{}}
	m.round(t.Context())
	m.wait()
	if strings.Contains(f.all(), "MAIL FROM") {
		t.Fatalf("a second message went out after a deferred try used the hour:\n%s", f.all())
	}
	var q []QueueItem
	_ = json.Unmarshal(call(t, h, "mail.queue", mailQueueArgs{Account: "shop1"}).Result, &q)
	if len(q) != 2 {
		t.Fatalf("queue %+v", q)
	}
}

// A try in which no server was asked (its time ran out first) is no try:
// neither the hourly limit nor the message's tries count it.
func TestMailerNotTriedIsNoTry(t *testing.T) {
	h, _, root, _ := newTest(t)
	f := newFakeMX(t)
	useFakeMX(t, f)
	if r := call(t, h, "mail.account", mailAccountArgs{Account: "shop1", Mail: MailAccount{Primary: "shop.test", Domains: []string{"shop.test"}}}); !r.OK {
		t.Fatal(r.Error)
	}
	queueMail(t, root, "shop1", "a1", queued{To: []string{"ok@dest.test"}, At: time.Now(), Subject: "One"}, "From: info@shop.test\nSubject: x\n\nx\n")
	m := &mailer{h: h, sent: map[string][]time.Time{}}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	m.deliver(ctx, RelayConfig{Mode: "direct"}, "shop1", SpoolRoot+"/shop1", "a1")
	if len(m.sent["shop1"]) != 0 || strings.Contains(f.all(), "MAIL FROM") {
		t.Fatalf("counted: %v\n%s", m.sent, f.all())
	}
	var q []QueueItem
	_ = json.Unmarshal(call(t, h, "mail.queue", mailQueueArgs{Account: "shop1"}).Result, &q)
	if len(q) != 1 || q[0].Tries != 0 {
		t.Fatalf("queue %+v", q)
	}
}

// New messages go before retries: a retry that comes first by name does
// not take the hour's last place from a message never tried.
func TestMailerNewBeforeRetries(t *testing.T) {
	h, _, root, _ := newTest(t)
	f := newFakeMX(t)
	useFakeMX(t, f)
	_ = os.MkdirAll(filepath.Join(root, "etc/hostzit/accounts"), 0o700)
	_ = os.WriteFile(filepath.Join(root, "etc/hostzit/accounts/shop1.json"), []byte(`{"name":"shop1","number":1,"limits":{"mail_per_hour":1}}`), 0o600)
	if r := call(t, h, "mail.account", mailAccountArgs{Account: "shop1", Mail: MailAccount{Primary: "shop.test", Domains: []string{"shop.test"}}}); !r.OK {
		t.Fatal(r.Error)
	}
	queueMail(t, root, "shop1", "a0", queued{To: []string{"ok@dest.test"}, At: time.Now().Add(-time.Hour), Tries: 2, NextTry: time.Now().Add(-time.Minute), Subject: "Retry"},
		"From: retry@shop.test\nSubject: x\n\nx\n")
	queueMail(t, root, "shop1", "b1", queued{To: []string{"ok@dest.test"}, At: time.Now(), Subject: "New"}, "From: new@shop.test\nSubject: x\n\nx\n")
	m := &mailer{h: h, sent: map[string][]time.Time{}}
	m.round(t.Context())
	m.wait()
	if all := f.all(); !strings.Contains(all, "MAIL FROM:<new@shop.test>") || strings.Contains(all, "MAIL FROM:<retry@shop.test>") {
		t.Fatalf("order:\n%s", all)
	}
}

// One archive per account at a time; another account is not held up.
func TestBackupLockPerAccount(t *testing.T) {
	unlock, err := lockBackup(context.Background(), "shop1")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if _, err := lockBackup(ctx, "shop1"); err == nil {
		t.Fatal("a second archive of the same account was allowed")
	}
	// without a deadline it is refused after a short wait, not after the
	// op's 30 minutes
	defer func(w time.Duration) { backupLockWait = w }(backupLockWait)
	backupLockWait = 30 * time.Millisecond
	began := time.Now()
	if _, err := lockBackup(context.Background(), "shop1"); err == nil || !strings.Contains(err.Error(), "still being made") || time.Since(began) > 5*time.Second {
		t.Fatalf("second archive: %v after %s", err, time.Since(began))
	}
	other, err := lockBackup(context.Background(), "shop2")
	if err != nil {
		t.Fatal(err)
	}
	other()
	unlock()
	again, err := lockBackup(context.Background(), "shop1")
	if err != nil {
		t.Fatal(err)
	}
	again()
}

// failChain makes the write of a certificate chain fail.
type failChain struct{ System }

func (f failChain) WriteFile(path string, data []byte, mode os.FileMode, uid, gid int) error {
	if strings.HasSuffix(path, "/fullchain.pem") {
		return errors.New("disk full")
	}
	return f.System.WriteFile(path, data, mode, uid, gid)
}

func testPair(t *testing.T) (chain, key string) {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "shop.test"}, DNSNames: []string{"shop.test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	kb, _ := x509.MarshalPKCS8PrivateKey(k)
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kb}))
}

// A chain that cannot be written puts the old key back: key and chain
// always belong together.
func TestCertInstallKeepsPair(t *testing.T) {
	h, _, root, _ := newTest(t)
	chain1, key1 := testPair(t)
	if r := call(t, h, "cert.install", certArgs{Account: "shop", ID: 7, FullChain: chain1, Key: key1}); !r.OK {
		t.Fatal(r.Error)
	}
	dir := filepath.Join(root, filepath.FromSlash(hosting.CertDir), "7")
	h.Sys = failChain{h.Sys}
	chain2, key2 := testPair(t)
	if r := call(t, h, "cert.install", certArgs{Account: "shop", ID: 7, FullChain: chain2, Key: key2}); r.OK {
		t.Fatal("the failed chain was reported as installed")
	}
	k, _ := os.ReadFile(filepath.Join(dir, "privkey.pem"))
	c, _ := os.ReadFile(filepath.Join(dir, "fullchain.pem"))
	if string(k) != key1 || string(c) != chain1 {
		t.Fatal("the key and the chain no longer belong together")
	}
	// no pair before: the new key goes again
	if r := call(t, h, "cert.install", certArgs{Account: "shop", ID: 8, FullChain: chain2, Key: key2}); r.OK {
		t.Fatal("installed without a chain")
	}
	if _, err := os.Stat(filepath.Join(root, filepath.FromSlash(hosting.CertDir), "8", "privkey.pem")); !os.IsNotExist(err) {
		t.Fatal("a key without its chain was left")
	}
}

// The PowerDNS API, EmailZit's panel and its local services (Rspamd,
// Valkey, the policy guard) are closed to hosting accounts too.
func TestFirewallLocalServices(t *testing.T) {
	h, _, root, _ := newTest(t)
	h.PDNS.URL = "http://127.0.0.1:8085/api/v1/servers/localhost"
	_ = os.MkdirAll(filepath.Join(root, "usr/sbin"), 0o755)
	_ = os.WriteFile(filepath.Join(root, "usr/sbin/emailzit-sendmail"), []byte("x"), 0o755)
	if _, err := h.firewall(context.Background(), firewallArgs{}); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(filepath.Join(root, "etc", "hostzit", "firewall.nft"))
	if !strings.Contains(string(b), "oif lo tcp dport { 6379, 8085, 8442, 8443, 8444, 10032, 11332, 11333, 11334 } counter reject") {
		t.Fatalf("table:\n%s", b)
	}
	for raw, want := range map[string]int{"": 8081, "http://127.0.0.1:8081/api": 8081, "http://[::1]:9000/x": 9000, "http://localhost:8099/": 8099,
		"http://192.0.2.1:9000/": 8081, "http://127.0.0.1/": 8081} {
		if got := pdnsAPIPort(raw); got != want {
			t.Errorf("pdnsAPIPort(%q) = %d", raw, got)
		}
	}
}

// A copy that was killed half way leaves side folders; the next copy of
// the account removes them (an old folder without its live one comes back).
func TestSiteCopyCleansLeftovers(t *testing.T) {
	h, fr := copyTest(t)
	if fr.out == nil {
		fr.out = map[string]string{}
	}
	fr.out["/usr/bin/find /home/shop/sites"] = "/home/shop/sites/shop.test/public.hz-new-0123456789ab\x00" +
		"/home/shop/sites/blog.test/public.hz-old-0123456789ab\x00" +
		"/home/shop/sites/shop.test/public.hz-old-0123456789ab\x00" +
		"/home/shop/sites/x.test/notours.hz-new-zz\x00/etc/passwd.hz-new-0123456789ab\x00"
	if r := call(t, h, "site.copy", copyReq); !r.OK {
		t.Fatal(r.Error)
	}
	for _, want := range []string{
		"/usr/bin/rm -rf -- /home/shop/sites/shop.test/public.hz-new-0123456789ab",
		"/usr/bin/mv -T -- /home/shop/sites/blog.test/public.hz-old-0123456789ab /home/shop/sites/blog.test/public",
		"/usr/bin/rm -rf -- /home/shop/sites/shop.test/public.hz-old-0123456789ab",
	} {
		if !fr.has(want) {
			t.Errorf("missing %q:\n%s", want, strings.Join(fr.calls, "\n"))
		}
	}
	if fr.has("notours") || fr.has("/etc/passwd") {
		t.Errorf("touched a folder that is not a copy's:\n%s", strings.Join(fr.calls, "\n"))
	}
	// the cleaning comes before the new copy
	if fr.index("public.hz-new-0123456789ab") > fr.index("/usr/bin/cp -a -- /home/shop/sites/staging.shop.test/public") {
		t.Error("cleaned after the copy")
	}
}
