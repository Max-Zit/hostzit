package helper

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/mail"
	"net/smtp"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/max-zit/hostzit/internal/hosting"
	"github.com/max-zit/hostzit/internal/tlsutil"
)

// Mail from websites. Account processes cannot reach SMTP ports (the
// firewall rejects 25/465/587 for hosting uids), so PHP's mail() goes to
// "hostzit-helper sendmail": it runs as the account inside its cage and
// puts the message into the account's spool (/.spool in the cage). The
// helper picks the spool up, keeps the hourly limit of the account's
// package and sends the messages: itself (maildirect.go), through
// EmailZit's relay login of the link, or through the administrator's relay.

// SpoolRoot holds one folder per account.
const SpoolRoot = "/var/spool/hostzit"

// MaxMessage is the largest message a website may send.
const MaxMessage = 10 << 20

// MaxRecipients is the most recipients one message may have. sendmail
// refuses more, and the mailer refuses a spool entry with more (the
// account can write its spool directly, without sendmail).
const MaxRecipients = 50

// maxEnvelope is the largest envelope (.json) the helper reads from a
// spool; sendmail writes a few hundred bytes.
const maxEnvelope = 1 << 20

// queued is the envelope stored next to a message.
type queued struct {
	Account string    `json:"account,omitempty"`
	Args    []string  `json:"args"`
	From    string    `json:"from,omitempty"` // -f
	To      []string  `json:"to"`
	At      time.Time `json:"at"`
	Tries   int       `json:"tries,omitempty"`
	LastErr string    `json:"last_error,omitempty"`
	NextTry time.Time `json:"next_try,omitempty"`
	Subject string    `json:"subject,omitempty"`
}

// RunSendmail is the sendmail replacement (inside the cage, as the account).
func RunSendmail(spool string, args []string, in io.Reader) error {
	q := queued{Args: args, At: time.Now().UTC()}
	readTo := false
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "-t":
			readTo = true
		case a == "-f" && i+1 < len(args):
			q.From = args[i+1]
			i++
		case strings.HasPrefix(a, "-f") && len(a) > 2:
			q.From = a[2:]
		case a == "-i" || a == "-oi" || strings.HasPrefix(a, "-o") || a == "--":
		case strings.HasPrefix(a, "-"):
		default:
			q.To = append(q.To, a)
		}
	}
	msg, err := io.ReadAll(io.LimitReader(in, MaxMessage+1))
	if err != nil {
		return err
	}
	if len(msg) > MaxMessage {
		return errors.New("sendmail: the message is larger than 10 MB")
	}
	m, err := mail.ReadMessage(bytes.NewReader(msg))
	if err != nil {
		return fmt.Errorf("sendmail: the message has no valid headers: %w", err)
	}
	if readTo {
		for _, h := range []string{"To", "Cc", "Bcc"} {
			if l, err := m.Header.AddressList(h); err == nil {
				for _, a := range l {
					q.To = append(q.To, a.Address)
				}
			}
		}
	}
	q.Subject = m.Header.Get("Subject")
	if len(q.To) == 0 {
		return errors.New("sendmail: no recipients")
	}
	if len(q.To) > MaxRecipients {
		return fmt.Errorf("sendmail: at most %d recipients per message", MaxRecipients)
	}
	var rb [6]byte
	_, _ = rand.Read(rb[:])
	id := strconv.FormatInt(time.Now().UnixNano(), 36) + "-" + hex.EncodeToString(rb[:])
	tmp := filepath.Join(spool, "."+id)
	if err := os.WriteFile(tmp+".eml", msg, 0o600); err != nil {
		return fmt.Errorf("sendmail: %w", err)
	}
	if err := os.Rename(tmp+".eml", filepath.Join(spool, id+".eml")); err != nil {
		return err
	}
	env, _ := json.Marshal(q)
	if err := os.WriteFile(tmp+".json", env, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp+".json", filepath.Join(spool, id+".json"))
}

// RelayConfig is where mail from websites goes.
type RelayConfig struct {
	Host     string `json:"host"`
	Port     int    `json:"port"`
	Security string `json:"security"` // starttls, tls, none
	User     string `json:"user"`
	Password string `json:"password"`
	Domain   string `json:"domain"` // envelope senders: <account>@<domain>
	// Pin is the SHA-256 of the public key of EmailZit's certificate (from
	// the pairing code): besides a chain the system trusts, the relay may
	// show that key (EmailZit's own self-signed certificate).
	Pin string `json:"pin,omitempty"`
	// Mode: direct (HostZit delivers), emailzit (EmailZit's relay login of
	// the link) or relay (the administrator's SMTP server); "" = relay
	// with a host, else direct.
	Mode string `json:"mode,omitempty"`
	// Helo is the server name the mailer introduces itself with.
	Helo string `json:"helo,omitempty"`
	// ID names an EmailZit link (its relay login); "" for the others.
	ID string `json:"id,omitempty"`
	// Relays are the relay logins of the linked EmailZit servers by link
	// id: an account whose mail is on one of them sends through it (its
	// MailAccount.Relay), the others take the route above.
	Relays map[string]RelayConfig `json:"relays,omitempty"`
}

const relayFile = "/etc/hostzit/mail-relay.json"
const accountsDir = "/etc/hostzit/accounts" // <account>.json: limits the mailer needs

type relayArgs struct {
	Relay RelayConfig `json:"relay"`
}

func (h *Helper) mailRelay(_ context.Context, a relayArgs) (any, error) {
	r := a.Relay
	if r.Host != "" && (strings.ContainsAny(r.Host, " /\\@\r\n") || r.Port < 1 || r.Port > 65535) {
		return nil, userErr("invalid relay server")
	}
	if r.Domain != "" && !hosting.ValidDomain(r.Domain) {
		return nil, userErr("invalid sender domain")
	}
	if r.Mode != "" && r.Mode != "direct" && r.Mode != "relay" && r.Mode != "emailzit" {
		return nil, userErr("invalid mail mode")
	}
	if r.Helo != "" && !hosting.ValidDomain(r.Helo) {
		return nil, userErr("invalid server name")
	}
	if len(r.Relays) > 100 {
		return nil, userErr("too many relays")
	}
	for id, x := range r.Relays {
		if !selectorRE(id) || x.Host == "" || strings.ContainsAny(x.Host, " /\\@\r\n") || x.Port < 1 || x.Port > 65535 || len(x.Relays) > 0 {
			return nil, userErr("invalid relay of a link")
		}
	}
	b, _ := json.Marshal(r) // #nosec G117 -- the relay password goes into a root-only file (0600) of the helper
	return nil, h.Sys.WriteFile(relayFile, b, 0o600, 0, 0)
}

type mailQueueArgs struct {
	Account string `json:"account"`
}

// QueueItem is a waiting message.
type QueueItem struct {
	ID      string    `json:"id"`
	To      []string  `json:"to"`
	Subject string    `json:"subject"`
	At      time.Time `json:"at"`
	Tries   int       `json:"tries"`
	LastErr string    `json:"last_error"`
}

func (h *Helper) mailQueue(_ context.Context, a mailQueueArgs) (any, error) {
	if err := hosting.ValidAccount(a.Account); err != nil {
		return nil, userErr(err.Error())
	}
	dir := SpoolRoot + "/" + a.Account
	ents, _ := h.Sys.ReadDir(dir)
	out := []QueueItem{}
	for _, e := range ents {
		n := e.Name()
		if !strings.HasSuffix(n, ".json") || strings.HasPrefix(n, ".") {
			continue
		}
		b, err := h.Sys.ReadAccountFile(dir+"/"+n, maxEnvelope)
		if err != nil {
			continue
		}
		var q queued
		if json.Unmarshal(b, &q) == nil {
			out = append(out, QueueItem{ID: strings.TrimSuffix(n, ".json"), To: q.To, Subject: q.Subject, At: q.At, Tries: q.Tries, LastErr: q.LastErr})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].At.Before(out[j].At) })
	return out, nil
}

// mailer delivers the spools (started by the helper's serve mode).
//
// Each account's queue is worked by its own goroutine, at most one per
// account and at most mailWorkers at once, so one account whose messages
// go to slow or black-hole servers never holds up the others. A message
// gets mailMessageTime per try; what is not delivered by then waits for
// its next try.
type mailer struct {
	h    *Helper
	mu   sync.Mutex
	sent map[string][]time.Time // account → delivery attempts in the last hour
	busy map[string]bool        // accounts whose queue is being worked
	wg   sync.WaitGroup
	// next: where the next round starts in the account list, so a full
	// pool does not always serve the same accounts first
	next int
}

const (
	// mailWorkers is how many accounts' queues are worked at once.
	mailWorkers = 4
	// mailSessionTime is the most one SMTP session with one server may take.
	mailSessionTime = 3 * time.Minute
	// mailTurnTime: a worker stops taking new messages of its account after
	// this long, so the pool turns to the other accounts; the rest of the
	// queue goes on in a later round.
	mailTurnTime = 15 * time.Minute
)

// mailMessageTime is the most one try of one message may take, all
// recipients' servers together (a variable for the tests).
var mailMessageTime = 10 * time.Minute

// RunMailer delivers queued mail until ctx ends.
func (h *Helper) RunMailer(ctx context.Context) {
	m := &mailer{h: h, sent: map[string][]time.Time{}}
	t := time.NewTicker(15 * time.Second)
	defer t.Stop()
	defer m.wait()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			m.round(ctx)
		}
	}
}

func (m *mailer) limit(account string) int {
	b, err := m.h.Sys.ReadFile(accountsDir + "/" + account + ".json")
	if err != nil {
		return 0
	}
	var a hosting.Account
	if json.Unmarshal(b, &a) != nil || a.Suspended {
		return 0
	}
	return a.Limits.MailPerHour
}

// mode is how website mail leaves: "direct" (HostZit delivers it itself),
// "emailzit" (EmailZit's relay login of the link) or "relay" (the SMTP
// server the administrator set).
func (r RelayConfig) mode() string {
	switch {
	case r.Mode == "emailzit" || r.Mode == "relay" || r.Mode == "direct":
		return r.Mode
	case r.Host != "":
		return "relay"
	}
	return "direct"
}

// round starts a worker for every account with queued mail that has none
// yet, as long as the pool has room; it does not wait for them.
func (m *mailer) round(ctx context.Context) {
	b, err := m.h.Sys.ReadFile(relayFile)
	var relay RelayConfig
	if err == nil {
		_ = json.Unmarshal(b, &relay)
	}
	if relay.mode() != "direct" && relay.Host == "" {
		relay = RelayConfig{Mode: "direct", Helo: relay.Helo}
	}
	accounts, _ := m.h.Sys.ReadDir(SpoolRoot)
	m.mu.Lock()
	if m.busy == nil {
		m.busy = map[string]bool{}
	}
	if m.sent == nil {
		m.sent = map[string][]time.Time{}
	}
	start := 0
	if len(accounts) > 0 {
		start = m.next % len(accounts)
		m.next = start + 1
	}
	m.mu.Unlock()
	for i := range accounts {
		if ctx.Err() != nil {
			return
		}
		name := accounts[(start+i)%len(accounts)].Name()
		if hosting.ValidAccount(name) != nil {
			continue
		}
		dir := SpoolRoot + "/" + name
		ents, _ := m.h.Sys.ReadDir(dir)
		var ids []string
		for _, e := range ents {
			if n := e.Name(); strings.HasSuffix(n, ".json") && !strings.HasPrefix(n, ".") {
				ids = append(ids, strings.TrimSuffix(n, ".json"))
			}
		}
		if len(ids) == 0 {
			continue
		}
		sort.Strings(ids)
		m.mu.Lock()
		running := 0
		for _, b := range m.busy {
			if b {
				running++
			}
		}
		if m.busy[name] || running >= mailWorkers {
			m.mu.Unlock()
			continue // one worker per account; a full pool: the next round
		}
		m.busy[name] = true
		m.wg.Add(1)
		m.mu.Unlock()
		go func() {
			defer func() {
				m.mu.Lock()
				delete(m.busy, name)
				m.mu.Unlock()
				m.wg.Done()
			}()
			m.work(ctx, relay, name, dir, ids)
		}()
	}
}

// wait waits for the workers a round started.
func (m *mailer) wait() { m.wg.Wait() }

// work delivers the queued messages of one account while the account is
// under its hourly limit: first the messages that were never tried, in
// order, then the retries, so new mail does not wait behind retries to
// slow or unreachable servers. The limit counts recipients, not messages
// (since 0.15: one message to 50 addresses is 50): every recipient of
// every try counts (also one that was deferred or refused by the
// receiver), so a website can neither hide a mass mailing in a few
// messages nor make the server try black-hole servers over and over. A
// message with more recipients than the hour still allows waits.
func (m *mailer) work(ctx context.Context, relay RelayConfig, name, dir string, ids []string) {
	began := time.Now()
	limit := m.limit(name)
	for _, pass := range []int{passNew, passRetry} {
		for _, id := range ids {
			if ctx.Err() != nil {
				return
			}
			if time.Since(began) > mailTurnTime {
				return
			}
			now := time.Now()
			m.mu.Lock()
			recent := m.sent[name][:0]
			for _, t := range m.sent[name] {
				if now.Sub(t) < time.Hour {
					recent = append(recent, t)
				}
			}
			m.sent[name] = recent
			room := limit - len(recent)
			m.mu.Unlock()
			if room <= 0 {
				return // the rest waits until the hour allows more
			}
			mctx, cancel := context.WithTimeout(ctx, mailMessageTime)
			m.deliverPass(mctx, relay, name, dir, id, pass, mailBudget{room: room, limit: limit})
			cancel()
		}
	}
}

// the passes of work: messages never tried, retries, or any (tests)
const (
	passAny = iota
	passNew
	passRetry
)

// mailBudget is what the hourly limit of the account still allows:
// room recipients now, limit in a whole hour (limit 0 = no limit, tests).
type mailBudget struct{ room, limit int }

func (m *mailer) deliver(ctx context.Context, relay RelayConfig, account, dir, id string) {
	m.deliverPass(ctx, relay, account, dir, id, passAny, mailBudget{})
}

func (m *mailer) deliverPass(ctx context.Context, relay RelayConfig, account, dir, id string, pass int, budget mailBudget) {
	envFile, emlFile := dir+"/"+id+".json", dir+"/"+id+".eml"
	b, err := m.h.Sys.ReadAccountFile(envFile, maxEnvelope)
	if err != nil {
		switch {
		case errors.Is(err, ErrRefusedFile):
			// a link, a FIFO, a file of someone else: never sent, removed
			// (Remove takes the link itself, not what it points to)
			m.h.logf("mail from %s refused: %v", account, err)
			_ = m.h.Sys.Remove(envFile)
			_ = m.h.Sys.Remove(emlFile)
		case !errors.Is(err, os.ErrNotExist):
			// EMFILE, EIO …: the mail waits for the next round
			m.h.logf("mail from %s waits: %v", account, err)
		}
		return
	}
	var q queued
	if json.Unmarshal(b, &q) != nil {
		_ = m.h.Sys.Remove(envFile)
		return
	}
	refuse := func(why string) {
		shown := q.To[:min(len(q.To), 5)] // not thousands of addresses in the log
		_ = m.h.Sys.Remove(envFile)
		_ = m.h.Sys.Remove(emlFile)
		m.h.recordMail(account, MailLogEntry{At: time.Now().UTC(), ID: id, To: shown, Subject: q.Subject, Status: "refused", Detail: why})
		m.h.logf("mail from %s refused: %s", account, why)
	}
	// the account writes its spool itself: an entry need not come from
	// sendmail, which refuses more recipients
	if len(q.To) > MaxRecipients {
		refuse(fmt.Sprintf("the message has %d recipients, at most %d are allowed", len(q.To), MaxRecipients))
		return
	}
	if !q.NextTry.IsZero() && time.Now().Before(q.NextTry) {
		return
	}
	if (pass == passNew && q.Tries > 0) || (pass == passRetry && q.Tries == 0) {
		return // the other pass of work
	}
	if budget.limit > 0 && len(q.To) > budget.room {
		if len(q.To) > budget.limit {
			refuse(fmt.Sprintf("the message has %d recipients, more than the account may send in an hour (%d)", len(q.To), budget.limit))
		}
		return // waits until the hour has room for all its recipients
	}
	msg, err := m.h.Sys.ReadAccountFile(emlFile, MaxMessage)
	if err != nil {
		switch {
		case errors.Is(err, ErrRefusedFile):
			m.h.logf("mail from %s refused: %v", account, err)
			_ = m.h.Sys.Remove(emlFile)
			_ = m.h.Sys.Remove(envFile)
		case errors.Is(err, os.ErrNotExist):
			_ = m.h.Sys.Remove(envFile)
		default:
			m.h.logf("mail from %s waits: %v", account, err)
		}
		return
	}
	// the route: the relay of the account's EmailZit, else the server's own
	ma, known := m.account(account)
	if known && ma.Relay != "" {
		r, ok := relay.Relays[ma.Relay]
		if !ok {
			// the relay of the account's EmailZit is not there (its login
			// could not be read): wait rather than send another way
			if time.Since(q.At) < 48*time.Hour {
				q.NextTry = time.Now().Add(5 * time.Minute)
				q.LastErr = "waiting for the relay of the account's EmailZit"
				nb, _ := json.Marshal(q)
				m.h.rewriteEnvelope(dir, envFile, nb)
				m.h.logf("mail from %s waits: no relay for EmailZit link %s", account, ma.Relay)
				return
			}
		} else {
			r.Mode, r.ID, r.Helo = "emailzit", ma.Relay, relay.Helo
			relay = r
		}
	}
	mode := relay.mode()
	entry := MailLogEntry{At: time.Now().UTC(), ID: id, To: q.To, Subject: q.Subject, Via: mode}
	done := func(e MailLogEntry) {
		_ = m.h.Sys.Remove(envFile)
		_ = m.h.Sys.Remove(emlFile)
		m.h.recordMail(account, e)
	}
	// every recipient counts against the hourly limit
	count := func(n int) {
		now := time.Now()
		m.mu.Lock()
		for range n {
			m.sent[account] = append(m.sent[account], now)
		}
		m.mu.Unlock()
	}
	if !known {
		// found on h1: right after the update the queued messages were
		// refused because the panel had not sent the domains yet
		if time.Since(q.At) < 48*time.Hour {
			q.NextTry = time.Now().Add(time.Minute)
			q.LastErr = "waiting for the domains of the account from the panel"
			nb, _ := json.Marshal(q)
			m.h.rewriteEnvelope(dir, envFile, nb)
			return
		}
	}
	// Every route checks the sender and completes the message, with the
	// domain's hz1 DKIM key: also through EmailZit's relay (EmailZit signs
	// only its own mail domains, and a domain that is only a website here
	// would leave unsigned, INTEGRATION.md 7) and, since 0.15, through the
	// administrator's smarthost (before, the smarthost got the message as
	// written: any From, unsigned).
	p := prepare(account, ma, q, msg, true, time.Now())
	entry.From = p.Header
	if p.Refusal != "" {
		entry.Status, entry.Detail = "refused", p.Refusal
		done(entry)
		m.h.logf("mail from %s refused: %s", account, p.Refusal)
		return
	}
	var res rcptResult
	switch mode {
	case "relay":
		// the envelope sender: <account>@<the relay's sender domain> when
		// the administrator set one (smarthosts often take only their own
		// domains), else the checked sender
		from := p.From
		if relay.Domain != "" {
			from = account + "@" + relay.Domain
		}
		err = sendVia(ctx, relay, from, q, p.Msg)
		m.h.relayState("smarthost", err)
		res = wholeResult(q.To, err)
		if err == nil {
			res.Host = relay.Host
		}
	case "emailzit":
		err = sendVia(ctx, relay, p.From, q, p.Msg)
		m.h.relayState(relay.ID, err)
		res = wholeResult(q.To, err)
		if err == nil {
			res.Host = relay.Host
		}
	default:
		res = deliverDirect(ctx, helloName(relay.Helo), p.From, q.To, p.Msg)
	}
	// every try counts against the hourly limit, each recipient once, also
	// one that was deferred or refused: retries to unreachable servers cost
	// time too. A try in which no server was asked at all (its time ran out
	// first) does not count and is no try of the message.
	n := len(res.Sent) + len(res.Bounced) + len(res.Deferred)
	tried := n > 0
	if tried {
		count(n)
	}
	if len(res.Sent) > 0 {
		e := entry
		e.To, e.Status, e.Detail = res.Sent, "sent", res.Host
		m.h.recordMail(account, e)
	}
	for r, why := range res.Bounced {
		e := entry
		e.To, e.Status, e.Detail = []string{r}, "bounced", why
		m.h.recordMail(account, e)
	}
	if len(res.Deferred) == 0 && len(res.NotTried) == 0 {
		_ = m.h.Sys.Remove(envFile)
		_ = m.h.Sys.Remove(emlFile)
		m.h.logf("mail from %s: %d sent, %d refused by the receiver", account, len(res.Sent), len(res.Bounced))
		return
	}
	var left []string
	last := q.LastErr
	for _, r := range q.To {
		if why, ok := res.Deferred[r]; ok {
			left = append(left, r)
			last = why
		} else if slices.Contains(res.NotTried, r) {
			left = append(left, r)
		}
	}
	q.To = left
	if tried {
		q.Tries++
		q.LastErr = last
		q.NextTry = time.Now().Add(time.Duration(q.Tries*q.Tries) * time.Minute)
	}
	if time.Since(q.At) > 48*time.Hour {
		e := entry
		e.To, e.Status, e.Detail = left, "failed", "not delivered in 48 hours: "+cmp.Or(last, "no server was reached in time")
		done(e)
		m.h.logf("mail from %s dropped after 48 h: %s", account, last)
		return
	}
	nb, _ := json.Marshal(q)
	m.h.rewriteEnvelope(dir, envFile, nb)
}

// wholeResult: a relay takes or refuses the message for all recipients.
func wholeResult(rcpts []string, err error) rcptResult {
	res := rcptResult{Bounced: map[string]string{}, Deferred: map[string]string{}}
	for _, r := range rcpts {
		switch {
		case err == nil:
			res.Sent = append(res.Sent, r)
		case permanent(err):
			res.Bounced[r] = smtpText(err)
		default:
			res.Deferred[r] = smtpText(err)
		}
	}
	return res
}

// stripBcc removes Bcc headers (the recipients are in the envelope).
func stripBcc(msg []byte) []byte {
	var out bytes.Buffer
	r := bufio.NewReader(bytes.NewReader(msg))
	skipping := false
	for {
		line, err := r.ReadBytes('\n')
		if len(line) > 0 {
			trim := bytes.TrimRight(line, "\r\n")
			if len(trim) == 0 { // end of headers
				out.Write(line)
				rest, _ := io.ReadAll(r)
				out.Write(rest)
				break
			}
			if skipping && (line[0] == ' ' || line[0] == '\t') {
				continue
			}
			skipping = bytes.HasPrefix(bytes.ToLower(line), []byte("bcc:"))
			if !skipping {
				out.Write(line)
			}
		}
		if err != nil {
			break
		}
	}
	return out.Bytes()
}

// setupError: the relay could not be used at all (connection, TLS,
// sign-in). The message waits and is tried again: a refused sign-in is a
// broken link (EmailZit replaced or removed the relay login), not the
// recipient's answer. It has no Unwrap on purpose, so a 535 is not taken
// for a permanent refusal of the message.
type setupError struct {
	stage string
	err   error
}

func (e *setupError) Error() string { return "relay " + e.stage + ": " + e.err.Error() }

// relayTLS checks the relay's certificate: a chain the system trusts for
// its host name, or (EmailZit's relay) the key pinned at the pairing.
func relayTLS(relay RelayConfig) *tls.Config {
	cfg := tlsutil.PinnedConfig(relay.Host, relay.Pin)
	cfg.ServerName = relay.Host
	return cfg
}

// sendVia hands a prepared message (prepare: sender checked, headers
// completed, signed) to a relay with a login: the administrator's SMTP
// server or EmailZit's relay; from is the envelope sender.
func sendVia(ctx context.Context, relay RelayConfig, from string, q queued, msg []byte) error {
	addr := net.JoinHostPort(relay.Host, strconv.Itoa(relay.Port))
	d := net.Dialer{Timeout: 20 * time.Second}
	var conn net.Conn
	var err error
	if relay.Security == "tls" {
		conn, err = (&tls.Dialer{NetDialer: &d, Config: relayTLS(relay)}).DialContext(ctx, "tcp", addr)
	} else {
		conn, err = d.DialContext(ctx, "tcp", addr)
	}
	if err != nil {
		return &setupError{"connection", err}
	}
	_ = conn.SetDeadline(sessionDeadline(ctx, 2*time.Minute))
	c, err := smtp.NewClient(conn, relay.Host)
	if err != nil {
		_ = conn.Close()
		return &setupError{"greeting", err}
	}
	defer c.Close()
	if err := c.Hello(helloName(relay.Helo)); err != nil {
		return &setupError{"greeting", err}
	}
	if relay.Security == "starttls" {
		if err := c.StartTLS(relayTLS(relay)); err != nil {
			return &setupError{"STARTTLS", err}
		}
	}
	if relay.User != "" {
		if err := c.Auth(smtp.PlainAuth("", relay.User, relay.Password, relay.Host)); err != nil {
			return &setupError{"sign-in", err}
		}
	}
	if err := c.Mail(from); err != nil {
		return err
	}
	for _, t := range q.To {
		if _, err := mail.ParseAddress(t); err != nil {
			continue
		}
		if err := c.Rcpt(t); err != nil {
			return err
		}
	}
	w, err := c.Data()
	if err != nil {
		return err
	}
	if _, err := w.Write(msg); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	return c.Quit()
}

// rewriteEnvelope saves an envelope the mailer changed (next try, last
// error) as a file of the spool folder's owner: ReadAccountFile reads only
// files of the account, so a root-owned envelope would be refused.
func (h *Helper) rewriteEnvelope(dir, envFile string, b []byte) {
	uid := 0
	if st, err := os.Lstat(h.realPath(dir)); err == nil && st.IsDir() {
		if id, ok := fileOwner(st); ok {
			uid = id
		}
	}
	_ = h.Sys.WriteFile(envFile, b, 0o600, uid, uid)
}

// sessionDeadline is the deadline of one SMTP session: d from now, or the
// end of the message's time when that comes first.
func sessionDeadline(ctx context.Context, d time.Duration) time.Time {
	end := time.Now().Add(d)
	if dl, ok := ctx.Deadline(); ok && dl.Before(end) {
		return dl
	}
	return end
}
