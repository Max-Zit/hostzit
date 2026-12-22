package web

import (
	"context"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/max-zit/hostzit/internal/store"
)

// The event feed for monitoring (FullZit): GET /api/v1/events. The panel
// writes an event where it sends the matching notice, whether or not
// notices are set up, at most once a day per subject (as the notices).
// Events hold only fixed text, the account, a domain or service name and
// a number: never file paths or names from the websites, never the text of
// an error that could carry them.

func init() {
	apiExtra = append(apiExtra, func(s *Server, need func(scope, pattern string, h http.HandlerFunc)) {
		need(store.ScopeRead, "GET /api/v1/events", s.apiEvents)
	})
}

// Kinds of events.
const (
	eventCertRenewFailed = "cert.renew_failed"
	eventMalwareFound    = "malware.found"
	eventServiceDown     = "service.down"
)

// eventPeriod: the same subject is written at most once in this time.
const eventPeriod = 24 * time.Hour

// addEvent writes an event (key: the subject, as the notice keys).
func (s *Server) addEvent(ctx context.Context, key string, c *store.Customer, e store.Event) {
	if c != nil {
		id := c.ID
		e.CustomerID, e.Account = &id, c.Username
	}
	if _, err := s.store.AddEvent(context.WithoutCancel(ctx), e, e.Kind+":"+key, eventPeriod); err != nil {
		s.log.Warn("event not written", "kind", e.Kind, "err", err)
	}
}

// certEvent: the certificate of a website could not be issued or renewed.
func (s *Server) certEvent(ctx context.Context, x *store.Site, c *store.Customer) {
	reason := certReason(x.CertError)
	s.addEvent(ctx, x.Domain, c, store.Event{Kind: eventCertRenewFailed, Subject: x.Domain, Reason: reason,
		Text: "The certificate of " + x.Domain + " could not be issued or renewed (" + reason + ")"})
}

// malwareEvent: a scan found infected files in an account (only how many).
func (s *Server) malwareEvent(ctx context.Context, c *store.Customer, files int) {
	s.addEvent(ctx, c.Username, c, store.Event{Kind: eventMalwareFound, Count: files,
		Text: "The malware scan found " + strconv.Itoa(files) + " infected files in the hosting account " + c.Username})
}

// serviceEvent: a service of the server is not running.
func (s *Server) serviceEvent(ctx context.Context, name string) {
	s.addEvent(ctx, name, nil, store.Event{Kind: eventServiceDown, Subject: name, Text: "The service " + name + " is not running"})
}

// certReason sorts the stored error of a certificate into a short fixed
// class; the error itself (from the CA or the resolver) is not passed on.
func certReason(msg string) string {
	m := strings.ToLower(msg)
	has := func(subs ...string) bool {
		for _, x := range subs {
			if strings.Contains(m, x) {
				return true
			}
		}
		return false
	}
	switch {
	case m == "":
		return "unknown"
	case has("ratelimited", "rate limit", "too many"):
		return "rate_limited"
	case has(":caa", " caa"):
		return "caa"
	case has("does not point to this server", "not yet pointing", ":dns", "nxdomain", "no such host", "servfail", "no valid a records", "no valid ip"):
		return "dns"
	case has(":unauthorized", ":incorrectresponse", "403", "unauthorized"):
		return "unauthorized"
	case has(":connection", ":tls", "connection refused", "connection reset", "no route to host"):
		return "connection"
	case has("deadline exceeded", "timeout", "timed out"):
		return "timeout"
	}
	return "other"
}

type apiEventCustomer struct {
	// ID is nil once the account is deleted.
	ID       *string `json:"id"`
	Username string  `json:"username"`
}

type apiEvent struct {
	ID       int64             `json:"id"`
	Time     time.Time         `json:"time"`
	Kind     string            `json:"kind"`
	Customer *apiEventCustomer `json:"customer"`
	Domain   string            `json:"domain,omitempty"`
	Service  string            `json:"service,omitempty"`
	Files    *int              `json:"files,omitempty"`
	Reason   string            `json:"reason,omitempty"`
	Text     string            `json:"text"`
}

func toAPIEvent(e *store.Event) apiEvent {
	o := apiEvent{ID: e.ID, Time: e.At.UTC(), Kind: e.Kind, Reason: e.Reason, Text: e.Text}
	if e.Account != "" {
		o.Customer = &apiEventCustomer{Username: e.Account}
		if e.CustomerUUID != "" {
			id := e.CustomerUUID
			o.Customer.ID = &id
		}
	}
	switch e.Kind {
	case eventCertRenewFailed:
		o.Domain = e.Subject
	case eventServiceDown:
		o.Service = e.Subject
	case eventMalwareFound:
		n := e.Count
		o.Files = &n
	}
	return o
}

// apiEvents lists the events after ?after=<id> (default 0), oldest first,
// at most ?limit= (default 50, at most 200). next_after is the id to send
// next time; has_more says that more are waiting now.
func (s *Server) apiEvents(w http.ResponseWriter, r *http.Request) {
	var after int64
	if v := r.FormValue("after"); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n < 0 {
			writeJSON(w, http.StatusBadRequest, map[string]apiErr{"error": {Code: "invalid", Message: "after must be an event id (0 or more)", Field: "after"}})
			return
		}
		after = n
	}
	limit := 50
	if v := r.FormValue("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 {
			writeJSON(w, http.StatusBadRequest, map[string]apiErr{"error": {Code: "invalid", Message: "limit must be 1–200", Field: "limit"}})
			return
		}
		limit = min(n, 200)
	}
	list, err := s.store.Events(r.Context(), after, limit+1)
	if err != nil {
		apiFail(w, err)
		return
	}
	more := len(list) > limit
	if more {
		list = list[:limit]
	}
	items := []apiEvent{}
	next := after
	for _, e := range list {
		items = append(items, toAPIEvent(e))
		next = e.ID
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items, "next_after": next, "has_more": more})
}
