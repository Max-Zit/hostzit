package web

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/max-zit/hostzit/internal/netacl"
)

// Trusted API clients (Settings → Sign-in and security): single addresses
// of servers that read the API, such as FullZit. A wrong or expired API
// token from them is not counted toward the block of the address (a
// monitoring server with an old token must not lock out the people who
// share its address); they get 401 with WWW-Authenticate instead and a
// limit of their own, so they cannot try tokens without end. Everything
// else from these addresses, the sign-in of the panels above all, stays
// guarded as before.

const settingAPIClients = "api_clients"

// APIClientSettings list the trusted API clients.
type APIClientSettings struct {
	Addresses []string `json:"addresses"`
}

// maxAPIClients bounds the list (it is read on every API call).
const maxAPIClients = 50

// apiClientFailLimit wrong tokens a minute are allowed to a trusted client.
const apiClientFailLimit = 30

//lint:ignore ST1005 a message for the page, translated as written
var errAPIClients = errors.New("Enter at most 50 single IP addresses, one per line; networks are not allowed.")

func init() {
	adminExtra = append(adminExtra, func(s *Server, mux *http.ServeMux, app, write, admin func(string, http.HandlerFunc)) {
		admin("POST /settings/security/api-clients", s.handleAPIClientsSave)
	})
}

func (s *Server) apiClients(ctx context.Context) APIClientSettings {
	var x APIClientSettings
	_ = s.store.GetSetting(ctx, settingAPIClients, &x)
	return x
}

// cleanAPIClients checks and normalizes the list: single addresses only
// (an IPv4 /32 or IPv6 /128 is taken as its address), no networks.
func cleanAPIClients(list []string) ([]string, error) {
	if len(list) > maxAPIClients {
		return nil, errAPIClients
	}
	out := []string{}
	seen := map[netip.Addr]bool{}
	for _, v := range list {
		v = strings.TrimSpace(v)
		a, err := netip.ParseAddr(v)
		if err != nil {
			p, perr := netip.ParsePrefix(v)
			if perr != nil || p.Bits() != p.Addr().BitLen() {
				return nil, errAPIClients
			}
			a = p.Addr()
		}
		if a.Zone() != "" {
			return nil, errAPIClients
		}
		a = a.Unmap()
		if !seen[a] {
			seen[a] = true
			out = append(out, a.String())
		}
	}
	return out, nil
}

// trustedAPIClient reports whether ip is a trusted API client.
func (s *Server) trustedAPIClient(ctx context.Context, ip string) bool {
	a, ok := netacl.AddrOf(ip)
	if !ok {
		return false
	}
	for _, v := range s.apiClients(ctx).Addresses {
		if b, err := netip.ParseAddr(v); err == nil && b.Unmap() == a.Unmap() {
			return true
		}
	}
	return false
}

func (s *Server) handleAPIClientsSave(w http.ResponseWriter, r *http.Request) {
	list, err := cleanAPIClients(netacl.Split(r.FormValue("addresses")))
	if err != nil {
		s.redirectErr(w, r, "/settings/security", err.Error())
		return
	}
	old := s.apiClients(r.Context()).Addresses
	if err := s.store.SetSetting(r.Context(), settingAPIClients, APIClientSettings{Addresses: list}); err != nil {
		s.serverError(w, r, err)
		return
	}
	was, now := strings.Join(old, " "), strings.Join(list, " ")
	if was == "" {
		was = "none"
	}
	if now == "" {
		now = "none"
	}
	s.audit(r, "settings.api_clients", "settings", "trusted API clients: %s → %s", was, now)
	s.redirect(w, r, "/settings/security#api-clients", "Saved.")
}

// apiClientLimiter counts the wrong tokens of trusted API clients in a
// sliding minute, in memory (a restart forgets them, which is harmless:
// they are never turned into a block).
type apiClientLimiter struct {
	mu    sync.Mutex
	fails map[string][]time.Time
	now   func() time.Time // nil = time.Now (tests set it)
	// max failures a minute (0 = apiClientFailLimit); the exchange of
	// CONNECT codes uses a limiter of its own with a lower one
	max int
}

func (l *apiClientLimiter) limit() int {
	if l.max > 0 {
		return l.max
	}
	return apiClientFailLimit
}

func (l *apiClientLimiter) clock() time.Time {
	if l.now != nil {
		return l.now()
	}
	return time.Now()
}

// prune keeps the failures of the last minute (call with l.mu held) and
// drops addresses without any.
func (l *apiClientLimiter) prune(ip string, now time.Time) []time.Time {
	list := prune(l.fails[ip], now.Add(-time.Minute))
	if len(list) == 0 {
		delete(l.fails, ip)
	} else {
		l.fails[ip] = list
	}
	return list
}

// wait is how long ip must wait before its next token is checked (0 = now).
func (l *apiClientLimiter) wait(ip string) time.Duration {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.clock()
	list := l.prune(ip, now)
	n := l.limit()
	if len(list) < n {
		return 0
	}
	return list[len(list)-n].Add(time.Minute).Sub(now)
}

// fail notes a wrong token of ip.
func (l *apiClientLimiter) fail(ip string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.fails == nil {
		l.fails = map[string][]time.Time{}
	}
	now := l.clock()
	if len(l.fails) > 10*maxAPIClients {
		for k := range l.fails {
			l.prune(k, now) // addresses of a list since changed
		}
	}
	l.fails[ip] = append(l.prune(ip, now), now)
}
