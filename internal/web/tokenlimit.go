package web

import (
	"context"
	"net/http"
	"sync"
	"time"

	"github.com/max-zit/hostzit/internal/netacl"
)

// tokenLimiter counts the failures of the addresses that carry a long
// random token instead of a password: the one-time sign-in links
// (/sso/{token}), the callback of the company sign-in and the client
// authentication at the token endpoint of HostZit's OpenID provider.
//
// These failures do not feed the sign-in guard. Any web page can make a
// visitor's browser load such an address (an <img> pointing at
// /sso/anything), and a few of them would block the visitor's address,
// or an administrator's, for every sign-in. A guess cannot succeed either:
// the tokens are far too long. So they get a small limit of their own: an
// address with tokenFailMax failures of one kind within tokenFailWindow is
// refused on that kind of address only, until the window has passed.
type tokenLimiter struct {
	mu    sync.Mutex
	fails map[string][]time.Time
	swept time.Time
	now   func() time.Time // nil = time.Now
}

const (
	tokenFailMax    = 20
	tokenFailWindow = 10 * time.Minute
)

// the kinds of token addresses (each has its own count)
const (
	tokenSSO        = "sso link"
	tokenCompany    = "company sign-in"
	tokenOIDCClient = "oidc client"
)

func (l *tokenLimiter) clock() time.Time {
	if l.now != nil {
		return l.now()
	}
	return time.Now()
}

// limited reports whether key has used up its failures.
func (l *tokenLimiter) limited(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	since := l.clock().Add(-tokenFailWindow)
	list := prune(l.fails[key], since)
	if len(list) == 0 {
		delete(l.fails, key)
		return false
	}
	l.fails[key] = list
	return len(list) >= tokenFailMax
}

// fail notes a failure of key.
func (l *tokenLimiter) fail(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.clock()
	since := now.Add(-tokenFailWindow)
	if l.fails == nil {
		l.fails = map[string][]time.Time{}
	}
	if now.Sub(l.swept) > time.Minute {
		// keys tried once would stay for good otherwise
		l.swept = now
		for k, v := range l.fails {
			if v = prune(v, since); len(v) == 0 {
				delete(l.fails, k)
			} else {
				l.fails[k] = v
			}
		}
	}
	l.fails[key] = append(prune(l.fails[key], since), now)
}

// tokenExempt: the server itself and the never-blocked addresses are never
// limited; the client authentication of the OpenID provider also never
// limits the addresses of a linked EmailZit (a wrong client secret there
// is a configuration error, which must not cut EmailZit off).
func (s *Server) tokenExempt(ctx context.Context, kind, ip string) bool {
	if s.guard.exempt(ctx, ip) {
		return true
	}
	if kind == tokenOIDCClient {
		return s.isEmailZitAddress(ctx, ip)
	}
	return false
}

// isEmailZitAddress reports whether ip is an address of a linked EmailZit.
func (s *Server) isEmailZitAddress(ctx context.Context, ip string) bool {
	a, ok := netacl.AddrOf(ip)
	if !ok {
		return false
	}
	for _, l := range s.emailzitLinks(ctx) {
		if nets, err := netacl.Parse(l.Addresses); err == nil && netacl.Contains(nets, a) {
			return true
		}
	}
	return false
}

// tokenLimited reports whether the client of r has used up its failures
// of this kind.
func (s *Server) tokenLimited(r *http.Request, kind string) bool {
	ip := clientIP(r)
	if s.tokenExempt(r.Context(), kind, ip) {
		return false
	}
	return s.tokenFails.limited(kind + " " + guardKey(ip))
}

// tokenFailed notes a failure of this kind for the client of r.
func (s *Server) tokenFailed(r *http.Request, kind string) {
	ip := clientIP(r)
	if s.tokenExempt(r.Context(), kind, ip) {
		return
	}
	s.tokenFails.fail(kind + " " + guardKey(ip))
}
