package web

import (
	"context"
	"crypto/tls"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// siteProbes are where the website check connects, in order: the local
// web server over HTTPS (the site's own certificate, by SNI), then plain
// HTTP for sites without a certificate. Tests point them elsewhere.
var siteProbes = []string{"https://127.0.0.1", "http://127.0.0.1"}

// siteHealthy tells whether a website answers its home page without a
// server error or WordPress's "critical error" page. Redirects (to www,
// to another page) count as healthy; an unreachable site does not.
func (s *Server) siteHealthy(ctx context.Context, domain string) bool {
	return s.siteHealthyPath(ctx, domain, "/")
}

// siteHealthyPath is siteHealthy for one page (path with query).
func (s *Server) siteHealthyPath(ctx context.Context, domain, page string) bool {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	for _, base := range siteProbes {
		ok, answered := probeSite(ctx, base, domain, page)
		if answered {
			return ok
		}
	}
	return false
}

func probeSite(ctx context.Context, base, domain, page string) (ok, answered bool) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+page, nil)
	if err != nil {
		return false, false
	}
	req.Host = domain
	req.Header.Set("User-Agent", "HostZit site check")
	hc := &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: &http.Transport{TLSClientConfig: &tls.Config{ServerName: domain, MinVersion: tls.VersionTLS12,
			// #nosec G402 -- connection to this server itself (127.0.0.1); the certificate may still be pending, and only the answer of the page matters
			InsecureSkipVerify: true}},
	}
	resp, err := hc.Do(req)
	if err != nil {
		return false, false
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 256<<10))
	return resp.StatusCode < 500 && !strings.Contains(string(b), "There has been a critical error on this website"), true
}

// wpRecheckPause and wpRechecks: after an update a site gets this many
// checks, this far apart, before it counts as broken. One check alone
// rolled back updates when the first request after the update hit a cold
// PHP worker or a plugin finishing its own database upgrade.
const (
	wpRecheckPause = 10 * time.Second
	wpRechecks     = 3
)

// siteHealthyAfterUpdate checks a site up to wpRechecks times (each with
// a query that the page cache has not seen) and tells whether any check
// was healthy.
func (s *Server) siteHealthyAfterUpdate(ctx context.Context, domain string) bool {
	pause := wpRecheckPause
	if s.wpRecheckDelay > 0 {
		pause = s.wpRecheckDelay
	}
	for i := range wpRechecks {
		if i > 0 {
			select {
			case <-ctx.Done():
				return true // stopped: no rollback on a guess
			case <-time.After(pause):
			}
		}
		if s.siteHealthyPath(ctx, domain, "/?hz-check="+strconv.FormatInt(time.Now().UnixNano(), 36)) {
			return true
		}
	}
	return false
}
