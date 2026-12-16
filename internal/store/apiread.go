package store

import (
	"context"
	"time"
)

// Reading calls of the API for monitoring (FullZit): a customer's websites
// and the certificates of the server, both in cursor pages.

// SitesPage lists the websites of a customer after the site id afterID,
// oldest first, at most limit of them.
func (s *Store) SitesPage(ctx context.Context, customerID, afterID int64, limit int) ([]*Site, error) {
	return s.querySitesBy(ctx, `s.customer_id=$1 AND s.id>$2`, `s.id LIMIT $3`, customerID, afterID, limit)
}

// CertCursor is the position after the last certificate of a page.
type CertCursor struct {
	NotAfter time.Time
	SiteID   int64
}

// CertsExpiring lists the websites whose certificate expires before
// before (expired ones too), soonest first, after the cursor (nil = from
// the start). Websites of terminated customers serve nothing and are left
// out.
func (s *Store) CertsExpiring(ctx context.Context, before time.Time, after *CertCursor, limit int) ([]*Site, error) {
	if after == nil {
		return s.querySitesBy(ctx, `c.status<>'terminated' AND s.cert_not_after IS NOT NULL AND s.cert_not_after < $1`,
			`s.cert_not_after, s.id LIMIT $2`, before, limit)
	}
	return s.querySitesBy(ctx, `c.status<>'terminated' AND s.cert_not_after IS NOT NULL AND s.cert_not_after < $1 AND (s.cert_not_after, s.id) > ($2, $3)`,
		`s.cert_not_after, s.id LIMIT $4`, before, after.NotAfter, after.SiteID, limit)
}

// CertSummary is the certificate state of the whole server.
type CertSummary struct {
	// Earliest is the soonest end of a certificate in use (nil = none).
	Earliest *time.Time
	// Expiring counts the certificates in use that end before the given time.
	Expiring int
	// Failed counts the websites whose free certificate could not be issued
	// (they serve no valid one).
	Failed int
	// Errors counts the websites that serve a valid certificate but whose
	// last renewal reported an error or names not yet pointing here.
	Errors int
}

// CertSummary sums up the certificates of the websites (terminated
// customers left out) with those ending before soon counted.
func (s *Store) CertSummary(ctx context.Context, soon time.Time) (CertSummary, error) {
	var x CertSummary
	err := s.db.QueryRow(ctx, `SELECT
		min(s.cert_not_after) FILTER (WHERE s.cert_status IN ('ok','uploaded')),
		count(*) FILTER (WHERE s.cert_status IN ('ok','uploaded') AND s.cert_not_after < $1),
		count(*) FILTER (WHERE s.auto_tls AND s.cert_status='failed'),
		count(*) FILTER (WHERE s.auto_tls AND s.cert_status='ok' AND s.cert_error<>'')
		FROM sites s JOIN customers c ON c.id=s.customer_id WHERE c.status<>'terminated'`, soon).Scan(&x.Earliest, &x.Expiring, &x.Failed, &x.Errors)
	return x, err
}
