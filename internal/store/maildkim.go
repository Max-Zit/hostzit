package store

import (
	"context"
	"errors"
	"time"
)

// DKIMKey is the signing key of a customer's domain for website mail.
type DKIMKey struct {
	Domain     string
	CustomerID int64
	Selector   string
	PrivateKey string // plain PEM (sealed in the database)
	Record     string // the DNS value: v=DKIM1; k=rsa; p=…
	CreatedAt  time.Time
}

// DKIMKeys lists a customer's keys.
func (s *Store) DKIMKeys(ctx context.Context, customerID int64) ([]DKIMKey, error) {
	rows, err := s.db.Query(ctx, `SELECT domain, customer_id, selector, private_key, record, created_at FROM mail_dkim WHERE customer_id=$1 ORDER BY domain`, customerID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []DKIMKey
	for rows.Next() {
		var k DKIMKey
		var sealed string
		if err := rows.Scan(&k.Domain, &k.CustomerID, &k.Selector, &sealed, &k.Record, &k.CreatedAt); err != nil {
			return nil, err
		}
		if k.PrivateKey, err = s.OpenSecret("dkim."+k.Domain, sealed); err != nil {
			continue // a key of another server's secret: made again
		}
		out = append(out, k)
	}
	return out, rows.Err()
}

// ErrDKIMOtherCustomer: the domain's key belongs to another customer. A
// key row never moves between customers on its own: the caller decides
// (the other customer no longer uses the domain → ReleaseDKIMKey first).
var ErrDKIMOtherCustomer = errors.New("the DKIM key of this domain belongs to another customer")

// SaveDKIMKey stores a key of the customer. A key of the same domain that
// belongs to another customer is not touched (ErrDKIMOtherCustomer).
func (s *Store) SaveDKIMKey(ctx context.Context, k DKIMKey) error {
	tag, err := s.db.Exec(ctx, `INSERT INTO mail_dkim(domain, customer_id, selector, private_key, record, created_at) VALUES($1,$2,$3,$4,$5,$6)
		ON CONFLICT (domain) DO UPDATE SET selector=EXCLUDED.selector, private_key=EXCLUDED.private_key, record=EXCLUDED.record, created_at=EXCLUDED.created_at
		WHERE mail_dkim.customer_id=EXCLUDED.customer_id`,
		k.Domain, k.CustomerID, k.Selector, s.SealSecret("dkim."+k.Domain, k.PrivateKey), k.Record, s.now())
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrDKIMOtherCustomer
	}
	return nil
}

// DKIMKeyOwner is the customer whose key a domain has (ErrNotFound: none).
func (s *Store) DKIMKeyOwner(ctx context.Context, domain string) (int64, error) {
	var id int64
	err := s.db.QueryRow(ctx, `SELECT customer_id FROM mail_dkim WHERE domain=$1`, domain).Scan(&id)
	return id, notFound(err)
}

// ReleaseDKIMKey removes the key of a domain that customerID no longer uses.
func (s *Store) ReleaseDKIMKey(ctx context.Context, domain string, customerID int64) error {
	_, err := s.db.Exec(ctx, `DELETE FROM mail_dkim WHERE domain=$1 AND customer_id=$2`, domain, customerID)
	return err
}

// DeleteDKIMKeys removes a customer's keys of domains not in keep.
func (s *Store) DeleteDKIMKeys(ctx context.Context, customerID int64, keep []string) error {
	if keep == nil {
		keep = []string{}
	}
	_, err := s.db.Exec(ctx, `DELETE FROM mail_dkim WHERE customer_id=$1 AND NOT (domain = ANY($2))`, customerID, keep)
	return err
}
