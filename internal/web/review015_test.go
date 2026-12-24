package web

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/max-zit/hostzit/internal/store"
)

// Fixes of the 0.15 diff review.

// A name whose DNS lookup keeps failing for the moment postpones a renewal
// only while the certificate has more than 14 days left; then the name is
// left out, so the certificate itself does not run out.
func TestRenewalPostponeEnds(t *testing.T) {
	e, _, _, _ := logicEnv(t)
	ctx := context.Background()
	hs := e.srv.hostingSettings(ctx)
	now := time.Now()
	e.srv.SetClock(func() time.Time { return now })
	until := now.Add(20 * 24 * time.Hour)
	x := &store.Site{ID: 1, Domain: "shop.example.com", WWW: true, CertStatus: "ok", CertNotAfter: &until, CertNames: []string{"shop.example.com", "www.shop.example.com"}}
	e.srv.lookupHost = func(_ context.Context, host string) ([]string, error) {
		if strings.HasPrefix(host, "www.") {
			return nil, &net.DNSError{Err: "i/o timeout", Name: host, IsTimeout: true}
		}
		return []string{hs.IPv4}, nil
	}
	if _, _, err := e.srv.reachableNames(ctx, hs, x); err == nil {
		t.Fatal("20 days left: not postponed")
	}
	until = now.Add(10 * 24 * time.Hour)
	ok, missing, err := e.srv.reachableNames(ctx, hs, x)
	if err != nil || len(ok) != 1 || len(missing) != 1 || missing[0] != "www.shop.example.com" {
		t.Fatalf("10 days left: %v %v %v", ok, missing, err)
	}
}

// A site refused only by the account's certificate budget stays pending
// (no "failed", no six-hour wait); the CA is not asked.
func TestCertBudgetKeepsPending(t *testing.T) {
	e, _, c, _ := logicEnv(t)
	ctx := context.Background()
	hs := e.srv.hostingSettings(ctx)
	hs.ACME = "https://127.0.0.1:1/directory" // nothing may reach it
	hs.ServerName, hs.PanelURL = "", ""
	if err := e.st.SetSetting(ctx, settingHosting, hs); err != nil {
		t.Fatal(err)
	}
	e.srv.lookupHost = func(context.Context, string) ([]string, error) { return []string{hs.IPv4}, nil }
	sites, _ := e.st.Sites(ctx, c.ID)
	if len(sites) == 0 {
		t.Fatal("no site")
	}
	x := sites[0]
	x.AutoTLS = true
	if err := e.st.SaveSite(ctx, x); err != nil {
		t.Fatal(err)
	}
	for _, st := range []string{"", "failed"} {
		if err := e.st.SetCert(ctx, x.ID, st, "", nil, nil); err != nil {
			t.Fatal(err)
		}
		if st == "failed" {
			// a failed site is due again only after six hours
			e.srv.SetClock(func() time.Time { return time.Now().Add(7 * time.Hour) })
			e.st.SetClock(func() time.Time { return time.Now().Add(7 * time.Hour) })
		}
		e.srv.acmeMu.Lock()
		e.srv.certOrders = map[int64][]time.Time{}
		for range certOrdersPerHour {
			e.srv.certOrders[c.ID] = append(e.srv.certOrders[c.ID], e.srv.now())
		}
		e.srv.acmeMu.Unlock()
		e.srv.certRound(ctx)
		got, err := e.st.SiteByID(ctx, x.ID)
		if err != nil {
			t.Fatal(err)
		}
		if got.CertStatus != "pending" || !strings.Contains(got.CertError, "budget") {
			t.Fatalf("after %q: %q %q", st, got.CertStatus, got.CertError)
		}
		due, _ := e.st.CertsDue(ctx)
		found := false
		for _, d := range due {
			found = found || d.ID == x.ID
		}
		if !found {
			t.Fatalf("after %q: not due in the next round", st)
		}
	}
}
