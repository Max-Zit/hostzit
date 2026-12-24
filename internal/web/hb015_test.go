package web

import (
	"context"
	"errors"
	"net/netip"
	"net/url"
	"strings"
	"testing"

	"github.com/max-zit/hostzit/internal/store"
)

// R-V2: every path that saves the network settings keeps the customer
// panel open to everyone when its list is empty (it used the management
// list type, which allowed only loopback until a restart).
func TestSaveNetworkKeepsCustomerPanelOpen(t *testing.T) {
	e := newEnv(t)
	a := e.setupAdmin()
	ctx := context.Background()
	public := netip.MustParseAddr("198.51.100.7")
	if !e.srv.PanelACL.Allows(public) {
		t.Fatal("customer panel closed at start")
	}
	// 1. the network form
	a.ok("/settings/network", url.Values{"admin_listen": {":8442"}, "admin_allowed": {"127.0.0.0/8\n::1/128"}, "panel_listen": {":8443"}, "panel_allowed": {""}})
	if !e.srv.PanelACL.Allows(public) {
		t.Fatal("network form: customer panel allows only loopback now")
	}
	// 2. EmailZit pairing adds its addresses to the admin port
	added, err := e.srv.allowAdminAddresses(ctx, []string{"203.0.113.5"})
	if err != nil || len(added) != 1 {
		t.Fatal(added, err)
	}
	if !e.srv.PanelACL.Allows(public) {
		t.Fatal("EmailZit pairing: customer panel allows only loopback now")
	}
	if !e.srv.AdminACL.Allows(netip.MustParseAddr("203.0.113.5")) {
		t.Fatal("EmailZit address not allowed on the admin port")
	}
	// 3. unlink takes them back
	e.srv.removeAdminAddresses(ctx, added, "")
	if !e.srv.PanelACL.Allows(public) {
		t.Fatal("EmailZit unlink: customer panel allows only loopback now")
	}
	if e.srv.AdminACL.Allows(netip.MustParseAddr("203.0.113.5")) {
		t.Fatal("EmailZit address still allowed on the admin port")
	}
	// a non-empty list still limits the customer panel
	a.ok("/settings/network", url.Values{"admin_listen": {":8442"}, "admin_allowed": {"127.0.0.0/8\n::1/128"}, "panel_listen": {":8443"}, "panel_allowed": {"192.0.2.0/24"}})
	if e.srv.PanelACL.Allows(public) || !e.srv.PanelACL.Allows(netip.MustParseAddr("192.0.2.9")) {
		t.Fatal("customer panel list not applied")
	}
}

// R-V3: a failed account apply does not stop the suspension of the
// websites and the timers; the errors come back together.
func TestSetStatusContinuesAfterAccountError(t *testing.T) {
	e, _, c, sc := logicEnv(t)
	ctx := context.Background()
	if err := e.st.AddCronJob(ctx, &store.CronJob{CustomerID: c.ID, Schedule: "*/15 * * * *", Command: "php -v", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	sc.fail = func(op, _ string) error {
		if op == "account.apply" {
			return errors.New("home broken")
		}
		return nil
	}
	sc.calls = nil
	err := e.srv.setStatus(ctx, "test", c, store.StatusSuspended, "unpaid")
	if err == nil || !strings.Contains(err.Error(), "home broken") {
		t.Fatalf("error lost: %v", err)
	}
	if sc.called(`site.apply`) == 0 || sc.called(`cron.apply {"account":"shop"`) != 1 {
		t.Fatalf("sites or cron skipped: %v", sc.calls)
	}
}
