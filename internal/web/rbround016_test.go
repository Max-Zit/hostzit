package web

import (
	"context"
	"encoding/json"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/max-zit/hostzit/internal/helper"
)

// D20: an account whose restore point hit the time limit goes last in the
// next round; every restore point carries a limit, the round has a time
// budget, and the accounts past it are named as not backed up.
func TestRemoteBackupRoundSlowLastAndBudget(t *testing.T) {
	e, a, _, _ := logicEnv(t)
	ctx := context.Background()
	for _, u := range []string{"cust2", "cust3"} {
		a.ok("/customers/new", url.Values{"username": {u}, "package": {"1"}, "password": {"cust password 123"}})
	}
	rb := e.srv.remoteBackup(ctx)
	rb.Enabled = true
	if err := e.st.SetSetting(ctx, settingRemoteBackup, rb); err != nil {
		t.Fatal(err)
	}
	oldLimit, oldBudget, oldNow := rbAccountLimit, rbRoundBudget, e.srv.now
	defer func() { rbAccountLimit, rbRoundBudget, e.srv.now = oldLimit, oldBudget, oldNow }()

	var mu sync.Mutex
	now := time.Date(2026, 12, 26, 2, 0, 0, 0, time.UTC)
	e.srv.now = func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
	var order []string
	limits := map[string]int{}
	step := time.Duration(0) // how long each restore point "takes"
	slowOne := ""
	e.srv.help = &opHelper{next: e.hp, answer: func(op, args string, _ any) (bool, error) {
		switch op {
		case "rbackup.init", "rbackup.forget":
			return true, nil
		case "rbackup.run":
			var in struct {
				Account string `json:"account"`
				Wait    bool   `json:"wait"`
				Limit   int    `json:"limit"`
			}
			_ = json.Unmarshal([]byte(args), &in)
			mu.Lock()
			order = append(order, in.Account)
			limits[in.Account] = in.Limit
			now = now.Add(step)
			mu.Unlock()
			if !in.Wait || in.Limit <= 0 {
				t.Errorf("nightly run without wait or limit: %s", args)
			}
			if in.Account == slowOne {
				return true, &helper.UserError{Msg: helper.RBTimeLimitMsg + " (180 minutes)"}
			}
			return true, nil
		}
		return false, nil
	}}
	run := func() RemoteBackup {
		order, limits = nil, map[string]int{}
		e.srv.remoteBackupRound(ctx, true)
		return e.srv.remoteBackup(ctx)
	}

	// round 1: shop hits the limit
	slowOne = "shop"
	got := run()
	if strings.Join(order, " ") != "shop cust2 cust3" || limits["cust2"] != int(rbAccountLimit/time.Second) {
		t.Fatalf("round 1: %v %v", order, limits)
	}
	if strings.Join(got.Slow, ",") != "shop" || got.LastFail != 1 || got.LastOK != 2 {
		t.Fatalf("round 1 status: %+v", got)
	}
	// round 2: shop goes last; this time it finishes and leaves the list
	slowOne = ""
	got = run()
	if strings.Join(order, " ") != "cust2 cust3 shop" || len(got.Slow) != 0 || got.LastFail != 0 {
		t.Fatalf("round 2: %v %+v", order, got)
	}

	// the budget: 2 hours, each point takes 90 minutes: the first gets
	// the full 2 hours, the second what is left (30 minutes), the third
	// is not started and named
	rbAccountLimit, rbRoundBudget, step = 3*time.Hour, 2*time.Hour, 90*time.Minute
	got = run()
	if strings.Join(order, " ") != "shop cust2" || limits["shop"] != 7200 || limits["cust2"] != 1800 {
		t.Fatalf("budget: %v %v", order, limits)
	}
	if got.LastFail != 1 || !strings.Contains(got.LastError, "time budget of 2 hours") || !strings.Contains(got.LastError, "cust3") {
		t.Fatalf("budget status: %+v", got)
	}
	if fmtHours(3*time.Hour) != "3 hours" || fmtHours(time.Hour) != "1 hour" || fmtHours(30*time.Minute) != "30 minutes" {
		t.Fatal("fmtHours")
	}
}
