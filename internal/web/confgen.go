package web

import (
	"context"
	"errors"
	"slices"

	"github.com/max-zit/hostzit/internal/store"
)

// settingConfGen is the generation of the generated system files (units,
// nginx sites) that the existing accounts and sites were last written with.
const settingConfGen = "conf_gen"

// settingConfGenPending lists the customers whose files could not all be
// written for a generation (confPending): only they are tried again at the
// next start, so one broken account does not restart every account's PHP
// at each start.
const settingConfGenPending = "conf_gen_pending"

type confPending struct {
	Gen       int     `json:"gen"`
	Customers []int64 `json:"customers"`
}

// confGen is raised when a release changes generated files in a way that
// every existing account and site must be written again after the update
// (a fresh install has nothing to rewrite and only records it):
//
//	1 (0.14.0): nginx checks symlinks along the whole path (disable_symlinks
//	   without from=); applications are reached through root-owned sockets
//	   in /run/hostzit-apps (account first: it creates the socket units,
//	   then its sites, which point nginx at them)
const confGen = 1

// upgradeConfigs writes every account and site again after an update that
// raised confGen (like a save of each: PHP of the accounts restarts). The
// generation is recorded only when everything was written; customers with
// a failed account or site are kept in settingConfGenPending and only they
// are written again at the next start.
func (s *Server) upgradeConfigs(ctx context.Context) {
	var gen int
	if err := s.store.GetSetting(ctx, settingConfGen, &gen); err != nil || gen >= confGen {
		return
	}
	var pending confPending
	if err := s.store.GetSetting(ctx, settingConfGenPending, &pending); err != nil {
		s.log.Warn("configuration upgrade", "err", err)
		return
	}
	var failed []int64
	upgrade := func(c *store.Customer) {
		if !s.upgradeCustomer(ctx, c) {
			failed = append(failed, c.ID)
		}
	}
	if pending.Gen == confGen && len(pending.Customers) > 0 {
		// a start after a partly failed upgrade: only those customers
		for _, id := range pending.Customers {
			c, err := s.store.CustomerByID(ctx, id)
			if errors.Is(err, store.ErrNotFound) {
				continue // deleted meanwhile
			}
			if err != nil {
				failed = append(failed, id)
				continue
			}
			upgrade(c)
			if ctx.Err() != nil {
				return
			}
		}
	} else {
		var after int64
		for {
			list, err := s.store.Customers(ctx, store.CustomerFilter{AfterID: after, Limit: 500})
			if err != nil {
				s.log.Warn("configuration upgrade", "err", err)
				return
			}
			for _, c := range list {
				after = c.ID
				upgrade(c)
				if ctx.Err() != nil {
					// stopped meanwhile: the whole round again next time
					return
				}
			}
			if len(list) < 500 {
				break
			}
		}
	}
	if len(failed) > 0 {
		slices.Sort(failed)
		s.log.Warn("configuration upgrade: some accounts or sites failed; they are written again at the next start", "customers", len(failed))
		if err := s.store.SetSetting(ctx, settingConfGenPending, confPending{Gen: confGen, Customers: failed}); err != nil {
			s.log.Warn("configuration upgrade", "err", err)
		}
		return
	}
	if err := s.store.SetSetting(ctx, settingConfGen, confGen); err != nil {
		s.log.Warn("configuration upgrade", "err", err)
		return
	}
	_ = s.store.DeleteSetting(ctx, settingConfGenPending)
	s.log.Info("configuration upgraded", "generation", confGen)
}

// upgradeCustomer writes one customer's account and then every site of it;
// false when any of them failed. The sites are written even when the
// account failed: a site file of the older generation is the risk this
// rewrite removes (nginx following links from=…). An application's site
// then points nginx at its root-owned socket, which the account apply
// creates: until that works (the next start, or the next save of the
// account) the application answers 502 instead of being reachable through
// a socket the account owns.
func (s *Server) upgradeCustomer(ctx context.Context, c *store.Customer) bool {
	ok := true
	if err := s.applyCustomer(ctx, "system", c); err != nil {
		s.log.Warn("configuration upgrade: account not applied", "account", c.Username, "err", err)
		ok = false
	}
	sites, err := s.store.Sites(ctx, c.ID)
	if err != nil {
		s.log.Warn("configuration upgrade: sites not read", "account", c.Username, "err", err)
		return false
	}
	for _, x := range sites {
		if err := s.reapplySite(ctx, "system", x, func(*store.Site) bool { return true }); err != nil {
			s.log.Warn("configuration upgrade: site not applied", "site", x.Domain, "err", err)
			ok = false
		}
	}
	return ok
}
