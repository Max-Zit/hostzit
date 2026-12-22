package web

import (
	"context"

	"github.com/max-zit/hostzit/internal/store"
)

// settingConfGen is the generation of the generated system files (units,
// nginx sites) that the existing accounts and sites were last written with.
const settingConfGen = "conf_gen"

// confGen is raised when a release changes generated files in a way that
// every existing account and site must be written again after the update
// (a fresh install has nothing to rewrite and only records it):
//
//	1 (0.14.0): nginx checks symlinks along the whole path (disable_symlinks
//	   without from=); applications are reached through root-owned sockets
//	   in /run/hostzit-apps (account first: it creates the socket units,
//	   then its sites, which point nginx at them)
const confGen = 1

// upgradeConfigs writes every account and site again once after an update
// that raised confGen (like a save of each: PHP of the accounts restarts).
func (s *Server) upgradeConfigs(ctx context.Context) {
	var gen int
	if err := s.store.GetSetting(ctx, settingConfGen, &gen); err != nil || gen >= confGen {
		return
	}
	failed, done := 0, 0
	var after int64
	for {
		list, err := s.store.Customers(ctx, store.CustomerFilter{AfterID: after, Limit: 500})
		if err != nil {
			s.log.Warn("configuration upgrade", "err", err)
			return
		}
		for _, c := range list {
			after = c.ID
			if err := s.applyCustomer(ctx, "system", c); err != nil {
				s.log.Warn("configuration upgrade: account not applied", "account", c.Username, "err", err)
				failed++
				continue
			}
			done++
			sites, err := s.store.Sites(ctx, c.ID)
			if err != nil {
				failed++
				continue
			}
			for _, x := range sites {
				if err := s.reapplySite(ctx, "system", x, func(*store.Site) bool { return true }); err != nil {
					s.log.Warn("configuration upgrade: site not applied", "site", x.Domain, "err", err)
					failed++
				} else {
					done++
				}
			}
		}
		if len(list) < 500 || ctx.Err() != nil {
			break
		}
	}
	// Tried again at the next start only when nothing worked (the helper was
	// not reachable) or the panel stopped meanwhile: one broken account must
	// not restart every account's PHP at each start. Accounts that failed
	// show as not applied and get the new files with their next save.
	if ctx.Err() != nil || (failed > 0 && done == 0) {
		s.log.Warn("configuration upgrade not done; tried again at the next start", "failed", failed)
		return
	}
	if failed > 0 {
		s.log.Warn("configuration upgrade: some accounts or sites failed", "failed", failed)
	}
	if err := s.store.SetSetting(ctx, settingConfGen, confGen); err != nil {
		s.log.Warn("configuration upgrade", "err", err)
		return
	}
	s.log.Info("configuration upgraded", "generation", confGen)
}
