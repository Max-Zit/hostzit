package web

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/max-zit/hostzit/internal/helper"
	"github.com/max-zit/hostzit/internal/store"
)

// What a deleted customer or a finished import leaves behind: DNS zones a
// failed delete kept on the DNS server, restore points, archives in the
// import folder. The hourly round cleans up what HostZit can prove it
// made and only reports the rest.

const (
	// settingZoneDeletes: zones of deleted customers the DNS server did
	// not remove ([]queuedZone); tried again every hour
	settingZoneDeletes = "dns.delete_queue"
	// settingOrphanZones: zones on the DNS server HostZit does not know
	// ([]string, the admin overview shows them)
	settingOrphanZones = "dns.orphans"
)

type queuedZone struct {
	Name  string `json:"name"`
	Tries int    `json:"tries"`
	Error string `json:"error,omitempty"`
}

// zoneQueueMu guards the delete queue (read, changed and written back).
var zoneQueueMu sync.Mutex

// queueZoneDelete remembers a zone of a deleted customer that the DNS
// server did not remove. Only zones HostZit made and deletes itself come
// here, so the retry never touches zones made by hand on the DNS server.
func (s *Server) queueZoneDelete(ctx context.Context, name string) {
	zoneQueueMu.Lock()
	defer zoneQueueMu.Unlock()
	var q []queuedZone
	_ = s.store.GetSetting(ctx, settingZoneDeletes, &q)
	if slices.ContainsFunc(q, func(z queuedZone) bool { return z.Name == name }) {
		return
	}
	q = append(q, queuedZone{Name: name})
	if err := s.store.SetSetting(context.WithoutCancel(ctx), settingZoneDeletes, q); err != nil {
		s.log.Warn("left-over zone not remembered", "zone", name, "err", err)
	}
}

// retryZoneDeletes deletes the remembered zones on the DNS server. A zone
// that is in HostZit again (added anew, or the account's delete stopped
// before the customer was gone) is no leftover and leaves the queue.
func (s *Server) retryZoneDeletes(ctx context.Context) {
	zoneQueueMu.Lock()
	defer zoneQueueMu.Unlock()
	var q []queuedZone
	if err := s.store.GetSetting(ctx, settingZoneDeletes, &q); err != nil || len(q) == 0 {
		return
	}
	var keep []queuedZone
	for _, z := range q {
		if _, err := s.store.ZoneByName(ctx, z.Name); err == nil {
			continue
		} else if !errors.Is(err, store.ErrNotFound) {
			keep = append(keep, z)
			continue
		}
		if err := s.call(ctx, "system", "dns.delete", map[string]any{"zone": z.Name}, nil); err != nil {
			z.Tries++
			z.Error = storeErr(err)
			keep = append(keep, z)
			continue
		}
		// added again just now: the delete took it off the DNS server too
		if again, err := s.store.ZoneByName(ctx, z.Name); err == nil {
			_ = s.applyZone(ctx, "system", again)
			continue
		}
		s.log.Info("zone of a deleted customer removed from the DNS server", "zone", z.Name, "tries", z.Tries+1)
		_ = s.store.Audit(ctx, "system", "local", "dns.delete", "zone:"+z.Name, "zone of a deleted customer removed from the DNS server (it failed at the delete)")
	}
	if err := s.store.SetSetting(ctx, settingZoneDeletes, keep); err != nil {
		s.log.Warn("left-over zones not saved", "err", err)
	}
}

// checkOrphanZones compares the DNS server's primary zones with HostZit's:
// zones HostZit does not know are only reported (admin overview). They
// may be left over from an older version, or made by hand on purpose:
// HostZit cannot prove they are its own, so it never deletes them.
func (s *Server) checkOrphanZones(ctx context.Context) {
	var zones []helper.DNSZone
	if err := s.call(ctx, "system", "dns.zones", struct{}{}, &zones); err != nil {
		return // no DNS server here (or it does not answer now): keep the last list
	}
	ours, err := s.store.Zones(ctx, 0)
	if err != nil {
		return
	}
	known := map[string]bool{}
	for _, z := range ours {
		known[z.Name] = true
	}
	zoneQueueMu.Lock()
	var q []queuedZone
	_ = s.store.GetSetting(ctx, settingZoneDeletes, &q)
	zoneQueueMu.Unlock()
	for _, z := range q {
		known[z.Name] = true // being removed already
	}
	orphans := []string{}
	for _, z := range zones {
		primary := z.Kind == "Master" || z.Kind == "Primary" || z.Kind == "Native"
		if !primary || z.Catalog || known[z.Name] {
			continue
		}
		orphans = append(orphans, z.Name)
	}
	slices.Sort(orphans)
	if len(orphans) > 50 {
		orphans = append(orphans[:50], "…")
	}
	_ = s.store.SetSetting(ctx, settingOrphanZones, orphans)
}

// orphanZones is the last list of checkOrphanZones.
func (s *Server) orphanZones(ctx context.Context) []string {
	var l []string
	_ = s.store.GetSetting(ctx, settingOrphanZones, &l)
	return l
}

// dropRestorePoints removes the restore points of a deleted customer in
// the background (a job; pruning the repository can take long). When it
// fails they stay hidden from a new customer with the same name (rbOwner)
// and the job shows the error.
func (s *Server) dropRestorePoints(by string, c *store.Customer) {
	ctx := context.Background()
	rb := s.remoteBackup(ctx)
	if c.UUID == "" || rb.Dest.Type == "" {
		return
	}
	d, err := s.openDest(rb)
	if err != nil {
		return
	}
	name, uuid := c.Username, c.UUID
	if _, err := s.runJob("backup.drop", nil, name, func(ctx context.Context) error {
		err := s.call(ctx, by, "rbackup.drop", map[string]any{"dest": d, "account": name, "customer": uuid}, nil)
		if err != nil {
			// the hourly clean-up tries again until it works
			s.queueDrop(context.WithoutCancel(ctx), queuedDrop{Account: name, Customer: uuid, Tries: 1, Error: storeErr(err)})
		}
		return err
	}); err != nil {
		s.queueDrop(ctx, queuedDrop{Account: name, Customer: uuid, Error: storeErr(err)})
		s.log.Warn("restore points of a deleted customer not removed", "account", name, "err", err)
	}
}

// settingDropQueue: restore points of deleted customers whose removal
// failed ([]queuedDrop); tried again every hour until it works.
const settingDropQueue = "rbackup.drop_queue"

// dropQueueMax: entries kept at most (the oldest go first).
const dropQueueMax = 500

type queuedDrop struct {
	Account  string `json:"account"`
	Customer string `json:"customer"` // the deleted customer's UUID
	Tries    int    `json:"tries"`
	Error    string `json:"error,omitempty"`
}

// dropQueueMu guards the drop queue; dropsRunning keeps two hourly rounds
// from removing the same restore points at once (a prune takes long).
var (
	dropQueueMu  sync.Mutex
	dropsRunning atomic.Bool
)

// queueDrop remembers restore points of a deleted customer that could not
// be removed.
func (s *Server) queueDrop(ctx context.Context, d queuedDrop) {
	dropQueueMu.Lock()
	defer dropQueueMu.Unlock()
	var q []queuedDrop
	_ = s.store.GetSetting(ctx, settingDropQueue, &q)
	if slices.ContainsFunc(q, func(x queuedDrop) bool { return x.Customer == d.Customer }) {
		return
	}
	q = append(q, d)
	if len(q) > dropQueueMax {
		q = q[len(q)-dropQueueMax:]
	}
	if err := s.store.SetSetting(ctx, settingDropQueue, q); err != nil {
		s.log.Warn("restore points to remove not remembered", "account", d.Account, "err", err)
	}
}

// retryDrops removes the remembered restore points of deleted customers.
// Without a backup destination (backups switched off) they wait.
func (s *Server) retryDrops(ctx context.Context) {
	if !dropsRunning.CompareAndSwap(false, true) {
		return
	}
	defer dropsRunning.Store(false)
	dropQueueMu.Lock()
	var q []queuedDrop
	_ = s.store.GetSetting(ctx, settingDropQueue, &q)
	dropQueueMu.Unlock()
	if len(q) == 0 {
		return
	}
	rb := s.remoteBackup(ctx)
	if rb.Dest.Type == "" {
		return
	}
	dest, err := s.openDest(rb)
	if err != nil {
		return
	}
	done := map[string]bool{}
	failed := map[string]string{}
	for _, d := range q {
		if ctx.Err() != nil {
			break
		}
		cctx, cancel := context.WithTimeout(ctx, helper.OpTimeout("rbackup.drop"))
		err := s.call(cctx, "system", "rbackup.drop", map[string]any{"dest": dest, "account": d.Account, "customer": d.Customer}, nil)
		cancel()
		if err != nil {
			failed[d.Customer] = storeErr(err)
			continue
		}
		done[d.Customer] = true
		_ = s.store.Audit(ctx, "system", "local", "backup.drop", "customer:"+d.Account, "restore points of the deleted customer removed (it failed at the delete)")
	}
	// written back under the lock: entries queued meanwhile stay
	dropQueueMu.Lock()
	defer dropQueueMu.Unlock()
	var now []queuedDrop
	_ = s.store.GetSetting(ctx, settingDropQueue, &now)
	keep := now[:0]
	for _, d := range now {
		if done[d.Customer] {
			continue
		}
		if e, ok := failed[d.Customer]; ok {
			d.Tries++
			d.Error = e
		}
		keep = append(keep, d)
	}
	if err := s.store.SetSetting(context.WithoutCancel(ctx), settingDropQueue, keep); err != nil {
		s.log.Warn("restore points to remove not saved", "err", err)
	}
}

// finishImport removes an archive from the import folder after it was
// imported without notes: it holds a whole account (mail, database
// dumps). With notes (something was not imported) it stays, so the
// administrator can look into it, until the age clean-up removes it. The
// answer is added to the audit entry.
func (s *Server) finishImport(ctx context.Context, by, file string, rep *ImportReport) string {
	if rep != nil && len(rep.Notes) > 0 {
		return fmt.Sprintf(". The archive stays in the import folder for %d days because of the notes.", helper.ImportKeepDays)
	}
	cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Minute)
	defer cancel()
	if err := s.call(cctx, by, "import.delete", map[string]string{"file": file}, nil); err != nil {
		s.log.Warn("imported archive not deleted", "file", file, "err", err)
		return ". The archive could not be deleted from the import folder: " + storeErr(err)
	}
	return ". The archive was deleted from the import folder."
}

// leftoverRound is the hourly clean-up.
func (s *Server) leftoverRound(ctx context.Context) {
	s.retryZoneDeletes(ctx)
	s.checkOrphanZones(ctx)
	s.retryDrops(ctx)
	// archives in the import folder are kept for helper.ImportKeepDays
	_ = s.call(ctx, "system", "import.prune", map[string]int{"days": helper.ImportKeepDays}, nil)
}

func init() {
	adminExtra = append(adminExtra, func(s *Server, mux *http.ServeMux, app, write, admin func(string, http.HandlerFunc)) {
		admin("POST /import/delete", s.handleImportDelete)
	})
}

// handleImportDelete removes an archive from the import folder.
func (s *Server) handleImportDelete(w http.ResponseWriter, r *http.Request) {
	file := r.FormValue("file")
	if err := s.call(r.Context(), actor(r), "import.delete", map[string]string{"file": file}, nil); err != nil {
		s.redirectErr(w, r, "/import", storeErr(err))
		return
	}
	s.audit(r, "import.delete", "server", "archive %s deleted from the import folder", file)
	s.redirect(w, r, "/import", "Deleted.")
}

// undoImport removes the account a HostZit import made when the import
// failed before anything of the archive was moved into it (unpacking ran
// out of time or disk space): the account name is free again and the
// next try can start, as for a failed cPanel import. A failure later on
// keeps the account with what was imported. Returns cause.
func (s *Server) undoImport(ctx context.Context, by string, c *store.Customer, cause error) error {
	// with a time of its own: the import's may be over (OpTimeout)
	dctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Minute)
	defer cancel()
	if err := s.deleteAccount(dctx, by, c); err != nil {
		s.log.Warn("failed import: account not removed", "account", c.Username, "err", err)
		return fmt.Errorf("%w (the account %s it made could not be removed again: %v)", cause, c.Username, err)
	}
	return fmt.Errorf("%w (the account %s it made was removed again, so the import can be started once more)", cause, c.Username)
}
