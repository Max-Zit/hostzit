package helper

import (
	"errors"
	"io/fs"
	"os"
	"strings"

	"github.com/max-zit/hostzit/internal/hosting"
)

// The PHP-FPM master of an account writes its log to
// ~/logs/phpXX-fpm.log (hosting.FPMConf), opened by FPM as the account
// when it starts. The account owns ~/logs: a FIFO there (or a link to
// one) makes the open block until someone reads, so the start of PHP-FPM
// would hang for systemd's whole start timeout inside account.apply,
// which holds the configuration lock (D26). Before PHP-FPM is
// (re)started, anything at that name that is not a regular file or a
// folder is replaced by a fresh empty regular file of the account.
// A folder makes FPM fail at once (no hang) and is left alone.

// fpmLogName is the master's log of a PHP version, relative to the home.
func fpmLogName(version string) string {
	return "logs/php" + strings.ReplaceAll(version, ".", "") + "-fpm.log"
}

// fpmLogReady makes sure the FPM log of an account's PHP version is not a
// FIFO, socket, device or link. It works below the home through os.Root
// (no link leads out of it) and answers whether it replaced something.
func (h *Helper) fpmLogReady(account string, uid int, version string) (bool, error) {
	if err := hosting.ValidAccount(account); err != nil {
		return false, err
	}
	if !hosting.ValidPHPVersion(version) {
		return false, errors.New("invalid PHP version")
	}
	root, err := os.OpenRoot(h.realPath(hosting.HomeDir(account)))
	if err != nil {
		return false, nil // no home yet: FPM creates its log later
	}
	defer root.Close()
	// ~/logs itself may be a link: os.Root follows it only inside the
	// home, and FPM (as the account, in its cage) sees the same file
	name := fpmLogName(version)
	fi, err := root.Lstat(name)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	if fi.Mode().IsRegular() || fi.IsDir() {
		return false, nil
	}
	if err := root.Remove(name); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return false, err
	}
	f, err := root.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY|noFollowFile, 0o600)
	if err != nil {
		// made again meanwhile: the account's own doing, reported
		return true, err
	}
	defer f.Close()
	if err := f.Chown(uid, uid); err != nil {
		if o, ok := h.Sys.(*OS); ok && o.Root == "" {
			return true, err
		}
		// tests (a test root, no root rights): the owner is not checked
	}
	return true, nil
}
