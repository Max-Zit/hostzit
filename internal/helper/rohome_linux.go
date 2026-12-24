//go:build linux

package helper

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"

	"golang.org/x/sys/unix"
)

// RunReadOnlyHome is the subcommand backup-ro-exec: it bind-mounts the
// home read-only and with nosymfollow over itself and then replaces
// itself with the program (see rohome.go). It must already run in a mount
// namespace of its own (unshare --mount --propagation private).
func RunReadOnlyHome(args []string) error {
	home, argv, err := roHomeParse(args)
	if err != nil {
		return err
	}
	// never in the namespace of the caller (the helper) or of the server:
	// there the home would stay read-only for everybody
	self, err := os.Readlink("/proc/self/ns/mnt")
	if err != nil {
		return fmt.Errorf("%s: %w", roHomeCmd, err)
	}
	for _, pid := range []int{os.Getppid(), 1} {
		other, err := os.Readlink("/proc/" + strconv.Itoa(pid) + "/ns/mnt")
		if err != nil || other == self {
			return errors.New(roHomeCmd + ": must run in a mount namespace of its own (unshare --mount)")
		}
	}
	// /home and the home's own entry belong to root: the home cannot be
	// swapped for a link between this check and the mount
	if fi, err := os.Lstat(home); err != nil {
		return err
	} else if !fi.IsDir() {
		return fmt.Errorf("%s: %s is not a folder", roHomeCmd, home)
	}
	// nothing done here may reach the server's mounts
	if err := unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, ""); err != nil {
		return fmt.Errorf("%s: private mounts: %w", roHomeCmd, err)
	}
	if err := unix.Mount(home, home, "", unix.MS_BIND, ""); err != nil {
		return fmt.Errorf("%s: bind %s: %w", roHomeCmd, home, err)
	}
	flags := uintptr(unix.MS_BIND | unix.MS_REMOUNT | unix.MS_RDONLY | unix.MS_NOSUID | unix.MS_NODEV | unix.MS_NOEXEC | unix.MS_NOSYMFOLLOW)
	if err := unix.Mount("", home, "", flags, ""); err != nil {
		if errors.Is(err, unix.EINVAL) {
			return errNoSymFollow
		}
		return fmt.Errorf("%s: remount %s: %w", roHomeCmd, home, err)
	}
	// kernels before 5.10 ignore the unknown flag without an error: the
	// mount must show it
	f, err := os.Open("/proc/self/mountinfo")
	if err != nil {
		return fmt.Errorf("%s: %w", roHomeCmd, err)
	}
	err = roHomeCheck(f, home, filepath.EvalSymlinks)
	_ = f.Close()
	if err != nil {
		return err
	}
	prog, err := exec.LookPath(argv[0])
	if err != nil {
		return fmt.Errorf("%s: %w", roHomeCmd, err)
	}
	return unix.Exec(prog, argv, os.Environ()) // #nosec G204 -- the helper's own command line (rbackupRun)
}
