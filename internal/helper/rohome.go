package helper

import (
	"bufio"
	"errors"
	"io"
	"strings"

	"github.com/max-zit/hostzit/internal/hosting"
)

// Backups read an account's home as root (restic must read every file and
// keep owners and modes). A customer could swap a folder of the home for
// a link to /etc, /root or HostZit's keys at the moment restic opens it,
// and the target would land in the customer's own restore point. So
// restic runs in a mount namespace of its own (unshare), where the home
// is bind-mounted over itself read-only and with nosymfollow: no path
// below it follows a link any more (Linux 5.10 and later), while links
// are still read and stored as links. The paths stay the same, so restore
// points made before and after look alike.
//
// The command is
//
//	unshare --mount --propagation private -- hostzit-helper backup-ro-exec HOME -- PROGRAM ARGS…
//
// and backup-ro-exec (RunReadOnlyHome) makes the mount and then replaces
// itself with the program. It refuses to run in the server's own mount
// namespace and when the kernel does not apply nosymfollow (fail closed:
// no backup is better than one that can leak the server's secrets).

// roHomeCmd is the helper's subcommand that makes the mount.
const roHomeCmd = "backup-ro-exec"

// roHomeArgv is the command prefix that runs a program with a read-only,
// nosymfollow view of home; the program and its arguments follow.
func (h *Helper) roHomeArgv(home string) []string {
	return []string{"unshare", "--mount", "--propagation", "private", "--", h.HelperBin, roHomeCmd, home, "--"}
}

// errNoSymFollow: the kernel cannot make a mount that follows no links.
var errNoSymFollow = errors.New("the kernel of this server cannot mount the home without following links (nosymfollow needs Linux 5.10 or newer, as in Debian 12 and 13); backups are refused, because restic would read the home as root")

// roHomeParse splits the arguments of backup-ro-exec: HOME -- PROGRAM ARGS…
func roHomeParse(args []string) (string, []string, error) {
	if len(args) < 3 || args[1] != "--" {
		return "", nil, errors.New("usage: hostzit-helper " + roHomeCmd + " HOME -- PROGRAM [ARGS…]")
	}
	home := args[0]
	name, ok := strings.CutPrefix(home, "/home/")
	if !ok || hosting.ValidAccount(name) != nil || hosting.HomeDir(name) != home {
		return "", nil, errors.New(roHomeCmd + ": not the home of a hosting account: " + home)
	}
	return home, args[2:], nil
}

// mountOptions returns the options (field 6 of /proc/self/mountinfo) of
// the topmost mount at target, and whether there is one.
func mountOptions(r io.Reader, target string) ([]string, bool) {
	var opts []string
	found := false
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) > 5 && unescapeMountInfo(f[4]) == target {
			// a later line is a mount on top of the earlier ones
			opts, found = strings.Split(f[5], ","), true
		}
	}
	return opts, found
}

// roHomeCheck verifies the read-only view of home after the mount: the
// kernel resolves links in the mount target, so on a server whose /home
// is a link (to /srv/home, say) the mount shows under the resolved path,
// and that is the one looked for. A missing mount still fails.
func roHomeCheck(mountinfo io.Reader, home string, resolve func(string) (string, error)) error {
	real, err := resolve(home)
	if err != nil {
		return errors.New(roHomeCmd + ": the home cannot be resolved: " + err.Error())
	}
	return roHomeVerify(mountinfo, real)
}

// roHomeVerify checks that the mount at home is read-only and follows no links.
func roHomeVerify(mountinfo io.Reader, home string) error {
	opts, ok := mountOptions(mountinfo, home)
	if !ok {
		return errors.New(roHomeCmd + ": the read-only view of the home is missing")
	}
	ro, nosym := false, false
	for _, o := range opts {
		ro = ro || o == "ro"
		nosym = nosym || o == "nosymfollow"
	}
	if !nosym {
		return errNoSymFollow
	}
	if !ro {
		return errors.New(roHomeCmd + ": the view of the home is not read-only")
	}
	return nil
}

func unescapeMountInfo(s string) string {
	return strings.NewReplacer(`\040`, " ", `\011`, "\t", `\012`, "\n", `\134`, `\`).Replace(s)
}
