package helper

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"regexp"
	"strings"

	"github.com/max-zit/hostzit/internal/hosting"
)

// A database dump made with --routines --triggers names the owner of every
// view, trigger, routine and event: DEFINER=`user`@`host`. The temporary
// user that loads a dump may create objects only for itself, so such a
// dump fails with ERROR 1227 half-way. dumpDefiners reads a dump once
// (streaming, plain or gzip) and lists those owners, so the restore can
// decide before anything is loaded:
//   - no owners: the temporary user as before;
//   - only users of this account: the temporary user may also name them as
//     owners (SET USER) for this one load;
//   - anyone else (root, another account): refused.
//
// Lines that switch to another database (USE, \u, connect, CREATE
// DATABASE) are refused too: a dump of one database never has them.

// dumpDefiner is one DEFINER of a dump.
type dumpDefiner struct{ User, Host string }

// dumpScan is what dumpDefiners found.
type dumpScan struct {
	Definers []dumpDefiner
	// Refused says why the dump cannot be loaded at all ("" = fine).
	Refused string
}

// dumpLineLimit: a statement line longer than this (outside INSERT data)
// cannot be checked and the dump is refused.
const dumpLineLimit = 16 << 20

var (
	definerRE = regexp.MustCompile("(?i)\\bDEFINER\\s*=\\s*")
	// a quoted or bare name, then @, then a quoted or bare host
	definerValRE  = regexp.MustCompile("^(?:`((?:[^`]|``)*)`|'((?:[^'\\\\]|\\\\.|'')*)'|([A-Za-z0-9_$.-]+))\\s*@\\s*(?:`((?:[^`]|``)*)`|'((?:[^'\\\\]|\\\\.|'')*)'|([A-Za-z0-9_$.%-]+))")
	currentUserRE = regexp.MustCompile(`(?i)^CURRENT_USER(\s*\(\s*\))?`)
)

// dumpDefiners reads a dump to the end.
func dumpDefiners(r io.Reader) (dumpScan, error) {
	br := bufio.NewReaderSize(r, 64<<10)
	if head, err := br.Peek(2); err == nil && head[0] == 0x1f && head[1] == 0x8b {
		zr, err := gzip.NewReader(br)
		if err != nil {
			return dumpScan{}, err
		}
		defer func() { _ = zr.Close() }()
		br = bufio.NewReaderSize(zr, 64<<10)
	}
	var res dumpScan
	seen := map[dumpDefiner]bool{}
	var line []byte
	data := false // the current line is INSERT data: skipped
	first := true // at the start of a line
	for {
		chunk, err := br.ReadSlice('\n')
		if first && len(chunk) > 0 {
			data = bytes.HasPrefix(chunk, []byte("INSERT INTO "))
		}
		end := len(chunk) > 0 && chunk[len(chunk)-1] == '\n'
		if !data {
			if len(line)+len(chunk) > dumpLineLimit {
				res.Refused = "a statement in the dump is too long to be checked"
				return res, nil
			}
			line = append(line, chunk...)
		}
		first = end
		if end || (err != nil && !errors.Is(err, bufio.ErrBufferFull)) {
			if !data && len(line) > 0 {
				if why := checkDumpLine(line, &res, seen); why != "" {
					res.Refused = why
					return res, nil
				}
			}
			line, data = line[:0], false
		}
		if err != nil {
			if errors.Is(err, bufio.ErrBufferFull) {
				continue
			}
			if errors.Is(err, io.EOF) {
				return res, nil
			}
			return res, err
		}
	}
}

// checkDumpLine notes the DEFINERs of one line and answers why the line
// is not allowed ("" = fine).
func checkDumpLine(line []byte, res *dumpScan, seen map[dumpDefiner]bool) string {
	s := strings.TrimSpace(string(line))
	low := strings.ToLower(s)
	for _, p := range []string{"use ", "use\t", "use`", `\u`, `\r`, "connect ", "connect\t", "create database", "create schema", "/*!40000 use ", "/*!32312 use "} {
		if strings.HasPrefix(low, p) || low == strings.TrimSpace(p) {
			return "the dump switches to another database (" + clip(s, 60) + ")"
		}
	}
	for _, loc := range definerRE.FindAllStringIndex(s, -1) {
		rest := s[loc[1]:]
		if currentUserRE.MatchString(rest) {
			continue // the loading user itself
		}
		m := definerValRE.FindStringSubmatch(rest)
		if m == nil {
			return "the dump names an owner that could not be read (" + clip(rest, 60) + ")"
		}
		d := dumpDefiner{User: unquoteDefiner(m[1], m[2], m[3]), Host: unquoteDefiner(m[4], m[5], m[6])}
		if !seen[d] {
			seen[d] = true
			res.Definers = append(res.Definers, d)
		}
	}
	return ""
}

func unquoteDefiner(back, single, bare string) string {
	switch {
	case back != "":
		return strings.ReplaceAll(back, "``", "`")
	case single != "":
		return strings.NewReplacer("''", "'", `\'`, "'", `\\`, `\`).Replace(single)
	}
	return bare
}

func clip(s string, n int) string {
	if len(s) > n {
		return s[:n] + "…"
	}
	return s
}

// tempDBUserRE: the one-request users of the database manager
// (hzq_<account>_<6 hex>, see tempDBUser). Views and triggers made in the
// customer panel are owned by them; they only ever had rights on the
// account's own databases.
var tempDBUserRE = regexp.MustCompile(`^hzq_([a-z][a-z0-9]*)_[0-9a-f]{6}$`)

// ownDefiners answers "" when every DEFINER is a database user of the
// account (or one of its temporary users) at localhost, else why not.
func ownDefiners(account string, defs []dumpDefiner) string {
	for _, d := range defs {
		own := false
		if d.Host == "localhost" {
			if m := tempDBUserRE.FindStringSubmatch(d.User); m != nil {
				own = m[1] == account
			} else {
				own = validDBUserOf(account, d.User)
			}
		}
		if !own {
			return "the dump has views, triggers or routines owned by " + clip(d.User, 64) + "@" + clip(d.Host, 64) +
				", which is not a database user of this account (only the account's own users can be owners)"
		}
	}
	return ""
}

// validDBUserOf: a database user name of the account as dbUser accepts it
// (account names have no _, so the prefix <account>_ is the account's own).
func validDBUserOf(account, user string) bool {
	return hosting.ValidDatabase(account, user) && len(user) <= 80
}

// scanDump runs argv (a program that writes a dump to stdout, such as
// restic dump) and reads its output with dumpDefiners, without keeping it.
func (h *Helper) scanDump(ctx context.Context, argv []string) (dumpScan, error) {
	if o, ok := h.Sys.(*OS); ok && (o.Runner != nil || o.Root != "") {
		out, err := o.Run(ctx, nil, argv[0], argv[1:]...)
		if err != nil {
			return dumpScan{}, fmt.Errorf("%v %s", err, tail(string(out), 200))
		}
		return dumpDefiners(bytes.NewReader(out))
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	c := exec.CommandContext(ctx, argv[0], argv[1:]...) // #nosec G204 -- fixed programs, validated arguments
	c.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C.UTF-8", "HOME=/root"}
	var stderr bytes.Buffer
	c.Stderr = &stderr
	c.WaitDelay = pipeWaitDelay
	out, err := c.StdoutPipe()
	if err != nil {
		return dumpScan{}, err
	}
	if err := c.Start(); err != nil {
		return dumpScan{}, err
	}
	res, rerr := dumpDefiners(out)
	if res.Refused != "" || rerr != nil {
		cancel() // the rest is not needed
		_ = c.Wait()
		return res, rerr
	}
	if err := c.Wait(); err != nil {
		return res, fmt.Errorf("%v %s", err, tail(stderr.String(), 200))
	}
	return res, nil
}
