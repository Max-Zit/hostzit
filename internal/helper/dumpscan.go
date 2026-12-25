package helper

import (
	"bytes"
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
// (streaming, plain SQL only) and lists those owners, so the restore can
// decide before anything is loaded:
//   - no owners: the temporary user as before;
//   - only users of this account: the temporary user may also name them as
//     owners (SET USER) for this one load;
//   - anyone else (root, another account): refused.
//
// Every byte of the dump is searched, also the data of INSERT lines and
// lines of any length (in chunks that overlap, so a clause cut by a chunk
// boundary is still found). The word DEFINER followed by = (with blanks,
// line breaks or comments between) counts as a clause wherever it stands:
// such text in the data of a table refuses the dump too, which is rare and
// on the safe side. A clause whose owner cannot be read refuses the dump.
//
// Lines that switch to another database (USE, \u, connect, CREATE
// DATABASE) are refused too: a dump of one database never has them.
// Compressed dumps are refused: the loader would get other bytes than the
// ones checked here.

// dumpDefiner is one DEFINER of a dump.
type dumpDefiner struct{ User, Host string }

// dumpScan is what dumpDefiners found.
type dumpScan struct {
	Definers []dumpDefiner
	// Refused says why the dump cannot be loaded at all ("" = fine).
	Refused string
}

const (
	// dumpChunk is read at a time.
	dumpChunk = 256 << 10
	// dumpOverlap: the end of a chunk that is searched again with the next.
	dumpOverlap = 4 << 10
	// dumpValueRoom: bytes after DEFINER= wanted before the owner is read
	// (a quoted user and host are far shorter); at the end of the dump
	// whatever is left.
	dumpValueRoom = 2 << 10
	// dumpClauseLimit: a clause (with its comments) longer than this
	// cannot be checked and the dump is refused.
	dumpClauseLimit = 64 << 10
	// dumpPrefix: the start of a line that is checked for USE and the like.
	dumpPrefix = 64
)

// quoted names: `back“tick`, 'single', "double"
const (
	definerBQ = "`((?:[^`]|``)*)`"
	definerSQ = `'((?:[^'\\]|\\.|'')*)'`
	definerDQ = `"((?:[^"\\]|\\.|"")*)"`
)

var (
	definerWordRE = regexp.MustCompile(`(?i)\bDEFINER\b`)
	// a quoted or bare name, then @, then a quoted or bare host
	definerValRE = regexp.MustCompile(`^(?:` + definerBQ + `|` + definerSQ + `|` + definerDQ + `|([A-Za-z0-9_$.-]+))\s*@\s*(?:` +
		definerBQ + `|` + definerSQ + `|` + definerDQ + `|([A-Za-z0-9_$.%-]+))`)
	currentUserRE = regexp.MustCompile(`(?i)^CURRENT_USER(\s*\(\s*\))?`)
)

// dumpDefiners reads a dump to the end.
func dumpDefiners(r io.Reader) (dumpScan, error) {
	var res dumpScan
	seen := map[dumpDefiner]bool{}
	lines := lineStarts{collecting: true}
	chunk := make([]byte, dumpChunk)
	buf := make([]byte, 0, dumpChunk+dumpClauseLimit+dumpOverlap)
	var prev byte // the byte just before buf (0: none)
	skip := 0     // matches that start before this offset of buf were handled
	first := true
	for {
		n, err := io.ReadFull(r, chunk)
		eof := errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)
		if err != nil && !eof {
			return res, err
		}
		if first && n >= 2 && chunk[0] == 0x1f && chunk[1] == 0x8b {
			res.Refused = "the dump is compressed (gzip); only plain SQL dumps are restored here"
			return res, nil
		}
		first = false
		if why := lines.feed(chunk[:n]); why != "" {
			res.Refused = why
			return res, nil
		}
		buf = append(buf, chunk[:n]...)
		keep, lastEnd := -1, 0
		for _, loc := range definerWordRE.FindAllIndex(buf, -1) {
			if loc[0] < skip || (loc[0] == 0 && isWordByte(prev)) {
				continue
			}
			d, kind := parseDefinerClause(buf[loc[1]:], eof)
			if kind == clauseNeedMore {
				keep = loc[0]
				break
			}
			lastEnd = loc[1]
			switch kind {
			case clauseUnreadable:
				res.Refused = "the dump names an owner that could not be read (" + clip(string(buf[loc[0]:min(len(buf), loc[0]+60)]), 60) + ")"
				return res, nil
			case clauseOwner:
				if !seen[d] {
					seen[d] = true
					res.Definers = append(res.Definers, d)
				}
			}
		}
		if eof {
			if why := lines.end(); why != "" {
				res.Refused = why
			}
			return res, nil
		}
		// the next buffer starts with the overlap, or with a clause that
		// needs the bytes still to come
		from := max(0, len(buf)-dumpOverlap)
		skip = max(0, lastEnd-from)
		if keep >= 0 {
			if len(buf)-keep > dumpClauseLimit {
				res.Refused = "the dump has a DEFINER clause that is too long to be checked"
				return res, nil
			}
			from, skip = keep, 0
		}
		if from > 0 {
			prev = buf[from-1]
		}
		buf = append(buf[:0], buf[from:]...)
	}
}

// isWordByte: a byte of \w (what \b of definerWordRE looks at).
func isWordByte(c byte) bool {
	return c == '_' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

const (
	clauseNone       = iota // the word without "=" after it (SQL SECURITY DEFINER, a column name)
	clauseCurrent           // DEFINER=CURRENT_USER: the loading user itself
	clauseOwner             // DEFINER=user@host
	clauseUnreadable        // DEFINER= followed by something that is not an owner
	clauseNeedMore          // the clause goes on after the bytes at hand
)

// parseDefinerClause reads what follows the word DEFINER (b starts right
// after it); eof: b ends where the dump ends.
func parseDefinerClause(b []byte, eof bool) (dumpDefiner, int) {
	i, more := skipSQLGap(b, 0)
	if more && !eof {
		return dumpDefiner{}, clauseNeedMore
	}
	if i >= len(b) || b[i] != '=' {
		return dumpDefiner{}, clauseNone
	}
	i, more = skipSQLGap(b, i+1)
	if more && !eof {
		return dumpDefiner{}, clauseNeedMore
	}
	rest := b[i:]
	if !eof && len(rest) < dumpValueRoom {
		return dumpDefiner{}, clauseNeedMore
	}
	if currentUserRE.Match(rest) {
		return dumpDefiner{}, clauseCurrent
	}
	m := definerValRE.FindSubmatch(rest)
	if m == nil {
		return dumpDefiner{}, clauseUnreadable
	}
	return dumpDefiner{User: unquoteDefiner(string(m[1]), string(m[2]), string(m[3]), string(m[4])),
		Host: unquoteDefiner(string(m[5]), string(m[6]), string(m[7]), string(m[8]))}, clauseOwner
}

// skipSQLGap skips blanks, line breaks and comments from b[i] on: /* … */,
// the openers and ends of versioned comments (/*!50013 … */, /*M!100100),
// -- and # to the end of the line. more: the gap may go on after b.
func skipSQLGap(b []byte, i int) (int, bool) {
	for {
		for i < len(b) && (b[i] == ' ' || b[i] == '\t' || b[i] == '\n' || b[i] == '\r' || b[i] == '\f' || b[i] == '\v') {
			i++
		}
		rest := b[i:]
		switch {
		case len(rest) == 0:
			return i, true
		case bytes.HasPrefix(rest, []byte("*/")):
			i += 2
		case bytes.HasPrefix(rest, []byte("/*")):
			if len(rest) < 4 {
				return i, true
			}
			k := 2
			switch {
			case rest[2] == 'M' && rest[3] == '!':
				k = 4
			case rest[2] == '!':
				k = 3
			default:
				end := bytes.Index(rest[2:], []byte("*/"))
				if end < 0 {
					return i, true
				}
				i += 2 + end + 2
				continue
			}
			for k < len(rest) && rest[k] >= '0' && rest[k] <= '9' {
				k++
			}
			if k >= len(rest) {
				return i, true
			}
			i += k
		case rest[0] == '#' || bytes.HasPrefix(rest, []byte("-- ")) || bytes.HasPrefix(rest, []byte("--\t")):
			end := bytes.IndexByte(rest, '\n')
			if end < 0 {
				return i, true
			}
			i += end + 1
		case len(rest) < 3 && (rest[0] == '/' || rest[0] == '*' || rest[0] == '-'):
			return i, true // maybe a comment that goes on
		default:
			return i, false
		}
	}
}

// lineStarts checks the start of every line of a dump (the first
// dumpPrefix bytes after leading blanks).
type lineStarts struct {
	collecting bool // within the first bytes of a line
	pre        []byte
}

func (l *lineStarts) feed(b []byte) string {
	for len(b) > 0 {
		if !l.collecting {
			i := bytes.IndexByte(b, '\n')
			if i < 0 {
				return ""
			}
			b = b[i+1:]
			l.collecting, l.pre = true, l.pre[:0]
			continue
		}
		c := b[0]
		b = b[1:]
		switch {
		case c == '\n':
			if why := l.check(); why != "" {
				return why
			}
			l.pre = l.pre[:0]
		case len(l.pre) == 0 && (c == ' ' || c == '\t' || c == '\r'):
		default:
			l.pre = append(l.pre, c)
			if len(l.pre) >= dumpPrefix {
				if why := l.check(); why != "" {
					return why
				}
				l.collecting = false
			}
		}
	}
	return ""
}

// end checks a last line without a line break.
func (l *lineStarts) end() string {
	if l.collecting && len(l.pre) > 0 {
		return l.check()
	}
	return ""
}

// check answers why a line that starts with l.pre is not allowed.
func (l *lineStarts) check() string {
	s := strings.TrimRight(string(l.pre), " \t\r")
	low := strings.ToLower(s)
	for _, p := range []string{"use ", "use\t", "use`", `\u`, `\r`, "connect ", "connect\t", "create database", "create schema", "/*!40000 use ", "/*!32312 use "} {
		if strings.HasPrefix(low, p) || low == strings.TrimSpace(p) {
			return "the dump switches to another database (" + clip(s, 60) + ")"
		}
	}
	return ""
}

func unquoteDefiner(back, single, double, bare string) string {
	switch {
	case back != "":
		return strings.ReplaceAll(back, "``", "`")
	case single != "":
		return strings.NewReplacer("''", "'", `\'`, "'", `\\`, `\`).Replace(single)
	case double != "":
		return strings.NewReplacer(`""`, `"`, `\"`, `"`, `\\`, `\`).Replace(double)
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
	return h.scanDumpEnv(ctx, nil, argv)
}

// scanDumpEnv is scanDump with more environment variables (resticEnv).
func (h *Helper) scanDumpEnv(ctx context.Context, env, argv []string) (dumpScan, error) {
	var res dumpScan
	err := h.streamCmdEnv(ctx, env, argv, func(r io.Reader) (bool, error) {
		var err error
		res, err = dumpDefiners(r)
		return res.Refused != "" || err != nil, err
	})
	return res, err
}

// streamCmd runs argv and hands its output to consume as it comes, without
// keeping it; consume answers stop when it needs no more (the program is
// then ended, and its exit is not an error).
func (h *Helper) streamCmd(ctx context.Context, argv []string, consume func(io.Reader) (stop bool, err error)) error {
	return h.streamCmdEnv(ctx, nil, argv, consume)
}

// streamCmdEnv is streamCmd with more environment variables (resticEnv).
func (h *Helper) streamCmdEnv(ctx context.Context, env, argv []string, consume func(io.Reader) (stop bool, err error)) error {
	if o, ok := h.Sys.(*OS); ok && (o.Runner != nil || o.Root != "") {
		out, err := o.RunEnv(ctx, env, nil, argv[0], argv[1:]...)
		if err != nil {
			return fmt.Errorf("%v %s", err, tail(string(out), 200))
		}
		_, err = consume(bytes.NewReader(out))
		return err
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	c := exec.CommandContext(ctx, argv[0], argv[1:]...) // #nosec G204 -- fixed programs, validated arguments
	c.Env = append([]string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C.UTF-8", "HOME=/root"}, env...)
	var stderr bytes.Buffer
	c.Stderr = &stderr
	c.WaitDelay = pipeWaitDelay
	out, err := c.StdoutPipe()
	if err != nil {
		return err
	}
	if err := c.Start(); err != nil {
		return err
	}
	stop, cerr := consume(out)
	if stop || cerr != nil {
		cancel() // the rest is not needed
		_ = c.Wait()
		return cerr
	}
	if err := c.Wait(); err != nil {
		return fmt.Errorf("%v %s", err, tail(stderr.String(), 200))
	}
	return nil
}
