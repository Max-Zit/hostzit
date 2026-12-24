package helper

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"regexp"
	"strings"
)

// A move or a cPanel import loads a dump the customer wrote, and a dump of
// mariadb-dump --routines --triggers names an owner (DEFINER) for every
// view, trigger, routine and event. The loader may not name owners (no
// SET USER, nothing runs as root), so such a dump used to be refused as a
// whole, and a database with a single trigger arrived empty.
//
// filterDumpObjects copies a dump and leaves out exactly the objects with
// owners, in the forms mariadb-dump and mysqldump write them:
//
//   - a view: its stand-in at the place of the table (/*!50001 CREATE VIEW
//     `v` AS SELECT 1 AS ... */; or, older, /*!50001 CREATE TABLE `v` (...)
//     */;) and its final structure, the three parts
//     /*!50001 CREATE ALGORITHM=... */
//     /*!50013 DEFINER=`u`@`h` SQL SECURITY ... */
//     /*!50001 VIEW `v` AS ... */;
//   - triggers, routines and events: the block between a line
//     "DELIMITER ;;" and a line "DELIMITER ;", when every statement in it
//     is the CREATE of such an object with its DEFINER, or one of the
//     /*!50003 SET ... */ lines around them, or DROP EVENT IF EXISTS.
//
// Everything else is copied as it is. The copy is then checked like any
// dump (dumpDefiners): an owner left in it, anywhere and in any form the
// filter did not know, refuses the dump as before. So the filter can only
// take statements out, never let an owner through; a hostile dump that
// fools it loses its own statements, and the loader still has no right to
// name owners. What was left out goes to left (for the administrator to
// recreate by hand) and is named in the result.

// dumpObject is one object a filtered dump left out.
type dumpObject struct{ Kind, Name string }

// String is "trigger `t`" and the like.
func (o dumpObject) String() string { return o.Kind + " " + o.Name }

const (
	// dumpFilterLineBuf: the part of a line that is looked at first; a
	// longer line (an INSERT) is copied through in pieces.
	dumpFilterLineBuf = 64 << 10
	// dumpFilterBlockMax: the most a block or view statement may take
	// before it is copied through unfiltered (and then refused if it has
	// an owner).
	dumpFilterBlockMax = 16 << 20
)

// a name as mariadb-dump writes it, and an owner `user`@`host`
const (
	dfName  = "(`(?:[^`]|``)+`)"
	dfOwner = "`(?:[^`]|``)*`@`(?:[^`]|``)*`"
	// the name of a trigger, routine or event: mariadb-dump writes a
	// trigger's name as its CREATE had it (SHOW CREATE TRIGGER), so it may
	// be bare (tr_orders) or name its database (`shop`.`tr_orders`)
	dfIdent   = "(?:`(?:[^`]|``)+`|[A-Za-z0-9_$]+)"
	dfObjName = "(" + dfIdent + ")(?:\\.(" + dfIdent + "))?"
)

var (
	dfViewCreate = regexp.MustCompile(`^/\*!50001 CREATE ALGORITHM=[A-Z]+ \*/$`)
	dfViewOwner  = regexp.MustCompile(`^/\*!50013 DEFINER=` + dfOwner + ` SQL SECURITY (?:DEFINER|INVOKER) \*/$`)
	dfViewBody   = regexp.MustCompile(`^/\*!50001 VIEW ` + dfName + ` AS `)
	dfStandIn    = regexp.MustCompile(`^/\*!50001 CREATE (?:VIEW|TABLE) ` + dfName + `[ (]`)
	// the CREATE of a trigger, routine or event with its owner, in the
	// forms of mariadb-dump and mysqldump
	dfObject    = regexp.MustCompile(`^(?:CREATE DEFINER=` + dfOwner + ` +|/\*!50003 CREATE\*/ /\*!500(?:17|20) DEFINER=` + dfOwner + `\*/ /\*!50003 |/\*!50106 CREATE\*/ /\*!50117 DEFINER=` + dfOwner + `\*/ /\*!50106 )(?:(?:NOT +)?AGGREGATE +)?(TRIGGER|PROCEDURE|FUNCTION|EVENT) +` + dfObjName + `(?:[\s(]|$)`)
	dfSet       = regexp.MustCompile(`^/\*!5\d{4} SET `)
	dfDropEvent = regexp.MustCompile(`^/\*!50106 DROP EVENT IF EXISTS ` + dfName + ` \*/ *;;$`)
)

// dfUnquote turns `a“b` into a`b.
func dfUnquote(q string) string {
	return strings.ReplaceAll(strings.TrimSuffix(strings.TrimPrefix(q, "`"), "`"), "``", "`")
}

// dfTrim is a line without its line break.
func dfTrim(line []byte) string { return strings.TrimRight(string(line), "\r\n") }

// dumpFilter is the state of one filtered copy.
type dumpFilter struct {
	w, left io.Writer
	out     []dumpObject
	seen    map[dumpObject]bool
	// buf holds the lines of a block or view statement being looked at
	buf  [][]byte
	size int
	err  error
}

func (f *dumpFilter) write(w io.Writer, b []byte) {
	if f.err == nil {
		_, f.err = w.Write(b)
	}
}

func (f *dumpFilter) add(kind, quoted string) {
	o := dumpObject{kind, dfUnquote(quoted)}
	if !f.seen[o] {
		f.seen[o] = true
		f.out = append(f.out, o)
	}
}

// flush copies the held lines through unchanged.
func (f *dumpFilter) flush() {
	for _, l := range f.buf {
		f.write(f.w, l)
	}
	f.buf, f.size = nil, 0
}

// drop leaves the held lines out (to left when keep is set).
func (f *dumpFilter) drop(keep bool) {
	if keep {
		for _, l := range f.buf {
			f.write(f.left, l)
		}
		f.write(f.left, []byte("\n"))
	}
	f.buf, f.size = nil, 0
}

func (f *dumpFilter) hold(line []byte) bool {
	f.buf = append(f.buf, append([]byte(nil), line...))
	f.size += len(line)
	return f.size <= dumpFilterBlockMax
}

// filterDumpObjects copies r to w without the objects that have owners
// (see above); left gets their statements.
func filterDumpObjects(r io.Reader, w, left io.Writer) ([]dumpObject, error) {
	f := &dumpFilter{w: w, left: left, seen: map[dumpObject]bool{}}
	br := bufio.NewReaderSize(r, dumpFilterLineBuf)
	const (
		normal = iota
		block
		viewOwner // after /*!50001 CREATE ALGORITHM=… */
		viewBody  // after the owner line: /*!50001 VIEW `v` AS …
		viewRest  // the view's statement goes on to a line ending */;
		standIn   // a view's stand-in goes on to a line ending */;
	)
	state := normal
	var standName, viewName string
	for f.err == nil {
		line, err := br.ReadSlice('\n')
		long := errors.Is(err, bufio.ErrBufferFull)
		if err != nil && !long && !errors.Is(err, io.EOF) {
			return nil, err
		}
		if len(line) == 0 && errors.Is(err, io.EOF) {
			break
		}
		if long {
			// a line longer than the buffer. Outside a held statement, and
			// not the start of a view's stand-in, it is data (an INSERT):
			// copied through in pieces, never held whole
			if state == normal && !dfStandIn.Match(line) {
				f.write(f.w, line)
				if cerr := copyRestOfLine(br, f); cerr != nil {
					return nil, cerr
				}
				continue
			}
			rest, rerr := readRestOfLine(br)
			if rerr != nil {
				return nil, rerr
			}
			line = append(append([]byte(nil), line...), rest...)
		}
		t := dfTrim(line)
	again:
		switch state {
		case normal:
			switch {
			case t == "DELIMITER ;;":
				f.hold(line)
				state = block
			case dfViewCreate.MatchString(t):
				f.hold(line)
				state = viewOwner
			case dfStandIn.MatchString(t):
				standName = dfStandIn.FindStringSubmatch(t)[1]
				f.hold(line)
				state = standIn
				if strings.HasSuffix(strings.TrimRight(t, " "), "*/;") {
					f.drop(false)
					f.add("view", standName)
					state = normal
				}
			default:
				f.write(f.w, line)
			}
		case block:
			ok := f.hold(line)
			if t == "DELIMITER ;" {
				if objs, yes := classifyBlock(f.buf); yes {
					for _, o := range objs {
						f.add(o.Kind, o.Name)
					}
					f.drop(true)
				} else {
					f.flush()
				}
				state = normal
			} else if !ok {
				f.flush() // too large to look at: as it is
				state = normal
			}
		case viewOwner:
			if !dfViewOwner.MatchString(t) {
				f.flush()
				state = normal
				goto again
			}
			f.hold(line)
			state = viewBody
		case viewBody:
			m := dfViewBody.FindStringSubmatch(t)
			if m == nil {
				f.flush()
				state = normal
				goto again
			}
			viewName = m[1]
			f.hold(line)
			state = viewRest
			if strings.HasSuffix(strings.TrimRight(t, " "), "*/;") {
				f.add("view", viewName)
				f.drop(true)
				state = normal
			}
		case viewRest, standIn:
			ok := f.hold(line)
			if strings.HasSuffix(strings.TrimRight(t, " "), "*/;") {
				if state == viewRest {
					f.add("view", viewName)
					f.drop(true)
				} else {
					f.drop(false)
					f.add("view", standName)
				}
				state = normal
			} else if !ok {
				f.flush()
				state = normal
			}
		}
		if errors.Is(err, io.EOF) {
			break
		}
	}
	// a dump that ends inside a held statement: as it is
	f.flush()
	if f.err != nil {
		return nil, f.err
	}
	return f.out, nil
}

// copyRestOfLine copies what is left of a long line straight to the copy.
func copyRestOfLine(br *bufio.Reader, f *dumpFilter) error {
	for {
		part, err := br.ReadSlice('\n')
		f.write(f.w, part)
		switch {
		case errors.Is(err, bufio.ErrBufferFull):
			continue
		case err == nil, errors.Is(err, io.EOF):
			return f.err
		default:
			return err
		}
	}
}

// readRestOfLine reads what is left of a long line of a held statement.
func readRestOfLine(br *bufio.Reader) ([]byte, error) {
	var rest []byte
	for {
		part, err := br.ReadSlice('\n')
		rest = append(rest, part...)
		switch {
		case errors.Is(err, bufio.ErrBufferFull):
			if len(rest) > dumpFilterBlockMax {
				// a view or routine of more than 16 MiB on one line: not
				// filtered; the dump is refused as before
				return nil, errors.New("a statement of the dump is too long to be filtered")
			}
			continue
		case err == nil, errors.Is(err, io.EOF):
			return rest, nil
		default:
			return nil, err
		}
	}
}

// classifyBlock decides about the lines of one DELIMITER ;; block (with
// both DELIMITER lines): left out only when it has an owner and every
// statement in it is an object with its owner, one of the SET lines
// around them, or DROP EVENT IF EXISTS. The objects are returned.
func classifyBlock(lines [][]byte) ([]dumpObject, bool) {
	body := bytes.Join(lines[1:len(lines)-1], nil)
	if !definerWordRE.Match(body) {
		return nil, false
	}
	var objs []dumpObject
	var stmt strings.Builder
	for _, l := range lines[1 : len(lines)-1] {
		stmt.Write(l)
		if !strings.HasSuffix(strings.TrimRight(dfTrim(l), " \t"), ";;") {
			continue
		}
		s := strings.TrimLeft(stmt.String(), " \t\r\n")
		stmt.Reset()
		head := s
		if len(head) > 4096 {
			head = head[:4096]
		}
		switch m := dfObject.FindStringSubmatch(head); {
		case m != nil:
			name := m[2]
			if m[3] != "" {
				name = dfUnquote(m[2]) + "." + dfUnquote(m[3])
			}
			objs = append(objs, dumpObject{strings.ToLower(m[1]), name})
		case dfSet.MatchString(s) && !definerWordRE.MatchString(s) && !strings.Contains(strings.TrimRight(dfTrim([]byte(s)), " \t;"), "\n"):
		case dfDropEvent.MatchString(dfTrim([]byte(s))):
		default:
			return nil, false
		}
	}
	if strings.TrimSpace(stmt.String()) != "" || len(objs) == 0 {
		return nil, false
	}
	return objs, true
}

// leftOutMax: the most of the left-out statements kept for the
// administrator (the objects are named in the job either way).
const leftOutMax = 4 << 20

// cappedBuffer keeps the first max bytes written to it and notes that
// there was more; writing never fails.
type cappedBuffer struct {
	b    bytes.Buffer
	max  int
	more bool
}

func (c *cappedBuffer) Write(p []byte) (int, error) {
	if room := c.max - c.b.Len(); room < len(p) {
		c.more = true
		if room > 0 {
			c.b.Write(p[:room])
		}
		return len(p), nil
	}
	return c.b.Write(p)
}

func (c *cappedBuffer) WriteString(s string) { _, _ = c.Write([]byte(s)) }

// bytes is what was kept, with a note when there was more.
func (c *cappedBuffer) bytes() []byte {
	if !c.more {
		return c.b.Bytes()
	}
	return append(c.b.Bytes(), []byte("\n-- (more was left out than fits here: the rest is in the original dump)\n")...)
}
