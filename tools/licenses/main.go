// licenses writes THIRD_PARTY_LICENSES.md: every module linked into the
// given HostZit programs with its license text, its NOTICE file and the
// licenses of single files inside it, read from the Go module cache. It
// fails when a license is not known to be compatible with the AGPL-3.0
// (or carries a Commons Clause rider), so a new dependency is checked
// before a release.
//
//	go run ./tools/licenses -out THIRD_PARTY_LICENSES.md dist/hostzit-server-X-linux-amd64 dist/hostzit-server-X-linux-arm64 …
package main

import (
	"bytes"
	"debug/buildinfo"
	_ "embed"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
)

// kinds maps a phrase of the license text to its name; all are compatible
// with the AGPL-3.0.
var kinds = []struct{ phrase, name string }{
	{"Apache License", "Apache-2.0"},
	{"Mozilla Public License", "MPL-2.0"},
	{"Redistribution and use in source and binary forms", "BSD"},
	{"Permission is hereby granted, free of charge", "MIT"},
	{"Permission to use, copy, modify, and", "ISC"},
	{"public domain", "Public domain"},
}

func detect(text string) string {
	// a rider that forbids selling makes any of these licenses incompatible
	if strings.Contains(strings.ToLower(text), "commons clause") {
		return ""
	}
	for _, k := range kinds {
		if strings.Contains(text, k.phrase) {
			if k.name == "BSD" && strings.Contains(text, "Neither the name") {
				return "BSD-3-Clause"
			}
			if k.name == "BSD" {
				return "BSD-2-Clause"
			}
			return k.name
		}
	}
	return ""
}

// readmeLicenses are the modules that state their license only in the
// README, checked by hand; a README of any other module is not trusted.
var readmeLicenses = map[string]string{
	"github.com/xi2/xz": "Public domain",
}

// fileLicenses are files of modules under a license of their own (in
// their header), which is added after the module's license.
var fileLicenses = map[string][]string{
	"github.com/lib/pq": {"scram/scram.go"},
}

// licenseText finds the license file of a module directory; readme
// reports that only a README was found.
func licenseText(dir string) (text string, readme bool, err error) {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return "", false, err
	}
	for _, e := range ents {
		n := strings.ToUpper(e.Name())
		if !e.IsDir() && (strings.HasPrefix(n, "LICENSE") || strings.HasPrefix(n, "LICENCE") || strings.HasPrefix(n, "COPYING")) {
			b, err := os.ReadFile(filepath.Join(dir, e.Name())) // #nosec G304 -- module cache
			return string(b), false, err
		}
	}
	// Some modules state it in the README only.
	for _, name := range []string{"README.md", "README"} {
		if b, err := os.ReadFile(filepath.Join(dir, name)); err == nil { // #nosec G304 -- module cache
			return string(b), true, nil
		}
	}
	return "", false, fmt.Errorf("no license file in %s", dir)
}

// noticeText is the NOTICE file of a module (Apache-2.0 §4d), "" if none.
func noticeText(dir string) string {
	for _, name := range []string{"NOTICE", "NOTICE.txt", "NOTICE.md"} {
		if b, err := os.ReadFile(filepath.Join(dir, name)); err == nil { // #nosec G304 -- module cache
			return strings.TrimSpace(string(b))
		}
	}
	return ""
}

// headerText is the comment block at the top of a Go file, without the
// comment marks.
func headerText(file string) (string, error) {
	b, err := os.ReadFile(file) // #nosec G304 -- module cache
	if err != nil {
		return "", err
	}
	var out []string
	for _, l := range strings.Split(strings.ReplaceAll(string(b), "\r\n", "\n"), "\n") {
		if !strings.HasPrefix(l, "//") {
			break
		}
		out = append(out, strings.TrimPrefix(strings.TrimPrefix(l, "//"), " "))
	}
	if len(out) == 0 {
		return "", fmt.Errorf("%s has no header", file)
	}
	return strings.TrimSpace(strings.Join(out, "\n")), nil
}

// lucideLicense is the license of the Lucide icons (with the part that
// comes from Feather), after which some icons of the panels are drawn.
//
//go:embed notices/lucide.txt
var lucideLicense string

func modCache() string { return goEnv("GOMODCACHE") }

func goEnv(name string) string {
	out, err := exec.Command("go", "env", name).Output() // #nosec G204 -- fixed command
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	return strings.TrimSpace(string(out))
}

// escapePath applies the module cache case encoding (!x for X).
func escapePath(p string) string {
	var b strings.Builder
	for _, r := range p {
		if r >= 'A' && r <= 'Z' {
			b.WriteByte('!')
			b.WriteRune(r + 'a' - 'A')
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

func main() {
	out := flag.String("out", "THIRD_PARTY_LICENSES.md", "file to write")
	flag.Parse()
	if flag.NArg() == 0 {
		fmt.Fprintln(os.Stderr, "usage: licenses -out FILE BINARY…")
		os.Exit(2)
	}
	mods := map[string]string{}
	goVersion := ""
	for _, bin := range flag.Args() {
		bi, err := buildinfo.ReadFile(bin)
		if err != nil {
			fmt.Fprintln(os.Stderr, bin+":", err)
			os.Exit(1)
		}
		goVersion = bi.GoVersion
		for _, d := range bi.Deps {
			if d.Replace != nil {
				d = d.Replace
			}
			mods[d.Path] = d.Version
		}
	}
	paths := make([]string, 0, len(mods))
	for p := range mods {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	cache := modCache()
	var b bytes.Buffer
	b.WriteString("# Third-party licenses\n\nHostZit is licensed under the GNU Affero General Public License v3.0 (see LICENSE).\n")
	b.WriteString("Its programs contain the following components under their own licenses, all compatible with the AGPL-3.0.\n\n")
	b.WriteString("| Component | Version | License |\n|---|---|---|\n")
	b.WriteString("| Go standard library and runtime | " + goVersion + " | BSD-3-Clause |\n")
	type entry struct{ path, version, kind, text, notice, files string }
	var list []entry
	failed := false
	for _, p := range paths {
		dir := filepath.Join(cache, escapePath(p)+"@"+mods[p])
		text, readme, err := licenseText(dir)
		kind := detect(text)
		if err == nil && readme && readmeLicenses[p] != kind {
			err = fmt.Errorf("only a README states the license; check it by hand and add it to readmeLicenses")
			kind = ""
		}
		if err != nil || kind == "" {
			fmt.Fprintf(os.Stderr, "%s %s: license not recognized (%v); check it by hand\n", p, mods[p], err)
			failed = true
			continue
		}
		var files strings.Builder
		for _, f := range fileLicenses[p] {
			h, err := headerText(filepath.Join(dir, filepath.FromSlash(f)))
			if err != nil || detect(h) == "" {
				fmt.Fprintf(os.Stderr, "%s %s: the license of %s not found (%v)\n", p, mods[p], f, err)
				failed = true
				continue
			}
			fmt.Fprintf(&files, "The file %s of %s is under its own license (%s):\n\n```\n%s\n```\n\n", f, p, detect(h), h)
		}
		list = append(list, entry{p, mods[p], kind, text, noticeText(dir), files.String()})
		fmt.Fprintf(&b, "| %s | %s | %s |\n", p, mods[p], kind)
	}
	b.WriteString("\nOther components:\n\n")
	b.WriteString("- PostgreSQL (PostgreSQL License) is the database; with the development option `--dev-embedded-db` the server downloads PostgreSQL binaries (Zonky embedded-postgres-binaries, Apache-2.0) and runs them.\n")
	b.WriteString("- Some icons of the panels are based on Feather Icons (MIT License), and some (route, bell, refresh) are drawn after Lucide (ISC License); see \"Icons\" below.\n")
	b.WriteString("- The ModSecurity settings the helper writes follow modsecurity.conf-recommended of the ModSecurity project (Apache-2.0); ModSecurity and the OWASP Core Rule Set (Apache-2.0) are installed from the Debian packages on the server.\n\n")
	goroot := goEnv("GOROOT")
	if t, err := os.ReadFile(filepath.Join(goroot, "LICENSE")); err == nil { // #nosec G304 -- Go installation
		b.WriteString("## Go standard library and runtime\n\n```\n" + strings.TrimSpace(string(t)) + "\n```\n\n")
	}
	for _, e := range list {
		fmt.Fprintf(&b, "## %s %s (%s)\n\n```\n%s\n```\n\n", e.path, e.version, e.kind, strings.TrimSpace(e.text))
		if e.notice != "" {
			fmt.Fprintf(&b, "NOTICE of %s:\n\n```\n%s\n```\n\n", e.path, e.notice)
		}
		b.WriteString(e.files)
	}
	b.WriteString("## Icons: Feather Icons (MIT)\n\n```\n" + featherLicense + "\n```\n\n")
	b.WriteString("## Icons: Lucide (ISC)\n\n```\n" + strings.TrimSpace(lucideLicense) + "\n```\n")
	if err := os.WriteFile(*out, b.Bytes(), 0o644); err != nil { // #nosec G306 -- a public document
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Printf("%s: %d modules\n", *out, len(list))
	if failed {
		os.Exit(1)
	}
}

// featherLicense is the license of Feather Icons (github.com/feathericons/feather),
// on which some icons of the console are based.
const featherLicense = `The MIT License (MIT)

Copyright (c) 2013-2017 Cole Bemis

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.`
