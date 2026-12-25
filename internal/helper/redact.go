package helper

import (
	"regexp"
	"strings"
)

// The error output of a program the helper ran ends up in the helper's
// log (journald, /var/log/hostzit/helper.log) and in the panel's answer.
// A MariaDB syntax error echoes the statement around the error, which may
// hold a password hash or a password; restic, git or curl may print a key
// or an address with a password. redactSecrets replaces those with ***
// before anything is logged.
var redactRules = []struct {
	re   *regexp.Regexp
	repl string
}{
	// IDENTIFIED BY 'pw', IDENTIFIED BY PASSWORD '*hash',
	// IDENTIFIED VIA ed25519 USING 'hash', IDENTIFIED WITH x AS 'hash'
	{regexp.MustCompile(`(?i)(identified\s+(?:by|via|with)\b[^'"]{0,80}?)('(?:[^'\\]|\\.)*'?|"(?:[^"\\]|\\.)*"?)`), "${1}'***'"},
	// PASSWORD('pw'), ed25519_password('pw') …
	{regexp.MustCompile(`(?i)(password\s*\(\s*)('(?:[^'\\]|\\.)*'?|"(?:[^"\\]|\\.)*"?)`), "${1}'***'"},
	// a password in an address: scheme://user:password@host
	{regexp.MustCompile(`(?i)\b([a-z][a-z0-9+.-]*://[^/\s:@]*:)[^/\s@]+@`), "${1}***@"},
	// mysql_native_password hashes: * and 40 hex digits
	{regexp.MustCompile(`\*[0-9A-Fa-f]{40}\b`), "*REDACTED"},
	// crypt(3) hashes: $1$, $5$, $6$, $2y$, $y$, $argon2id$ …
	{regexp.MustCompile(`\$(?:[0-9a-z]{1,10})\$[A-Za-z0-9./+=$,-]{8,}`), "$$REDACTED"},
	// AWS access key ids
	{regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`), "AKIA***"},
}

// redactKV: key=value and key: value of anything named like a secret
// (password=, MYSQL_PWD=, AWS_SECRET_ACCESS_KEY=, api_key: …). MariaDB's
// "(using password: YES)" stays readable.
var redactKV = regexp.MustCompile(`(?i)\b([a-z0-9_.-]*(?:password|passwd|pwd|secret|token|api_?key|access_?key(?:_?id)?|private_?key))(\s*[=:]\s*)("[^"]*"?|'[^']*'?|[^\s,;&'")]+)`)

// redactSecrets hides password hashes, passwords and keys in s.
func redactSecrets(s string) string {
	for _, r := range redactRules {
		s = r.re.ReplaceAllString(s, r.repl)
	}
	return redactKV.ReplaceAllStringFunc(s, func(m string) string {
		sm := redactKV.FindStringSubmatch(m)
		if v := strings.ToUpper(sm[3]); v == "YES" || v == "NO" || v == "'***'" || v == "***" {
			return m
		}
		return sm[1] + sm[2] + "***"
	})
}
