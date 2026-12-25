package helper

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
)

// D25: password hashes, passwords and keys never reach the helper's log.
func TestRedactSecrets(t *testing.T) {
	for in, secret := range map[string]string{
		"ERROR 1064 (42000) at line 3: You have an error in your SQL syntax near 'IDENTIFIED BY PASSWORD '*94BDCEBE19083CE2A1F959FD02F964C7AF4CFC29'' at line 1": "94BDCEBE19083CE2A1F959FD02F964C7AF4CFC29",
		"near 'CREATE USER `shop_a`@`localhost` IDENTIFIED BY 'Hunter2!pw' WITH MAX'":                                                                            "Hunter2!pw",
		"near 'IDENTIFIED VIA ed25519 USING 'ZIgUREUg5PVgQ6LskhXmO+eZLS0nC8be6HPjYWR4YJY'' at line 1":                                                            "ZIgUREUg5PVgQ6LskhXmO+eZLS0nC8be6HPjYWR4YJY",
		"near 'IDENTIFIED WITH mysql_native_password AS '*94BDCEBE19083CE2A1F959FD02F964C7AF4CFC29''":                                                            "94BDCEBE19083CE2A1F959FD02F964C7AF4CFC29",
		"SET PASSWORD = PASSWORD('s3cret-value')":                                                                                                                "s3cret-value",
		"bare hash *94BDCEBE19083CE2A1F959FD02F964C7AF4CFC29 in a line":                                                                                          "94BDCEBE19083CE2A1F959FD02F964C7AF4CFC29",
		"shadow: shop:$6$rounds=5000$abcdefgh$Zm9vYmFyYmF6cXV4cXV1eA:19000:0":                                                                                    "Zm9vYmFyYmF6cXV4cXV1eA",
		"yescrypt $y$j9T$F5Jx5fExrKuPp53xLKQ..1$X3DX6M94c7o.9agCG9G317fhZg9SqC.5i5rd.RhAtQ7":                                                                     "X3DX6M94c7o",
		"argon $argon2id$v=19$m=65536,t=3,p=4$c2FsdHNhbHQ$aGFzaGhhc2g":                                                                                           "aGFzaGhhc2g",
		"env AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY restic":                                                                              "wJalrXUtnFEMI",
		"key id AKIAIOSFODNN7EXAMPLE refused":                                                                                                                    "AKIAIOSFODNN7EXAMPLE",
		"MYSQL_PWD=abc123 mysql":                                                                                                                                 "abc123",
		"password=topsecret host=x":                                                                                                                              "topsecret",
		`api_key: "k-123456"`:                                                                                                                                    "k-123456",
		"fatal: unable to access 'https://user:ghp_tokenvalue@github.com/x/y.git/'":                                                                              "ghp_tokenvalue",
	} {
		out := redactSecrets(in)
		if strings.Contains(out, secret) {
			t.Errorf("secret left in %q", out)
		}
	}
	// ordinary error output stays readable
	for _, keep := range []string{
		"ERROR 1045 (28000): Access denied for user 'shop_a'@'localhost' (using password: YES)",
		"tail: cannot open '/var/log/hostzit/sites/5/access.log' for reading: No such file or directory",
		"nginx: [emerg] unknown directive \"x\" in /etc/nginx/zit.d/hostzit/sites/shop/3.conf:12",
		"price $5 and 10$",
	} {
		if out := redactSecrets(keep); out != keep {
			t.Errorf("changed: %q -> %q", keep, out)
		}
	}
}

// D25: every helper log line and every error answer is redacted.
func TestLogAndAnswerRedacted(t *testing.T) {
	h := New(&OS{Root: t.TempDir(), Runner: func(_ context.Context, _ []byte, name string, args ...string) ([]byte, error) {
		return nil, errors.New("mariadb: ERROR 1064 near 'IDENTIFIED BY PASSWORD '*94BDCEBE19083CE2A1F959FD02F964C7AF4CFC29''")
	}})
	var logged []string
	h.Log = func(format string, a ...any) { logged = append(logged, fmt.Sprintf(format, a...)) }
	h.ops["test.fail"] = op{func(ctx context.Context, _ json.RawMessage) (any, error) {
		_, err := h.Sys.Run(ctx, nil, "mariadb")
		return nil, err
	}, false}
	r := h.Do(context.Background(), Request{Op: "test.fail"})
	if r.OK || strings.Contains(r.Error, "94BDCEBE") || !strings.Contains(r.Error, "ERROR 1064") {
		t.Fatalf("answer: %+v", r)
	}
	if len(logged) == 0 || strings.Contains(strings.Join(logged, "\n"), "94BDCEBE") {
		t.Fatalf("log: %v", logged)
	}
	h.logf("x %s", "password=abc")
	if strings.Contains(logged[len(logged)-1], "abc") {
		t.Fatal(logged)
	}
}
