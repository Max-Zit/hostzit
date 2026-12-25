package hosting

import (
	"fmt"
	"os"
	"regexp"
	"strings"
	"testing"
)

func TestValidAccount(t *testing.T) {
	for _, ok := range []string{"abc", "shop1", "a234567890123456"[:16]} {
		if err := ValidAccount(ok); err != nil {
			t.Errorf("%q refused: %v", ok, err)
		}
	}
	for _, bad := range []string{"", "ab", "1abc", "Abc", "ab-c", "ab_c", "a2345678901234567", "root", "mysql", "abc\n", "abc ", "../x", "ab$c", "hostzit", "hzq"} {
		if ValidAccount(bad) == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestNormalizeDomain(t *testing.T) {
	cases := map[string]string{
		"Example.COM":      "example.com",
		"example.com.":     "example.com",
		" shop.example.rs": "shop.example.rs",
		"žurka.rs":         "xn--urka-kbb.rs",
		"xn--urka-kbb.rs":  "xn--urka-kbb.rs",
		"a-b.co.uk":        "a-b.co.uk",
	}
	for in, want := range cases {
		got, err := NormalizeDomain(in)
		if err != nil || got != want {
			t.Errorf("%q → %q, %v; want %q", in, got, err, want)
		}
	}
	for _, bad := range []string{"", "localhost", "example", "-a.com", "a-.com", "a..com", "*.example.com", "exa mple.com", "example.com;", "example.com\nserver_name x", "ex$ample.com",
		"example.c", "example.123", "a/b.com", "a\\b.com", "x.com{", "x'.com", "x\".com", strings.Repeat("a", 64) + ".com", "_dmarc.example.com", "example.com:80"} {
		if got, err := NormalizeDomain(bad); err == nil {
			t.Errorf("%q accepted as %q", bad, got)
		}
	}
}

func TestDatabaseName(t *testing.T) {
	if n, err := DatabaseName("shop", "wp"); err != nil || n != "shop_wp" {
		t.Fatal(n, err)
	}
	if n, err := DatabaseName("shop", "shop_wp"); err != nil || n != "shop_wp" {
		t.Fatal(n, err)
	}
	for _, bad := range []string{"", "wp-1", "wp;drop", "wp`", "wp'", "a b", strings.Repeat("x", 33)} {
		if _, err := DatabaseName("shop", bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	if !ValidDatabase("shop", "shop_wp") || ValidDatabase("shop", "other_wp") || ValidDatabase("shop", "shop_") {
		t.Fatal("ValidDatabase")
	}
}

func TestCleanRelPath(t *testing.T) {
	good := map[string]string{"": "", "/": "", "sites/a.com/public": "sites/a.com/public", "/sites//x/./y/": "sites/x/y", "a\\b": "a/b", "My File (1).txt": "My File (1).txt"}
	for in, want := range good {
		if got, err := CleanRelPath(in); err != nil || got != want {
			t.Errorf("%q → %q, %v", in, got, err)
		}
	}
	for _, bad := range []string{"..", "a/../b", "../../etc/passwd", "a/\x00b", "a/\nb", "a/$(x)", "a/`x`", "a/b;c", "a/b|c", "a/*", "a/b'c", "a/b\"c"} {
		if got, err := CleanRelPath(bad); err == nil {
			t.Errorf("%q accepted as %q", bad, got)
		}
	}
}

func testSite() Site {
	return Site{ID: 7, Account: "shop", Domain: "shop.example.com", Aliases: []string{"shop2.example.com"}, DocRoot: "sites/shop.example.com/public",
		PHPVersion: "8.4", WWW: true, Canonical: "bare", WordPress: true, UploadMB: 64}
}

func TestSiteValidate(t *testing.T) {
	if err := testSite().Validate(); err != nil {
		t.Fatal(err)
	}
	bad := []func(*Site){
		func(s *Site) { s.Domain = "a.com;evil" },
		func(s *Site) { s.Aliases = []string{"x.com\n}"} },
		func(s *Site) { s.Aliases = []string{"shop.example.com"} },
		func(s *Site) { s.DocRoot = "../other/sites" },
		func(s *Site) { s.DocRoot = "/home/other" },
		func(s *Site) { s.DocRoot = "public" },
		func(s *Site) { s.DocRoot = "sites/a;b" },
		func(s *Site) { s.PHPVersion = "8.4;" },
		func(s *Site) { s.Canonical = "www"; s.WWW = false },
		func(s *Site) { s.Cache = true; s.CacheMinutes = 0 },
		func(s *Site) { s.Redirects = []Redirect{{From: "/a;", To: "/b", Code: 301}} },
		func(s *Site) { s.Redirects = []Redirect{{From: "/a", To: "/b; return 200 x", Code: 301}} },
		func(s *Site) { s.Redirects = []Redirect{{From: "/a", To: "javascript:alert(1)", Code: 301}} },
		func(s *Site) { s.Redirects = []Redirect{{From: "/a", To: "/b", Code: 200}} },
		func(s *Site) { s.Redirects = []Redirect{{From: "/../x", To: "/b", Code: 301}} },
		func(s *Site) { s.Account = "Root" },
	}
	for i, f := range bad {
		s := testSite()
		f(&s)
		if s.Validate() == nil {
			t.Errorf("case %d accepted: %+v", i, s)
		}
		if _, err := NginxSite(s); err == nil {
			t.Errorf("case %d rendered", i)
		}
	}
}

func TestNginxSite(t *testing.T) {
	s := testSite()
	out, err := NginxSite(s)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"server_name shop.example.com www.shop.example.com shop2.example.com;", "root /home/shop/sites/shop.example.com/public;",
		"disable_symlinks if_not_owner", "fastcgi_pass unix:/var/lib/hostzit/cages/shop/.sock/php84.sock;", "/.well-known/acme-challenge/", "deny all;",
		"if ($host = www.shop.example.com)", "client_max_body_size 64m;"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in\n%s", want, out)
		}
	}
	if strings.Contains(out, "listen 443") || strings.Contains(out, "fastcgi_cache ") {
		t.Fatal("TLS or cache without being asked for")
	}
	s.TLS, s.ForceHTTPS, s.HSTS, s.Cache, s.CacheMinutes = true, true, true, true, 60
	s.Redirects = []Redirect{{From: "/old", To: "https://shop.example.com/new?a=1", Code: 301}}
	out, err = NginxSite(s)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"listen 443 ssl;", "listen 443 quic;", "http2 on;", "ssl_certificate /var/lib/hostzit/certs/7/fullchain.pem;", "return 301 https://$host$request_uri;",
		"Strict-Transport-Security", "fastcgi_cache hz7;", "fastcgi_cache_valid 200 301 302 60m;", "fastcgi_no_cache $hz_nocache;", "wordpress_logged_in", "location = /old {"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q", want)
		}
	}
	// braces must balance (a broken file would stop nginx for everyone)
	if strings.Count(out, "{") != strings.Count(out, "}") {
		t.Fatal("unbalanced braces")
	}
	// the server-wide switch takes HTTP/2 away, HTTP/3 and HTTP/1.1 stay
	s.NoHTTP2 = true
	if out, _ := NginxSite(s); strings.Contains(out, "http2") || !strings.Contains(out, "listen 443 quic;") || !strings.Contains(out, "server_name ") {
		t.Fatalf("HTTP/2 switched off:\n%s", out)
	}
	s.NoHTTP2 = false
	z, err := CacheZoneConf(s)
	if err != nil || !strings.Contains(z, "keys_zone=hz7:512k") || !strings.Contains(z, "/var/cache/hostzit/pages/7 ") {
		t.Fatal(z, err)
	}
	s.Suspended = true
	out, _ = NginxSite(s)
	if strings.Contains(out, "fastcgi_pass") || !strings.Contains(out, SuspendedPage) {
		t.Fatal("suspended site still runs PHP")
	}
}

func testAccount() Account {
	return Account{Name: "shop", Number: 12, PHPVersions: []string{"8.4"}, Limits: Limits{DiskMB: 5000, CPUPercent: 100, MemoryMB: 1024, IOWeight: 100, Processes: 100, PHPWorkers: 8, PHPMemoryMB: 256, UploadMB: 64}}
}

func TestFPM(t *testing.T) {
	a := testAccount()
	c, err := FPMConf(a, "8.4")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"[shop]", "listen = /.sock/php84.sock", "pm.max_children = 8", "open_basedir] = /home/shop/:/tmp/", "disable_functions] = exec,", "memory_limit] = 256M"} {
		if !strings.Contains(c, want) {
			t.Errorf("missing %q", want)
		}
	}
	a.Limits.AllowExec = true
	c, _ = FPMConf(a, "8.4")
	if strings.Contains(c, "disable_functions") {
		t.Fatal("exec allowed but still disabled")
	}
	u, err := FPMUnit(a, "8.4")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"User=shop", "RootDirectory=/var/lib/hostzit/cages/shop", "Slice=hz-shop.slice", "ProtectProc=invisible", "NoNewPrivileges=yes", "CapabilityBoundingSet=\n", "ExecStart=/usr/sbin/php-fpm8.4 --nodaemonize --fpm-config /.hz/php-fpm-84.conf"} {
		if !strings.Contains(u, want) {
			t.Errorf("missing %q", want)
		}
	}
	sl, _ := SliceUnit(a)
	for _, want := range []string{"CPUQuota=100%", "MemoryMax=1024M", "MemoryHigh=921M", "TasksMax=100", "IOWeight=100"} {
		if !strings.Contains(sl, want) {
			t.Errorf("missing %q", want)
		}
	}
	if _, err := FPMConf(a, "8.4\n[x]"); err == nil {
		t.Fatal("bad version accepted")
	}
	a.Name = "x;y"
	if _, err := FPMUnit(a, "8.4"); err == nil {
		t.Fatal("bad account accepted")
	}
}

func TestLimits(t *testing.T) {
	if err := testAccount().Limits.Validate(); err != nil {
		t.Fatal(err)
	}
	if err := DedicatedLimits().Validate(); err != nil {
		t.Fatal(err)
	}
	l := testAccount().Limits
	l.MemoryMB = 10
	if l.Validate() == nil {
		t.Fatal("10 MB memory accepted")
	}
}

func TestCageFiles(t *testing.T) {
	a := testAccount()
	p, err := CagePasswd(a)
	if err != nil || !strings.Contains(p, "shop:x:1000012:1000012::/home/shop:/usr/sbin/nologin") || strings.Count(p, "\n") != 3 {
		t.Fatal(p, err)
	}
	a.Limits.SSH = true
	p, _ = CagePasswd(a)
	if !strings.Contains(p, ":/bin/bash") {
		t.Fatal(p)
	}
	for _, m := range CageMounts("shop") {
		if m.Target == "/home" || strings.HasPrefix(m.Source, "/home/") && m.Source != "/home/shop" {
			t.Fatalf("cage exposes %s", m.Source)
		}
		if strings.HasPrefix(m.Source, "/etc/") && !m.ReadOnly {
			t.Fatalf("%s writable", m.Source)
		}
	}
}

func TestOnCalendar(t *testing.T) {
	cases := map[string]string{
		"*/15 * * * *":    "*-*-* *:0/15:00",
		"0 3 * * *":       "*-*-* 3:0:00",
		"30 2 * * 1-5":    "Mon..Fri *-*-* 2:30:00",
		"0 0 1 * *":       "*-*-1 0:0:00",
		"@daily":          "*-*-* 0:0:00",
		"5,35 8-18 * * *": "*-*-* 8..18:5,35:00",
		"0 4 * * 0":       "Sun *-*-* 4:0:00",
		// cron: day of month OR weekday when both are set
		"0 4 1,15 * 1": "*-*-1,15 4:0:00; Mon *-*-* 4:0:00",
		"0 4 */2 * 1":  "Mon *-*-1/2 4:0:00",
	}
	for in, want := range cases {
		if got, err := OnCalendar(in); err != nil || got != want {
			t.Errorf("%q → %q, %v; want %q", in, got, err, want)
		}
	}
	for _, bad := range []string{"", "* * * *", "61 * * * *", "* 24 * * *", "a b c d e", "* * * * 1/2", "*/0 * * * *", "* * * * *\nExecStart=/bin/sh", "0 0 32 * *"} {
		if got, err := OnCalendar(bad); err == nil {
			t.Errorf("%q accepted as %q", bad, got)
		}
	}
	if _, tm, err := CronUnits("shop", CronJob{ID: 5, Schedule: "0 4 1 * 1", Command: "x"}); err != nil || !strings.Contains(tm, "OnCalendar=*-*-1 4:0:00\nOnCalendar=Mon *-*-* 4:0:00\n") {
		t.Fatal(tm, err)
	}
	s, tm, err := CronUnits("shop", CronJob{ID: 4, Schedule: "*/5 * * * *", Command: "php x.php"})
	if err != nil || !strings.Contains(s, "ExecStart=/bin/bash /home/shop/.hz-cron/4.sh") || !strings.Contains(s, "RootDirectory=/var/lib/hostzit/cages/shop") || !strings.Contains(tm, "OnCalendar=*-*-* *:0/5:00") {
		t.Fatal(s, tm, err)
	}
	if strings.Contains(s, "php x.php") {
		t.Fatal("the command reached the unit file")
	}
}

func TestNginxSecurity(t *testing.T) {
	s := testSite()
	s.IPAllow = []string{"192.0.2.0/24", "2001:db8::1"}
	s.IPDeny = []string{"192.0.2.66"}
	s.Hotlink, s.WAF, s.WAFDetect, s.WAFExclude = true, true, true, []int{942100, 949110}
	s.Protected = []Protected{{Path: "/private", Users: []HTUser{{Name: "ana", Hash: "$2a$10$abcdefghijklmnopqrstuuJ3Wq0x8m2Qe3OQ9cRkDuB6m4bkLQ8Wq"}}}}
	out, err := NginxSite(s)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"allow 192.0.2.0/24;", "allow 2001:db8::1;", "deny 192.0.2.66;", "deny all;", "modsecurity on;", "modsecurity_rules_file /etc/nginx/zit.d/hostzit/modsec-detect.conf;", "modsecurity_rules 'SecRuleRemoveById 942100 949110';", "valid_referers none blocked server_names;",
		"location = /wp-login.php {\n        limit_req zone=hz_login", "location ^~ /private/ {", "auth_basic_user_file /etc/nginx/zit.d/hostzit/auth/7-0.htpasswd;", "            fastcgi_pass unix:"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q", want)
		}
	}
	if strings.Count(out, "{") != strings.Count(out, "}") {
		t.Fatal("unbalanced braces")
	}
	// Let's Encrypt must pass the IP rules (they would inherit "deny all").
	if strings.Count(out, "location ^~ /.well-known/acme-challenge/ {\n        allow all;") != 1 || !strings.Contains(NginxBase(), "acme-challenge/ {\n        allow all;") {
		t.Errorf("ACME location without allow all:\n%s", out)
	}
	s.TLS = true
	if o, _ := NginxSite(s); strings.Count(o, "acme-challenge/ {\n        allow all;") != 2 {
		t.Errorf("HTTPS ACME location without allow all:\n%s", o)
	}
	s.TLS = false
	// ^~ skips the server-level regex denies: they are repeated inside the
	// protected folder, before its PHP location.
	prot := out[strings.Index(out, "location ^~ /private/ {"):]
	hidden, wp, php := strings.Index(prot, `location ~ /\.(?!well-known/) {`), strings.Index(prot, `location ~* ^/wp-config\.php|/(?:uploads|files)/.*\.php$ {`), strings.Index(prot, `location ~ \.php$ {`)
	if hidden < 0 || wp < 0 || php < 0 || hidden > php || wp > php {
		t.Errorf("protected folder without the hidden-file/uploads denies:\n%s", prot)
	}
	s.App = "api"
	if o, _ := NginxSite(s); !strings.Contains(o, "try_files $uri @hz_app;\n        location ~ /\\.(?!well-known/) {\n            deny all;") {
		t.Errorf("app protected folder without the hidden-file deny:\n%s", o)
	}
	s.App = ""
	for i, bad := range []func(*Site){
		func(s *Site) { s.IPAllow = []string{"1.2.3.4; allow all"} },
		func(s *Site) { s.IPDeny = []string{"10.0.0.0/33"} },
		func(s *Site) {
			s.Protected = []Protected{{Path: "/p", Users: []HTUser{{Name: "a:b", Hash: s.Protected[0].Users[0].Hash}}}}
		},
		func(s *Site) { s.Protected = []Protected{{Path: "/p {", Users: s.Protected[0].Users}} },
		func(s *Site) { s.Protected = []Protected{{Path: "/p", Users: []HTUser{{Name: "a", Hash: "plain"}}}} },
		func(s *Site) { s.Protected = []Protected{{Path: "/p"}} },
	} {
		x := s
		bad(&x)
		if x.Validate() == nil {
			t.Errorf("case %d accepted", i)
		}
	}
	if n, err := CleanNets([]string{" 10.1.2.3/8 ", "", "::1"}); err != nil || strings.Join(n, ",") != "10.0.0.0/8,::1" {
		t.Fatal(n, err)
	}
	// IPv6 zones: any text after the % went into the nginx/nft configuration
	for _, z := range []string{"fe80::1%eth0", "::1%a}", "::%\x000", "::1%a{deny"} {
		if n, err := CleanNets([]string{z}); err == nil {
			t.Errorf("CleanNets(%q) = %q", z, n)
		}
	}
	if !strings.Contains(NginxBase(), "limit_req_zone $binary_remote_addr zone=hz_login") {
		t.Fatal("base without the login limit")
	}
	// websites: TLS 1.2 only with AEAD ciphers (testssl: no CBC, no SHA-1)
	m := regexp.MustCompile(`(?m)^ssl_ciphers ([^;]+);$`).FindStringSubmatch(NginxBase())
	if m == nil {
		t.Fatal("base without ssl_ciphers")
	}
	for _, c := range strings.Split(m[1], ":") {
		if !strings.HasPrefix(c, "ECDHE-") || !(strings.Contains(c, "-GCM-") || strings.HasSuffix(c, "-CHACHA20-POLY1305")) {
			t.Fatal("weak cipher in the base:", c)
		}
	}
}

func TestPHPOptions(t *testing.T) {
	l := Limits{PHPMemoryMB: 256, UploadMB: 64, PHPWorkers: 4, DiskMB: 100}
	if _, err := CleanINI("memory_limit", "512M", l); err == nil {
		t.Fatal("memory above the package accepted")
	}
	if _, err := CleanINI("disable_functions", "", l); err == nil {
		t.Fatal("a key outside the allow-list accepted")
	}
	if v, err := CleanINI("display_errors", "1", l); err != nil || v != "on" {
		t.Fatalf("bool: %q %v", v, err)
	}
	if v, err := CleanINI("upload_max_filesize", "32", l); err != nil || v != "32M" {
		t.Fatalf("size: %q %v", v, err)
	}
	a := Account{Name: "shop", Number: 5, PHPVersions: []string{"8.4"}, Limits: l,
		PHP: map[string]PHPOptions{"8.4": {Disabled: []string{"imagick"}, INI: map[string]string{"memory_limit": "128M", "display_errors": "on"}}}}
	conf, err := FPMConf(a, "8.4")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(conf, "php_flag[display_errors] = on\nphp_admin_value[memory_limit] = 128M\n") || strings.Count(conf, "[memory_limit]") != 1 {
		t.Fatalf("pool:\n%s", conf)
	}
	unit, _ := FPMUnit(a, "8.4")
	if !strings.Contains(unit, "Environment=PHP_INI_SCAN_DIR=/.hz/php84.d\n") {
		t.Fatal("no scan dir in the unit")
	}
	a.PHP["8.4"] = PHPOptions{Disabled: []string{"../x"}}
	if err := a.Validate(); err == nil {
		t.Fatal("bad extension name accepted")
	}
}

func TestGitRepo(t *testing.T) {
	ok := GitRepo{Name: "shop", Branch: "main", Target: "sites/shop.test/public", Remote: "https://u:tok@github.com/me/shop.git"}
	if err := ok.Validate(); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []GitRepo{
		{Name: "Shop", Branch: "main", Target: "sites/a"}, {Name: "a", Branch: "-x", Target: "sites/a"}, {Name: "a", Branch: "a..b", Target: "sites/a"},
		{Name: "a", Branch: "main", Target: "backups"}, {Name: "a", Branch: "main", Target: "sites/a b"}, {Name: "a", Branch: "main", Target: "sites/$(x)"},
		{Name: "a", Branch: "main", Target: "sites/a", Remote: "ext::sh -c x"}, {Name: "a", Branch: "main", Target: "sites/a", Remote: "file:///etc"},
	} {
		if bad.Validate() == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
	if s := GitDeployScript("shop", ok); !strings.Contains(s, "checkout -f main") || !strings.Contains(s, "work=/home/shop/sites/shop.test/public") {
		t.Fatal(s)
	}
}

func TestApps(t *testing.T) {
	a := Account{Name: "shop", Number: 5, Limits: Limits{PHPWorkers: 4, PHPMemoryMB: 128, UploadMB: 32, Apps: 2},
		Apps: []App{{Name: "api", Kind: "node", Root: "apps/api", Command: `node server.js --name "x"`, Env: map[string]string{"DB_PASS": `p$a"s%s`}}}}
	if err := a.Validate(); err != nil {
		t.Fatal(err)
	}
	u, err := AppUnit(a, a.Apps[0])
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(u, "DB_PASS") || strings.Contains(u, "p$a") {
		t.Error("a variable of the application in its world-readable unit")
	}
	env, err := AppEnvFile(a.Apps[0])
	if err != nil || !strings.Contains(env, "\nDB_PASS=\"p\\$a\\\"s%s\"\n") {
		t.Errorf("env file: %q %v", env, err)
	}
	if e, _ := AppEnvFile(App{Name: "x", Kind: "node", Root: "a", Command: "x"}); e != "" {
		t.Errorf("env file without variables: %q", e)
	}
	if _, err := AppEnvFile(App{Name: "x", Kind: "node", Root: "a", Command: "x", Env: map[string]string{"A": "1\nB=2"}}); err == nil {
		t.Error("a line break in a value was accepted")
	}
	for _, want := range []string{`ExecStart=/bin/sh -c "exec node server.js --name \"x\""`, "EnvironmentFile=/etc/hostzit/apps/hz-app-shop-api.env", "PORT=/.sock/app-api.sock", "WorkingDirectory=/home/shop/apps/api",
		"SocketBindDeny=any", "RootDirectory=/var/lib/hostzit/cages/shop", "NODE_ENV=production"} {
		if !strings.Contains(u, want) {
			t.Errorf("missing %q in\n%s", want, u)
		}
	}
	for _, bad := range []App{{Name: "Api", Kind: "node", Root: "a", Command: "x"}, {Name: "a", Kind: "ruby", Root: "a", Command: "x"}, {Name: "a", Kind: "node", Root: "../x", Command: "x"},
		{Name: "a", Kind: "node", Root: "a", Command: "x\nrm"}, {Name: "a", Kind: "node", Root: "a", Command: "x", Env: map[string]string{"PATH": "/x"}}} {
		if bad.Validate() == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
	s := testSite()
	s.App = "api"
	out, err := NginxSite(s)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "proxy_pass http://unix:/run/hostzit-apps/"+s.Account+"/app-api.sock:;") || strings.Contains(out, "fastcgi_pass") {
		t.Fatal(out)
	}
}

func TestNginxSiteGeo(t *testing.T) {
	s := testSite()
	s.GeoMode, s.GeoList, s.GeoReady = "allow", []string{"RS", "@EU"}, true
	out, err := NginxSite(s)
	if err != nil {
		t.Fatal(err)
	}
	id := fmt.Sprint(s.ID)
	for _, want := range []string{`map "$hz_ct:$hz_cc" $hz_geo_` + id + ` {`, "default 1;", `"~^--:--$" 0;`, `"~:RS$" 0;`, `"~^EU:" 0;`,
		"set $hz_geo $hz_geo_" + id + ";", "if ($hz_geo) {", `acme-challenge/") {`} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q", want)
		}
	}
	s.GeoReady = false
	if out, _ := NginxSite(s); strings.Contains(out, "hz_geo") {
		t.Error("country rule without the country database")
	}
	if ValidGeo("block", []string{"rs"}) == nil || ValidGeo("allow", nil) == nil || ValidGeo("x", []string{"RS"}) == nil || ValidGeo("block", []string{"@EU", "US"}) != nil {
		t.Error("ValidGeo")
	}
}

// Found by ssh-audit on h1 (0.9.4, installed by script): the strong SSH
// algorithms were only on the appliance. The drop-in sets them on every
// server, before the Match blocks (global options after a Match would
// belong to it), with the same values as the appliance.
func TestSSHDConfigStrongAlgorithms(t *testing.T) {
	c := SSHDConfig()
	m := strings.Index(c, "\nMatch ")
	for _, want := range []string{"KexAlgorithms mlkem768x25519-sha256,", "HostKeyAlgorithms ssh-ed25519,rsa-sha2-512,rsa-sha2-256\n", "Ciphers aes256-gcm@openssh.com,", "MACs hmac-sha2-512-etm@openssh.com,"} {
		i := strings.Index(c, want)
		if i < 0 || i > m {
			t.Errorf("%q missing or after the first Match", want)
		}
	}
	for _, l := range strings.Split(c[:m], "\n") {
		if strings.HasPrefix(l, "#") {
			continue
		}
		for _, bad := range []string{"nistp", "hmac-sha1", "chacha20", "umac-64", "ecdsa"} {
			if strings.Contains(strings.ToLower(l), bad) {
				t.Errorf("weak algorithm %s offered: %s", bad, l)
			}
		}
	}
	appliance, err := os.ReadFile("../../packaging/appliance/sshd-hostzit-appliance.conf")
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range strings.Split(string(appliance), "\n") {
		if strings.HasPrefix(l, "KexAlgorithms ") || strings.HasPrefix(l, "HostKeyAlgorithms ") || strings.HasPrefix(l, "Ciphers ") || strings.HasPrefix(l, "MACs ") {
			if !strings.Contains(c, l+"\n") {
				t.Errorf("appliance line not the same in the drop-in: %s", l)
			}
		}
	}
}

// A site saved with % in a redirect source or protected folder (before %
// was refused on input) still validates and renders, so certificates, the
// HTTP/2 switch and country rules can apply it again; new input is held to
// InputPathRE.
func TestStoredPercentPathsApply(t *testing.T) {
	s := testSite()
	s.Redirects = []Redirect{{From: "/a%20b", To: "/b", Code: 301}}
	s.Protected = []Protected{{Path: "/my%20dir", Users: []HTUser{{Name: "a", Hash: "$2y$11$" + strings.Repeat("a", 53)}}}}
	if err := s.Validate(); err != nil {
		t.Fatalf("stored site with %% refused: %v", err)
	}
	if _, err := NginxSite(s); err != nil {
		t.Fatalf("stored site with %% not rendered: %v", err)
	}
	for _, p := range []string{"/a%20b", "/my%2fdir"} {
		if InputPathRE.MatchString(p) {
			t.Errorf("input %q accepted", p)
		}
	}
	if !InputPathRE.MatchString("/old-page/x_y.html") {
		t.Error("plain input path refused")
	}
}

// cron: a field starting with * (also */2) is no restriction for the
// "either" rule. Steps over weekdays are refused (systemd has none), so a
// weekday */2 never reaches that rule; a day of month */2 with a weekday
// runs on days that match both.
func TestOnCalendarsStarFields(t *testing.T) {
	if _, err := OnCalendars("0 4 1 * */2"); err == nil || !strings.Contains(err.Error(), "weekdays") {
		t.Fatalf("weekday step: %v", err)
	}
	if got, err := OnCalendars("0 4 */2 * 1"); err != nil || len(got) != 1 || got[0] != "Mon *-*-1/2 4:0:00" {
		t.Fatalf("day step and weekday: %q %v", got, err)
	}
	if got, err := OnCalendars("0 4 1 * 1"); err != nil || len(got) != 2 {
		t.Fatalf("both restricted: %q %v", got, err)
	}
}

// Every site, in every variant, checks symlinks along the whole path: with
// from=$document_root nginx trusted the document root itself, which the
// account owns and can replace with a link to another account or to /.
func TestNginxSymlinksWholePath(t *testing.T) {
	variants := map[string]func(*Site){
		"plain":     func(*Site) {},
		"tls":       func(s *Site) { s.TLS, s.ForceHTTPS = true, true },
		"wordpress": func(s *Site) { s.WordPress, s.Cache, s.CacheMinutes = true, true, 30 },
		"protected": func(s *Site) {
			s.Protected = []Protected{{Path: "/admin", Users: []HTUser{{Name: "ana", Hash: "$2a$10$abcdefghijklmnopqrstuuJ3Wq0x8m2Qe3OQ9cRkDuB6m4bkLQ8Wq"}}}}
		},
		"app": func(s *Site) { s.App = "api"; s.TLS = true },
	}
	for name, f := range variants {
		s := testSite()
		f(&s)
		out, err := NginxSite(s)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if strings.Contains(out, "from=") || strings.Count(out, "disable_symlinks if_not_owner;") < 1 {
			t.Errorf("%s: disable_symlinks must check the whole path:\n%s", name, out)
		}
		if strings.Count(out, "disable_symlinks") != strings.Count(out, "disable_symlinks if_not_owner;") {
			t.Errorf("%s: another disable_symlinks form:\n%s", name, out)
		}
	}
}

// nginx reaches an application only through a root-owned socket outside
// the cage; the forwarder runs as the account inside its cage.
func TestAppProxyUnits(t *testing.T) {
	a := Account{Name: "shop", Number: 5, Limits: Limits{PHPWorkers: 4, PHPMemoryMB: 128, UploadMB: 32, Apps: 2},
		Apps: []App{{Name: "api", Kind: "node", Root: "apps/api", Command: "node server.js"}}}
	if got := AppSocketHost("shop", "api"); got != "/run/hostzit-apps/shop/app-api.sock" {
		t.Fatal(got)
	}
	if strings.HasPrefix(AppSocketHost("shop", "api"), CageDir("shop")) {
		t.Fatal("nginx socket inside the cage")
	}
	sock, err := AppProxySocket(a, a.Apps[0], "hostzit-web")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"ListenStream=/run/hostzit-apps/shop/app-api.sock", "SocketUser=root", "SocketGroup=hostzit-web", "SocketMode=0660",
		"DirectoryMode=0711", "RemoveOnStop=yes", "WantedBy=sockets.target"} {
		if !strings.Contains(sock, want) {
			t.Errorf("socket: missing %q in\n%s", want, sock)
		}
	}
	u, err := AppProxyUnit(a, a.Apps[0])
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"User=shop", "RootDirectory=/var/lib/hostzit/cages/shop", "Slice=hz-shop.slice",
		"ExecStart=/usr/lib/systemd/systemd-socket-proxyd --connections-max=4096 /.sock/app-api.sock", "IPAddressDeny=any", "LimitNOFILE=65536"} {
		if !strings.Contains(u, want) {
			t.Errorf("forwarder: missing %q in\n%s", want, u)
		}
	}
	if strings.Contains(u, "[Install]") || strings.Contains(u, "WantedBy=") {
		t.Errorf("the forwarder starts only through its socket:\n%s", u)
	}
	// an application named "<x>-web" or similar never shares a unit name
	if strings.HasPrefix(AppProxyName("shop", "api")+".service", "hz-app-shop-") {
		t.Error("forwarder unit collides with the application units")
	}
	if _, err := AppProxySocket(a, App{Name: "Bad", Kind: "node", Root: "x", Command: "x"}, "hostzit-web"); err == nil {
		t.Error("invalid application rendered")
	}
}
