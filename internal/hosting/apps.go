package hosting

import (
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// Node.js and Python applications of an account: a long-running process in the
// account's cage and slice that listens on a Unix socket. Its address is
// in the environment variable PORT (Node.js: app.listen(process.env.PORT);
// Python: gunicorn --bind unix:$PORT app:app); nginx sends the requests of
// a website to it.

// App is one application.
type App struct {
	Name    string            `json:"name"`
	Kind    string            `json:"kind"` // node or python
	Root    string            `json:"root"` // folder below the home
	Command string            `json:"command"`
	Env     map[string]string `json:"env,omitempty"`
}

// AppKinds are the runtimes and their Debian packages.
var AppKinds = map[string][]string{
	"node":   {"nodejs", "npm"},
	"python": {"python3", "python3-venv", "python3-pip"},
}

var (
	appNameRE = regexp.MustCompile(`^[a-z][a-z0-9-]{0,30}$`)
	appRootRE = regexp.MustCompile(`^[A-Za-z0-9._/-]{1,300}$`)
	appEnvRE  = regexp.MustCompile(`^[A-Z_][A-Z0-9_]{0,63}$`)
)

// Validate checks an application.
func (a App) Validate() error {
	if !appNameRE.MatchString(a.Name) {
		return errors.New("name: lower-case letters, digits and dashes (up to 31), starting with a letter")
	}
	if _, ok := AppKinds[a.Kind]; !ok {
		return errors.New("unknown kind of application")
	}
	p, err := CleanRelPath(a.Root)
	if err != nil || p != a.Root || !appRootRE.MatchString(p) || p == "." {
		return errors.New("the folder must be inside your home, e.g. apps/shop")
	}
	if a.Command == "" || len(a.Command) > 500 || strings.ContainsAny(a.Command, "\n\r\x00") {
		return errors.New("enter the start command (one line)")
	}
	if len(a.Env) > 50 {
		return errors.New("at most 50 environment variables")
	}
	for k, v := range a.Env {
		if !appEnvRE.MatchString(k) || k == "PORT" || k == "HOME" || k == "PATH" {
			return fmt.Errorf("invalid environment variable %q", k)
		}
		if len(v) > 2000 || strings.ContainsAny(v, "\n\r\x00") {
			return fmt.Errorf("the value of %s must be one line", k)
		}
	}
	return nil
}

// AppUnitName names the systemd unit.
func AppUnitName(account, app string) string { return "hz-app-" + account + "-" + app + ".service" }

// AppSocket is the application's socket inside the cage.
func AppSocket(app string) string { return "/.sock/app-" + app + ".sock" }

// AppProxyDir holds the sockets nginx sends application traffic to: one
// root-owned folder per account, outside every cage. nginx never connects
// to a socket in a cage's /.sock: that folder belongs to the account, which
// could replace its socket with a link to another account's socket and
// have nginx proxy its visitors there (past the other site's IP rules,
// protected folders, WAF and country rules).
const AppProxyDir = "/run/hostzit-apps"

// AppSocketHost is the socket nginx connects to for an application: a
// systemd socket (root, group of the web server) whose connections are
// handed to AppProxyUnit, which runs as the account inside its cage.
func AppSocketHost(account, app string) string {
	return AppProxyDir + "/" + account + "/app-" + app + ".sock"
}

// AppProxyName is the base name of the systemd socket and service that
// carry nginx's connections into the cage ("hz-appsock-" never collides
// with an application unit "hz-app-<account>-<app>").
func AppProxyName(account, app string) string { return "hz-appsock-" + account + "-" + app }

// AppProxyBin forwards connections (part of Debian's systemd package).
const AppProxyBin = "/usr/lib/systemd/systemd-socket-proxyd"

// AppProxySocket renders the socket unit nginx connects to. systemd (root)
// creates it with its folders, so nothing of the account is on that path.
func AppProxySocket(a Account, app App, webGroup string) (string, error) {
	if err := a.Validate(); err != nil {
		return "", err
	}
	if err := app.Validate(); err != nil {
		return "", err
	}
	return fmt.Sprintf(`# HostZit (generated, do not edit)
[Unit]
Description=Web server socket of application %[2]s of hosting account %[1]s

[Socket]
ListenStream=%[3]s
SocketUser=root
SocketGroup=%[4]s
SocketMode=0660
DirectoryMode=0711
RemoveOnStop=yes

[Install]
WantedBy=sockets.target
`, a.Name, app.Name, AppSocketHost(a.Name, app.Name), webGroup), nil
}

// AppProxyUnit renders the service started by AppProxySocket: it runs as
// the account in its cage and forwards each connection to the
// application's own socket. The path is resolved inside the cage, so a
// link to another account's socket leads nowhere.
func AppProxyUnit(a Account, app App) (string, error) {
	if err := a.Validate(); err != nil {
		return "", err
	}
	if err := app.Validate(); err != nil {
		return "", err
	}
	// systemd adds Requires= and After= on the socket of the same name;
	// only Unix sockets are used, no network at all
	extra := "LimitNOFILE=65536\nIPAddressDeny=any\n"
	exec := AppProxyBin + " --connections-max=4096 " + AppSocket(app.Name)
	u := cagedService(a, "Web server connections of application "+app.Name+" of hosting account "+a.Name, "simple", exec, extra)
	// started by its socket only, never at boot by itself
	u, _, _ = strings.Cut(u, "[Install]\n")
	return strings.TrimRight(u, "\n") + "\n", nil
}

// systemdQuote quotes one word of an ExecStart= line, where systemd expands
// $VAR and %-specifiers.
func systemdQuote(s string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`, `%`, `%%`, `$`, `$$`).Replace(s) + `"`
}

// AppEnvDir holds the environment files of the applications: root's only
// (0700, the files 0600). The variables (DATABASE_URL, API keys) used to
// sit in Environment= lines of the unit, which every local user can read
// in /etc/systemd/system and through systemctl show.
const AppEnvDir = "/etc/hostzit/apps"

// AppEnvPath is the environment file of an application.
func AppEnvPath(account, app string) string {
	return AppEnvDir + "/" + strings.TrimSuffix(AppUnitName(account, app), ".service") + ".env"
}

// AppEnvFile renders the application's own variables for EnvironmentFile=
// ("" when it has none). systemd (root) reads the file before the process
// enters the cage. Each value is double-quoted, and the characters the
// file's parser treats specially inside double quotes (\ " ` $) get a
// backslash; it expands no %-specifiers there. A line break would end the
// value and start a new assignment, so values with one are refused.
func AppEnvFile(app App) (string, error) {
	if len(app.Env) == 0 {
		return "", nil
	}
	if err := app.Validate(); err != nil {
		return "", err
	}
	keys := make([]string, 0, len(app.Env))
	for k := range app.Env {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	b.WriteString("# HostZit (generated, do not edit): variables of application " + app.Name + "\n")
	for _, k := range keys {
		v := app.Env[k]
		if !appEnvRE.MatchString(k) || strings.ContainsAny(v, "\n\r\x00") {
			return "", fmt.Errorf("invalid environment variable %q", k)
		}
		fmt.Fprintf(&b, "%s=%s\n", k, envFileQuote(v))
	}
	return b.String(), nil
}

// envFileQuote quotes a value of an EnvironmentFile= line.
func envFileQuote(s string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`, "`", "\\`", `$`, `\$`).Replace(s) + `"`
}

// AppUnit renders the application's unit. The command runs through
// /bin/sh in the folder of the application; the unit counts as started once
// the socket exists. Only the account itself (AppProxyUnit) connects to it:
// nginx goes through AppSocketHost. The application's own variables are in
// AppEnvPath (AppEnvFile), never in the unit.
func AppUnit(a Account, app App) (string, error) {
	if err := a.Validate(); err != nil {
		return "", err
	}
	if err := app.Validate(); err != nil {
		return "", err
	}
	sock := AppSocket(app.Name)
	var extra strings.Builder
	fmt.Fprintf(&extra, "WorkingDirectory=%s/%s\n", HomeDir(a.Name), app.Root)
	fmt.Fprintf(&extra, "Environment=HOME=%s PORT=%s HZ_SOCKET=%s TMPDIR=/tmp LANG=C.UTF-8 PATH=%s/%s/node_modules/.bin:%s/%s/.venv/bin:/usr/local/bin:/usr/bin:/bin\n",
		HomeDir(a.Name), sock, sock, HomeDir(a.Name), app.Root, HomeDir(a.Name), app.Root)
	if app.Kind == "node" {
		extra.WriteString("Environment=NODE_ENV=production\n")
	}
	if len(app.Env) > 0 {
		// without "-": the application does not start without its variables
		fmt.Fprintf(&extra, "EnvironmentFile=%s\n", AppEnvPath(a.Name, app.Name))
	}
	fmt.Fprintf(&extra, "ExecStartPre=-/bin/rm -f %s\n", sock)
	fmt.Fprintf(&extra, "ExecStartPost=/bin/sh -c 'i=0; while [ $$i -lt 150 ]; do if [ -S %[1]s ]; then exec chmod 666 %[1]s; fi; i=$$((i+1)); sleep 0.2; done'\n", sock)
	// only the socket: no TCP or UDP port of its own on the server
	extra.WriteString("SocketBindDeny=any\nRestart=always\n")
	exec := "/bin/sh -c " + systemdQuote("exec "+app.Command)
	return cagedService(a, "Application "+app.Name+" of hosting account "+a.Name, "simple", exec, extra.String()), nil
}
