#!/bin/bash
# HostZit installer for Debian 13.
#
#   install.sh [--mode shared|dedicated] [--version X.Y.Z | --local DIR] [--no-dns] [--php "8.3 8.4"]
#   install.sh --dns-only --primary IP --catalog NAME   (second name server only)
#   install.sh --package hostzit_X_amd64.deb          (HostZit from a local package, e.g. the appliance)
#
# Installs the server software HostZit drives (nginx, PHP-FPM, MariaDB,
# PowerDNS, PostgreSQL, OpenSSH, quota tools, WP-CLI), creates the hostzit
# user and database, configures PowerDNS with its API on loopback only, and
# installs hostzit-server + hostzit-helper (from a release, or from DIR with
# freshly built binaries). Run it as root on a fresh server.
set -euo pipefail

MODE=shared LOCAL="" DNS=1 PHPS="" HZ_VERSION="" DNSONLY=0 PRIMARY="" CATALOG="" PACKAGE=""
while [ $# -gt 0 ]; do
	case "$1" in
	--mode) MODE=$2; shift 2 ;;
	--local) LOCAL=$2; shift 2 ;;
	--no-dns) DNS=0; shift ;;
	--php) PHPS=$2; shift 2 ;;
	--version) HZ_VERSION=$2; shift 2 ;;
	--package) PACKAGE=$2; shift 2 ;;
	--dns-only) DNSONLY=1; shift ;;
	--primary) PRIMARY=$2; shift 2 ;;
	--catalog) CATALOG=$2; shift 2 ;;
	*) echo "unknown option $1" >&2; exit 2 ;;
	esac
done
[ "$(id -u)" = 0 ] || { echo "run as root" >&2; exit 1; }
. /etc/os-release
# only Debian 13 is tested and supported
[ "${ID:-}" = debian ] && [ "${VERSION_ID:-}" = 13 ] || { echo "Debian 13 is required (found ${PRETTY_NAME:-an unknown system})" >&2; exit 1; }
export DEBIAN_FRONTEND=noninteractive
say() { printf '\n==> %s\n' "$*"; }

# systemd-resolved's stub listener holds 127.0.0.53:53; the server's own
# lookups keep working through /run/systemd/resolve/resolv.conf. LLMNR
# and multicast DNS (5355, 5353) are for home networks, not for a server
# on the internet. Called before PowerDNS is installed: its package starts
# it at once, and that failed while the stub still held port 53.
free_port53() {
	if systemctl is-active -q systemd-resolved; then
		install -d /etc/systemd/resolved.conf.d
		printf '[Resolve]\nDNSStubListener=no\nLLMNR=no\nMulticastDNS=no\n' > /etc/systemd/resolved.conf.d/hostzit.conf
		ln -sf /run/systemd/resolve/resolv.conf /etc/resolv.conf
		systemctl restart systemd-resolved
	fi
}

# DNS-only server: only PowerDNS, as secondary of
# one or more HostZit servers. Each primary publishes a catalog zone (RFC
# 9432) listing its zones; this server consumes it, so zones are added and
# removed here by themselves. Run again with another --primary/--catalog to
# follow one more HostZit server.
if [ "$DNSONLY" = 1 ]; then
	[ -n "$PRIMARY" ] && [ -n "$CATALOG" ] || { echo "--dns-only needs --primary IP and --catalog NAME (shown in the admin panel: Settings → Hosting)" >&2; exit 2; }
	# --primary may list the primary's addresses (IPv4,IPv6): it sends NOTIFY
	# from its IPv6 address to secondaries entered with IPv6
	case "$PRIMARY" in *[!0-9a-fA-F.:,]*|,*|*,) echo "--primary must be IP addresses separated by commas" >&2; exit 2 ;; esac
	PRIMARIES=$(echo "$PRIMARY" | tr ',' ' ')
	case "$CATALOG" in *[!a-zA-Z0-9.-]*|.*) echo "--catalog must be a DNS name" >&2; exit 2 ;; esac
	CATALOG=${CATALOG%.}
	say "PowerDNS (DNS-only server)"
	free_port53
	apt-get update -q
	apt-get -y -q install pdns-server pdns-backend-sqlite3 sqlite3 nftables
	db=/var/lib/powerdns/pdns.sqlite3
	if [ ! -s "$db" ]; then
		install -d -o pdns -g pdns /var/lib/powerdns
		sqlite3 "$db" < /usr/share/pdns-backend-sqlite3/schema/schema.sqlite3.sql
		chown pdns:pdns "$db"; chmod 640 "$db"
	fi
	rm -f /etc/powerdns/pdns.d/bind.conf
	# every primary that was added (one per line) may send NOTIFY
	install -d -m 0755 /etc/hostzit
	touch /etc/hostzit/dns-primaries
	for p in $PRIMARIES; do grep -qxF "$p" /etc/hostzit/dns-primaries || echo "$p" >> /etc/hostzit/dns-primaries; done
	cat > /etc/powerdns/pdns.d/hostzit-dnsonly.conf <<EOF
# HostZit DNS-only server (generated)
launch=gsqlite3
gsqlite3-database=$db
gsqlite3-dnssec=yes
secondary=yes
allow-notify-from=$(paste -sd, /etc/hostzit/dns-primaries)
local-address=0.0.0.0, ::
api=no
EOF
	chmod 644 /etc/powerdns/pdns.d/hostzit-dnsonly.conf
	free_port53
	systemctl enable pdns >/dev/null 2>&1
	if ! systemctl restart pdns; then
		if systemd-detect-virt -c -q; then
			echo "PowerDNS could not start in this container: switch on nesting (Proxmox: the container's Options → Features → Nesting) and run the command again." >&2
		fi
		exit 1
	fi
	sleep 1
	# list-all-zones prints the names without the final dot (up to 0.9.4 a
	# second run stopped here with "exists already")
	if ! pdnsutil list-all-zones 2>/dev/null | grep -qxF -e "$CATALOG" -e "$CATALOG."; then
		pdnsutil create-secondary-zone "$CATALOG" $PRIMARIES >/dev/null
	fi
	pdnsutil set-kind "$CATALOG" consumer >/dev/null
	pdnsutil change-secondary-zone-primary "$CATALOG" $PRIMARIES >/dev/null 2>&1 || true
	# zones the catalog brought earlier keep the primaries of that time: give
	# the ones from this HostZit server all its addresses, else NOTIFY from a
	# newly listed address is refused ("not a primary")
	sqlite3 "$db" "SELECT name, master FROM domains WHERE type='SLAVE'" 2>/dev/null | while IFS='|' read -r zone masters; do
		[ "$zone" = "$CATALOG" ] && continue
		masters=$(echo "$masters" | tr -d ' ') # stored as "IP, IP"
		for p in $PRIMARIES; do
			case ",$masters," in *",$p,"*|*",$p:53,"*|*",[$p]:53,"*)
				pdnsutil change-secondary-zone-primary "$zone" $PRIMARIES >/dev/null 2>&1 || true
				break ;;
			esac
		done
	done
	# fetch the catalog now instead of waiting for the next NOTIFY
	pdns_control retrieve "$CATALOG" >/dev/null 2>&1 || true
	say "Done"
	echo "This server follows the zones of $PRIMARY (catalog $CATALOG)."
	echo "On that HostZit server enter ALL addresses of this server (IPv4 and IPv6) under Settings → Hosting → Secondary name servers:"
	hostname -I | tr ' ' '\n' | grep -v '^$' | sed 's/^/  /'
	exit 0
fi

say "Installing server software"
# the appliance may start without internet: its packages are already there
apt-get update -q || echo "WARNING: the package lists could not be updated (no internet?); using the installed ones"
pkgs="openssl nginx libnginx-mod-http-modsecurity modsecurity-crs mariadb-server postgresql openssh-server quota curl ca-certificates unzip nftables fail2ban"
[ "$DNS" = 1 ] && pkgs="$pkgs pdns-server pdns-backend-sqlite3 sqlite3"
if [ -z "$PHPS" ]; then
	PHPS=$(apt-cache search --names-only '^php[0-9.]+-fpm$' | sed -E 's/^php([0-9.]+)-fpm.*/\1/' | sort -V | tail -1)
fi
for v in $PHPS; do
	for e in fpm cli mysql xml mbstring curl gd zip intl opcache imagick bcmath; do pkgs="$pkgs php$v-$e"; done
done
[ "$DNS" = 1 ] && free_port53
apt-get -y -q install $pkgs
for v in $PHPS; do systemctl disable --now "php$v-fpm" >/dev/null 2>&1 || true; done

say "HostZit user and database"
id hostzit >/dev/null 2>&1 || useradd --system --home-dir /var/lib/hostzit/panel --shell /usr/sbin/nologin hostzit
install -d -m 0711 /var/lib/hostzit
install -d -m 0700 -o hostzit -g hostzit /var/lib/hostzit/panel
install -d -m 0750 -o root -g hostzit /etc/hostzit
if [ ! -f /etc/hostzit/server.env ]; then
	pw=$(head -c 24 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 30)
	# The password goes in on stdin (not on a command line) and only into a
	# statement that cannot fail: a failed CREATE ROLE (role exists from an
	# earlier run) would be written with its password to the PostgreSQL log.
	runuser -u postgres -- psql -q -v ON_ERROR_STOP=1 <<EOF
\set pw '$pw'
SELECT format('%s ROLE hostzit LOGIN PASSWORD %L', CASE WHEN EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'hostzit') THEN 'ALTER' ELSE 'CREATE' END, :'pw') \gexec
EOF
	runuser -u postgres -- psql -q -tc "SELECT 1 FROM pg_database WHERE datname='hostzit'" | grep -q 1 || runuser -u postgres -- createdb -O hostzit hostzit
	umask 027
	printf 'HOSTZIT_DB=postgres://hostzit:%s@127.0.0.1/hostzit?sslmode=disable\n' "$pw" > /etc/hostzit/server.env
	chgrp hostzit /etc/hostzit/server.env
	umask 022
fi

if [ "$DNS" = 1 ]; then
	say "PowerDNS (authoritative, API on loopback)"
	db=/var/lib/powerdns/pdns.sqlite3
	if [ ! -f "$db" ]; then
		install -d -o pdns -g pdns /var/lib/powerdns
		sqlite3 "$db" < /usr/share/pdns-backend-sqlite3/schema/schema.sqlite3.sql
		chown pdns:pdns "$db"; chmod 640 "$db"
	fi
	[ -f /etc/hostzit/pdns-api.key ] || { head -c 32 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' > /etc/hostzit/pdns-api.key; chmod 600 /etc/hostzit/pdns-api.key; }
	rm -f /etc/powerdns/pdns.d/bind.conf
	# holds the API key: never readable by others, not even for a moment
	rm -f /etc/powerdns/pdns.d/hostzit.conf
	(umask 077; : > /etc/powerdns/pdns.d/hostzit.conf)
	cat > /etc/powerdns/pdns.d/hostzit.conf <<EOF
# HostZit (generated)
launch=gsqlite3
gsqlite3-database=$db
gsqlite3-dnssec=yes
api=yes
api-key=$(cat /etc/hostzit/pdns-api.key)
webserver=yes
webserver-address=127.0.0.1
webserver-port=8081
webserver-allow-from=127.0.0.1,::1
local-address=0.0.0.0, ::
EOF
	chmod 640 /etc/powerdns/pdns.d/hostzit.conf; chgrp pdns /etc/powerdns/pdns.d/hostzit.conf
	free_port53
	systemctl enable pdns >/dev/null 2>&1
	systemctl restart pdns
fi

say "Disk quotas"
if (quotaon -p -u / 2>&1 || true) | grep -q " is on"; then
	echo "user quotas are active on /"
else
	fstype=$(findmnt -no FSTYPE /)
	if [ "$fstype" = ext4 ] && ! grep -Eq '^\S+\s+/\s+\S+\s+\S*usrjquota' /etc/fstab; then
		sed -i -E 's#^(\S+\s+/\s+ext4\s+)(\S+)#\1\2,usrjquota=aquota.user,jqfmt=vfsv1#' /etc/fstab
		mount -o remount / && quotacheck -cum / && quotaon -u / || echo "WARNING: quotas could not be switched on; disk limits are not enforced"
	else
		echo "WARNING: switch on user quotas for the file system of /home ($fstype) to enforce disk limits"
	fi
fi

say "WP-CLI"
# A pinned release, checked against its published SHA-512: the file runs
# for every account and in the helper's version probe (build-iso.sh reads
# these two lines too).
WP_CLI_VERSION=3.0.1
WP_CLI_SHA512=1483f4d6e463633adf961044b8dee3d231e74a5b44351cc37705ae42d48314262bd8f026218347211fab8b515d270f678d9665b97359de90c050403c70b6b66d
if [ ! -x /usr/local/bin/wp ]; then
	wpf=$(mktemp)
	if curl -fsSL -o "$wpf" "https://github.com/wp-cli/wp-cli/releases/download/v$WP_CLI_VERSION/wp-cli-$WP_CLI_VERSION.phar" &&
		echo "$WP_CLI_SHA512  $wpf" | sha512sum -c - >/dev/null 2>&1; then
		install -m 0755 "$wpf" /usr/local/bin/wp
	else
		echo "WARNING: WP-CLI could not be downloaded or its checksum does not match"
	fi
	rm -f "$wpf"
fi

say "HostZit programs"
install -d /usr/lib/hostzit
if [ -n "$PACKAGE" ]; then
	apt-get -y -q install "$(readlink -f "$PACKAGE")"
elif [ -n "$LOCAL" ]; then
	install -m 0755 "$LOCAL/hostzit-server" /usr/bin/hostzit-server
	install -m 0755 "$LOCAL/hostzit-helper" /usr/lib/hostzit/hostzit-helper
	install -m 0644 "$LOCAL/hostzit-server.service" "$LOCAL/hostzit-helper.service" "$LOCAL/hostzit-firewall.service" /etc/systemd/system/
else
	# the newest signed release (or --version), checked with the release keys
	KEYS="gFkXf9LiCCULQac6VWKZygNtgRfT/t4IwQfM93TrvL4=" # public key, not a secret  gitleaks:allow
	SOURCE=${HOSTZIT_SOURCE:-https://github.com/Max-Zit/hostzit/releases}
	WORK=$(mktemp -d); trap 'rm -rf "$WORK"' EXIT
	case "$SOURCE" in
		https://github.com/*) if [ -n "$HZ_VERSION" ]; then BASE="$SOURCE/download/v$HZ_VERSION"; else BASE="$SOURCE/latest/download"; fi ;;
		*) BASE="$SOURCE" ;;
	esac
	curl -fsSL -o "$WORK/manifest.json" "$BASE/manifest.json" || { echo "no release found at $BASE" >&2; exit 1; }
	curl -fsSL -o "$WORK/manifest.json.sig" "$BASE/manifest.json.sig" || { echo "the release has no signature" >&2; exit 1; }
	base64 -d "$WORK/manifest.json.sig" > "$WORK/sig.bin"
	OK=0
	for k in $KEYS; do
		printf -- '-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEA%s\n-----END PUBLIC KEY-----\n' "$k" > "$WORK/key.pem"
		openssl pkeyutl -verify -pubin -inkey "$WORK/key.pem" -rawin -in "$WORK/manifest.json" -sigfile "$WORK/sig.bin" >/dev/null 2>&1 && OK=1 && break
	done
	[ $OK = 1 ] || { echo "the release is not signed with a HostZit release key" >&2; exit 1; }
	ARCH=$(dpkg --print-architecture)
	# the values are read as plain lines (never run as shell code) and
	# checked before use
	REL_VERSION="" PKG="" PKG_SHA=""
	{ read -r REL_VERSION; read -r PKG; read -r PKG_SHA; } < <(awk -v arch="linux-$ARCH" '
		/^  "version":/ { ver = $2; gsub(/[",]/, "", ver) }
		/^    \{/ { name = kind = format = sum = plat = "" }
		/"name":/ { name = $2; gsub(/[",]/, "", name) }
		/"kind":/ { kind = $2; gsub(/[",]/, "", kind) }
		/"format":/ { format = $2; gsub(/[",]/, "", format) }
		/"platform":/ { plat = $2; gsub(/[",]/, "", plat) }
		/"sha256":/ { sum = $2; gsub(/[",]/, "", sum) }
		/^    \}/ { if (kind == "server" && format == "deb" && plat == arch) { pkg = name; pkgsum = sum } }
		END { printf "%s\n%s\n%s\n", ver, pkg, pkgsum }
	' "$WORK/manifest.json") || true
	case "$REL_VERSION" in *[!0-9.]*|"") echo "the release manifest has no valid version" >&2; exit 1 ;; esac
	# a mirror serves one release whatever --version asks for, and an old
	# signed manifest stays valid: install only the version asked for
	if [ -n "$HZ_VERSION" ] && [ "$REL_VERSION" != "${HZ_VERSION#v}" ]; then
		echo "the release source offers version $REL_VERSION, not $HZ_VERSION" >&2; exit 1
	fi
	case "$PKG" in ""|*/*|*..*) echo "the release has no package for $ARCH" >&2; exit 1 ;; esac
	[[ $PKG =~ ^[A-Za-z0-9._+-]+$ ]] || { echo "the release has no valid package name" >&2; exit 1; }
	[[ $PKG_SHA =~ ^[0-9a-f]{64}$ ]] || { echo "the release has no valid checksum for $PKG" >&2; exit 1; }
	curl -fsSL -o "$WORK/$PKG" "$BASE/$PKG"
	echo "$PKG_SHA  $WORK/$PKG" | sha256sum -c - >/dev/null || { echo "the checksum of $PKG does not match the signed release" >&2; exit 1; }
	apt-get -y -q install "$WORK/$PKG"
fi
systemctl daemon-reload
# setup first (groups, folders), then (re)start the helper so it knows them
/usr/lib/hostzit/hostzit-helper setup >/dev/null
systemctl enable hostzit-helper >/dev/null 2>&1
systemctl restart hostzit-helper
sleep 1
systemctl enable hostzit-server hostzit-firewall >/dev/null 2>&1
systemctl restart hostzit-server
sleep 3
say "Done"
tok=/var/lib/hostzit/panel/setup-token.txt
ip=$(hostname -I | awk '{print $1}')
echo "Admin panel:    https://$ip:8442/  (only from private networks at first)"
echo "Customer panel: https://$ip:8443/"
[ -f "$tok" ] && echo "Setup token:    $(cat $tok)"
echo "Mode: $MODE (set it in Settings → Hosting)"
