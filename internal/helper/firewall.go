package helper

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/max-zit/hostzit/internal/hosting"
)

// Ports that are always open when the inbound firewall is on: SSH/SFTP,
// DNS, the websites (UDP 443 for HTTP/3: every site with a certificate
// listens on QUIC and offers it with Alt-Svc). The panel ports come from the panel, the SSH ports
// the SSH server really uses are added by the helper, so a changed SSH
// port can never lock the administrator out.
var (
	inboundTCP = []int{22, 53, 80, 443}
	inboundUDP = []int{53, 443}
	// EmailZit on the same server: SMTP, submission, IMAP and POP3 over
	// TLS, its panel
	emailzitTCP = []int{25, 465, 587, 993, 995, 8444}
)

// emailzitMarker is installed by EmailZit's server package.
const emailzitMarker = "/usr/sbin/emailzit-sendmail"

// Inbound is the default-deny rule for connections from outside: only
// the listed ports are open (plus answers to the server's own
// connections, ICMP and DHCP replies).
type Inbound struct {
	TCP []int
	UDP []int
}

// defaultPanelPorts are the panel ports when the panel did not send its own
// (the first firewall written by system.setup, before the panel runs).
var defaultPanelPorts = []int{8442, 8443}

// FirewallConf is the nftables table of HostZit: hosting accounts cannot
// send mail directly (spam from hacked websites) nor reach the panels on
// this server (panel = the ports of the admin and the customer panel),
// blocked addresses cannot reach the server and, with in set, everything
// else than the open ports is dropped.
//
// The output rules hold whether the inbound firewall is on or off: they
// only match processes of hosting accounts (uids UIDBase+1 …), never the
// panel, the helper, nginx, EmailZit or the administrator's SSH sessions,
// and new accounts are covered without rewriting the table. The panel rule
// matches connections to an address of this server (they leave through
// lo, also when the server's public address is used), so a website can
// still talk to a HostZit panel on another server.
//
// panelAddrs are panels that listen on one address only ("10.0.0.5:443",
// "[2001:db8::5]:8442"): only connections to that address and port are
// refused, so a panel on a specific address with port 443 does not cut the
// accounts off their own websites over loopback HTTPS. Panels on all
// addresses come in panel (port only).
func FirewallConf(blocked []string, in *Inbound, panel []int, panelAddrs []string) string {
	var v4, v6 []string
	for _, b := range blocked {
		if strings.Contains(b, ":") {
			v6 = append(v6, b)
		} else {
			v4 = append(v4, b)
		}
	}
	elems := func(l []string) string {
		if len(l) == 0 {
			return ""
		}
		return "\n        elements = { " + strings.Join(l, ", ") + " }"
	}
	policy, rules := "accept", ""
	if in != nil {
		policy = "drop"
		rules = `
        iif lo accept
        ct state established,related accept
        ct state invalid drop
        meta l4proto { icmp, ipv6-icmp } accept
        udp dport { 68, 546 } accept`
		if len(in.TCP) > 0 {
			rules += "\n        tcp dport { " + joinPorts(in.TCP) + " } accept"
		}
		if len(in.UDP) > 0 {
			rules += "\n        udp dport { " + joinPorts(in.UDP) + " } accept"
		}
	}
	if len(panel) == 0 && len(panelAddrs) == 0 {
		panel = defaultPanelPorts
	}
	accounts := fmt.Sprintf("meta skuid %d-%d", hosting.UIDBase+1, hosting.UIDBase+hosting.MaxAccounts)
	panelRule := ""
	if len(panel) > 0 {
		panelRule = fmt.Sprintf("\n        %s oif lo tcp dport { %s } counter reject with tcp reset", accounts, joinPorts(panel))
	}
	for _, pa := range panelAddrs {
		ap, err := netip.ParseAddrPort(pa)
		if err != nil {
			continue // checked by the caller
		}
		addr, fam := ap.Addr().Unmap(), "ip"
		if addr.Is6() {
			fam = "ip6"
		}
		panelRule += fmt.Sprintf("\n        %s oif lo %s daddr %s tcp dport %d counter reject with tcp reset", accounts, fam, addr, ap.Port())
	}
	return fmt.Sprintf(`# HostZit (generated, do not edit)
table inet hostzit {}
delete table inet hostzit
table inet hostzit {
    set blocked4 {
        type ipv4_addr
        flags interval%s
    }
    set blocked6 {
        type ipv6_addr
        flags interval%s
    }
    chain input {
        type filter hook input priority -5; policy %s;
        ip saddr @blocked4 drop
        ip6 saddr @blocked6 drop%s
    }
    chain output {
        type filter hook output priority 0; policy accept;
        %[5]s tcp dport { 25, 465, 587 } counter reject with tcp reset
        %[5]s oif lo tcp dport { %[7]s } counter reject with tcp reset%[6]s
    }
}
`, elems(v4), elems(v6), policy, rules, accounts, panelRule, joinPorts(accountsNoLoopback))
}

// accountsNoLoopback are services on this server the hosting accounts
// never use, refused to their processes over loopback: PostgreSQL (5432;
// HostZit gives customers MariaDB only, and a database there is only
// password-protected). Not 3306: the customers' own databases are there.
var accountsNoLoopback = []int{5432}

func joinPorts(l []int) string {
	s := make([]string, len(l))
	for i, p := range l {
		s[i] = strconv.Itoa(p)
	}
	return strings.Join(s, ", ")
}

// portSet merges port lists into a sorted list without duplicates; ports
// outside 1–65535 are an error.
func portSet(lists ...[]int) ([]int, error) {
	var out []int
	for _, l := range lists {
		for _, p := range l {
			if p < 1 || p > 65535 {
				return nil, fmt.Errorf("invalid port %d", p)
			}
			if !slices.Contains(out, p) {
				out = append(out, p)
			}
		}
	}
	slices.Sort(out)
	return out, nil
}

type firewallArgs struct {
	Blocked []string `json:"blocked"`
	// Inbound switches the default-deny rule on; TCP/UDP are the ports
	// opened in addition to the fixed ones (the panel ports among them)
	Inbound bool  `json:"inbound"`
	TCP     []int `json:"tcp"`
	UDP     []int `json:"udp"`
	// Panel are the ports of the admin and the customer panel (saved and
	// running): hosting accounts may not connect to them on this server.
	// Empty = 8442 and 8443.
	Panel []int `json:"panel"`
	// PanelAddrs are panels on one address only ("10.0.0.5:443"): only
	// that address and port are closed to the accounts.
	PanelAddrs []string `json:"panel_addrs,omitempty"`
}

type firewallResult struct {
	Blocked int   `json:"blocked"`
	Inbound bool  `json:"inbound"`
	TCP     []int `json:"tcp,omitempty"`
	UDP     []int `json:"udp,omitempty"`
}

func (h *Helper) firewall(ctx context.Context, a firewallArgs) (any, error) {
	list, err := hosting.CleanNets(a.Blocked)
	if err != nil {
		return nil, userErr(err.Error())
	}
	res := firewallResult{Blocked: len(list), Inbound: a.Inbound}
	var in *Inbound
	if a.Inbound {
		var mail []int
		if h.Sys.Exists(emailzitMarker) {
			mail = emailzitTCP
		}
		tcp, err := portSet(inboundTCP, h.sshdPorts(ctx), mail, a.TCP)
		if err != nil {
			return nil, userErr(err.Error())
		}
		udp, err := portSet(inboundUDP, a.UDP)
		if err != nil {
			return nil, userErr(err.Error())
		}
		in = &Inbound{TCP: tcp, UDP: udp}
		res.TCP, res.UDP = tcp, udp
	}
	panels := a.Panel
	if len(panels) == 0 && len(a.PanelAddrs) == 0 {
		panels = defaultPanelPorts
	}
	panel, err := portSet(panels, h.localServicePorts())
	if err != nil {
		return nil, userErr(err.Error())
	}
	var addrs []string
	for _, pa := range a.PanelAddrs {
		ap, err := netip.ParseAddrPort(pa)
		if err != nil || ap.Port() == 0 || ap.Addr().Zone() != "" {
			return nil, userErr("invalid panel address " + pa)
		}
		if ap.Addr().IsUnspecified() {
			// 0.0.0.0 / [::]: every address, the port alone
			if panel, err = portSet(panel, []int{int(ap.Port())}); err != nil {
				return nil, userErr(err.Error())
			}
			continue
		}
		if s := ap.String(); !slices.Contains(addrs, s) && !slices.Contains(panel, int(ap.Port())) {
			addrs = append(addrs, s)
		}
	}
	// the table is checked (nft -c) in a file of its own first and replaces
	// the loaded one only when nftables accepts it: firewall.nft is loaded
	// again at every boot, and a broken one left the server without any
	// firewall after the next restart (overlapping networks in a set were
	// enough, see MergeNets)
	conf := []byte(FirewallConf(MergeNets(list), in, panel, addrs))
	if err := h.Sys.WriteFile(firewallNew, conf, 0o600, 0, 0); err != nil {
		return nil, err
	}
	defer h.Sys.Remove(firewallNew) //nolint:errcheck
	if out, err := h.Sys.Run(ctx, nil, "nft", "-c", "-f", firewallNew); err != nil {
		return nil, userErr("the firewall was not changed, nftables refused the new rules: " + tail(string(out)+" "+err.Error(), 300))
	}
	if err := h.Sys.WriteFile(firewallFile, conf, 0o600, 0, 0); err != nil {
		return nil, err
	}
	if _, err := h.Sys.Run(ctx, nil, "nft", "-f", firewallFile); err != nil {
		return nil, err
	}
	return res, nil
}

const (
	firewallFile = "/etc/hostzit/firewall.nft"
	firewallNew  = "/etc/hostzit/firewall.nft.new"
)

// MergeNets turns a list of addresses and networks into one without
// overlaps: an address or network inside another one of the list is
// dropped (and duplicates with it). nftables refuses an interval set
// whose elements overlap ("conflicting intervals"), e.g. 192.0.2.0/24
// next to 192.0.2.7. Entries that do not parse stay as they are (the
// caller cleaned them with hosting.CleanNets).
func MergeNets(list []string) []string {
	type net struct {
		p   netip.Prefix
		raw string
	}
	var nets []net
	var other []string
	for _, s := range list {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			a, aerr := netip.ParseAddr(s)
			if aerr != nil {
				other = append(other, s)
				continue
			}
			p = netip.PrefixFrom(a, a.BitLen())
		}
		nets = append(nets, net{p: p.Masked(), raw: s})
	}
	// widest first: a network is kept only when no kept one contains it
	slices.SortStableFunc(nets, func(a, b net) int { return a.p.Bits() - b.p.Bits() })
	var kept []net
	for _, n := range nets {
		inside := false
		for _, k := range kept {
			if k.p.Addr().Is4() == n.p.Addr().Is4() && k.p.Contains(n.p.Addr()) {
				inside = true
				break
			}
		}
		if !inside {
			kept = append(kept, n)
		}
	}
	out := make([]string, 0, len(kept)+len(other))
	for _, s := range list {
		for _, k := range kept {
			if k.raw == s && !slices.Contains(out, s) {
				out = append(out, s)
			}
		}
	}
	return append(out, other...)
}

// emailzitPanelPort is the admin panel of EmailZit (agreed default).
const emailzitPanelPort = 8444

// localServicePorts are the other management ports on this server that
// hosting accounts may not reach: the PowerDNS API (its port from the
// helper's --pdns-url when that is a local address, else 8081) and, when
// EmailZit is installed here, its panel. The panel (user hostzit), the
// helper, EmailZit and root are not hosting uids and still reach them.
func (h *Helper) localServicePorts() []int {
	out := []int{pdnsAPIPort(h.PDNS.URL)}
	if h.Sys.Exists(emailzitMarker) {
		out = append(out, emailzitPanelPort)
		out = append(out, emailzitLocalPorts...)
	}
	return out
}

// emailzitLocalPorts are EmailZit's services on 127.0.0.1 that hosting
// accounts must not reach: Rspamd's proxy/milter (11332), normal worker
// (11333) and controller (11334, without a password it shows the mail
// history of every mailbox and changes the spam settings), Valkey/Redis
// (6379) and EmailZit's policy guard (10032). EmailZit 0.17.1 and later
// moved the Rspamd ones to unix sockets; they stay here for older ones.
var emailzitLocalPorts = []int{11332, 11333, 11334, 6379, 10032}

// pdnsAPIPort is the port of a local PowerDNS API address (8081 when the
// address is not a local one or names no port).
func pdnsAPIPort(raw string) int {
	u, err := url.Parse(raw)
	if err != nil || u.Port() == "" {
		return 8081
	}
	host := u.Hostname()
	if ip := net.ParseIP(host); host != "localhost" && (ip == nil || !ip.IsLoopback()) {
		return 8081
	}
	p, err := strconv.Atoi(u.Port())
	if err != nil || p < 1 || p > 65535 {
		return 8081
	}
	return p
}

// sshdPorts are the ports the SSH server listens on ("port N" lines of
// sshd -T); none when it cannot tell.
func (h *Helper) sshdPorts(ctx context.Context) []int {
	out, err := h.Sys.Run(ctx, nil, "sshd", "-T")
	if err != nil {
		return nil
	}
	return parseSSHDPorts(out)
}

func parseSSHDPorts(out []byte) []int {
	var l []int
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) == 2 && f[0] == "port" {
			if p, err := strconv.Atoi(f[1]); err == nil && p > 0 && p < 65536 {
				l = append(l, p)
			}
		}
	}
	return l
}
