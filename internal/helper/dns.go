package helper

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/max-zit/hostzit/internal/hosting"
)

// PDNS is the PowerDNS Authoritative HTTP API (on loopback; the key is in a
// file only root can read).
type PDNS struct {
	URL     string // http://127.0.0.1:8081/api/v1/servers/localhost
	KeyFile string // /etc/hostzit/pdns-api.key
	Client  *http.Client
}

func (h *Helper) pdns(ctx context.Context, method, path string, body any, out any) error {
	if h.PDNS.URL == "" {
		return userErr("the DNS server is not set up")
	}
	key, err := h.Sys.ReadFile(h.PDNS.KeyFile)
	if err != nil {
		return userErr("the DNS server key is missing")
	}
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, h.PDNS.URL+path, rd)
	if err != nil {
		return err
	}
	req.Header.Set("X-API-Key", strings.TrimSpace(string(key)))
	req.Header.Set("Content-Type", "application/json")
	c := h.PDNS.Client
	if c == nil {
		c = &http.Client{Timeout: 30 * time.Second}
	}
	resp, err := c.Do(req)
	if err != nil {
		return fmt.Errorf("DNS server: %w", err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if resp.StatusCode == http.StatusNotFound {
		return errZoneMissing
	}
	if resp.StatusCode >= 300 {
		var e struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(b, &e)
		return fmt.Errorf("DNS server %s %s: %d %s", method, path, resp.StatusCode, e.Error)
	}
	if out != nil && len(b) > 0 {
		return json.Unmarshal(b, out)
	}
	return nil
}

var errZoneMissing = errors.New("zone not found")

type pdnsRecord struct {
	Content  string `json:"content"`
	Disabled bool   `json:"disabled"`
}

type pdnsRRSet struct {
	Name       string       `json:"name"`
	Type       string       `json:"type"`
	TTL        int          `json:"ttl,omitempty"`
	ChangeType string       `json:"changetype,omitempty"`
	Records    []pdnsRecord `json:"records"`
}

type pdnsZone struct {
	ID          string      `json:"id,omitempty"`
	Name        string      `json:"name"`
	Kind        string      `json:"kind,omitempty"`
	Nameservers []string    `json:"nameservers,omitempty"`
	RRSets      []pdnsRRSet `json:"rrsets,omitempty"`
	DNSSEC      bool        `json:"dnssec,omitempty"`
	SOAEdit     string      `json:"soa_edit_api,omitempty"`
	// Catalog is the catalog zone (RFC 9432) that lists this zone for
	// secondaries; "" when the zone is in none.
	Catalog string `json:"catalog,omitempty"`
}

type zoneArgs struct {
	Zone        string           `json:"zone"`
	Nameservers []string         `json:"nameservers"`
	Records     []hosting.Record `json:"records"`
	// Hostmaster is the SOA contact (e.g. hostmaster.example.com).
	Hostmaster string `json:"hostmaster"`
}

// soaEditAPI makes PowerDNS raise the SOA serial (YYYYMMDDnn) on every
// change through the API, so secondaries see that the zone changed.
const soaEditAPI = "DEFAULT"

// dnsApply makes the zone hold exactly the given records (desired state):
// the zone is created when missing, record sets that are not wanted any
// more are deleted, the rest replaced. The SOA serial is raised by
// PowerDNS (soa_edit_api) and secondaries are notified.
func (h *Helper) dnsApply(ctx context.Context, a zoneArgs) (any, error) {
	zone, err := hosting.NormalizeDomain(a.Zone)
	if err != nil {
		return nil, userErr(err.Error())
	}
	if len(a.Nameservers) == 0 || len(a.Nameservers) > 8 {
		return nil, userErr("the zone needs 1–8 name servers")
	}
	ns := make([]string, 0, len(a.Nameservers))
	for _, n := range a.Nameservers {
		d, err := hosting.NormalizeDomain(n)
		if err != nil {
			return nil, userErr("name server: " + err.Error())
		}
		ns = append(ns, d+".")
	}
	if len(a.Records) > 5000 {
		return nil, userErr("at most 5000 records per zone")
	}
	sets := map[string]*pdnsRRSet{}
	for _, r := range a.Records {
		c, err := hosting.CleanRecord(r, zone)
		if err != nil {
			return nil, userErr(err.Error())
		}
		k := hosting.FQDN(c.Name, zone) + "|" + c.Type
		s := sets[k]
		if s == nil {
			s = &pdnsRRSet{Name: hosting.FQDN(c.Name, zone), Type: c.Type, TTL: c.TTL, ChangeType: "REPLACE"}
			sets[k] = s
		}
		s.TTL = min(s.TTL, c.TTL)
		s.Records = append(s.Records, pdnsRecord{Content: c.Content})
	}
	// CNAME must stand alone at its name.
	names := map[string][]string{}
	for _, s := range sets {
		names[s.Name] = append(names[s.Name], s.Type)
	}
	for n, types := range names {
		if len(types) > 1 && contains(types, "CNAME") {
			return nil, userErr("a CNAME cannot share its name with other records: " + strings.TrimSuffix(n, "."))
		}
	}
	hm := "hostmaster." + zone + "."
	if a.Hostmaster != "" {
		d, err := hosting.NormalizeDomain(a.Hostmaster)
		if err != nil {
			return nil, userErr("SOA contact: " + err.Error())
		}
		hm = d + "."
	}
	soa := pdnsRRSet{Name: zone + ".", Type: "SOA", TTL: 3600, ChangeType: "REPLACE",
		Records: []pdnsRecord{{Content: fmt.Sprintf("%s %s 1 10800 3600 1209600 3600", ns[0], hm)}}}
	nsSet := pdnsRRSet{Name: zone + ".", Type: "NS", TTL: 86400, ChangeType: "REPLACE"}
	for _, n := range ns {
		nsSet.Records = append(nsSet.Records, pdnsRecord{Content: n})
	}

	var cur pdnsZone
	err = h.pdns(ctx, http.MethodGet, "/zones/"+zone+".", nil, &cur)
	created := false
	if errors.Is(err, errZoneMissing) {
		z := pdnsZone{Name: zone + ".", Kind: "Master", SOAEdit: soaEditAPI, RRSets: []pdnsRRSet{soa, nsSet}, Catalog: h.dnsCatalog()}
		z.RRSets[0].ChangeType, z.RRSets[1].ChangeType = "", ""
		if err := h.pdns(ctx, http.MethodPost, "/zones", z, &cur); err != nil {
			return nil, err
		}
		created = true
	} else if err != nil {
		return nil, err
	} else if cur.Kind != "Master" && cur.Kind != "Primary" || cur.SOAEdit != soaEditAPI {
		// zones made by older versions: primary zones send NOTIFY, and
		// their serial must rise with every change (secondaries compare it)
		_ = h.pdns(ctx, http.MethodPut, "/zones/"+zone+".", map[string]string{"kind": "Master", "soa_edit_api": soaEditAPI}, nil)
	}
	var patch []pdnsRRSet
	for _, s := range cur.RRSets {
		if s.Type == "SOA" || s.Type == "NS" && s.Name == zone+"." {
			continue
		}
		if _, ok := sets[s.Name+"|"+s.Type]; !ok && !strings.HasPrefix(s.Type, "TYPE") && s.Type != "DNSKEY" && s.Type != "CDS" && s.Type != "CDNSKEY" {
			patch = append(patch, pdnsRRSet{Name: s.Name, Type: s.Type, ChangeType: "DELETE", Records: []pdnsRecord{}})
		}
	}
	keys := make([]string, 0, len(sets))
	for k := range sets {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		patch = append(patch, *sets[k])
	}
	if !created {
		patch = append(patch, nsSet)
	}
	if err := h.pdns(ctx, http.MethodPatch, "/zones/"+zone+".", pdnsZone{Name: zone + ".", RRSets: patch}, nil); err != nil {
		return nil, userErr(err.Error())
	}
	_ = h.pdns(ctx, http.MethodPut, "/zones/"+zone+"./notify", nil, nil)
	return map[string]any{"created": created, "sets": len(sets)}, nil
}

func contains(xs []string, x string) bool {
	for _, v := range xs {
		if v == x {
			return true
		}
	}
	return false
}

type zoneRef struct {
	Zone string `json:"zone"`
}

func (h *Helper) dnsDelete(ctx context.Context, a zoneRef) (any, error) {
	zone, err := hosting.NormalizeDomain(a.Zone)
	if err != nil {
		return nil, userErr(err.Error())
	}
	err = h.pdns(ctx, http.MethodDelete, "/zones/"+zone+".", nil, nil)
	if errors.Is(err, errZoneMissing) {
		return nil, nil
	}
	return nil, err
}

// DNSZone is a zone on the DNS server (dns.zones).
type DNSZone struct {
	Name    string `json:"name"` // without the final dot
	Kind    string `json:"kind"`
	Catalog bool   `json:"catalog"` // the catalog zone itself
}

// dnsZones lists the zones on the DNS server: the panel compares them with
// its own list (zones left behind by a failed delete).
func (h *Helper) dnsZones(ctx context.Context, _ struct{}) (any, error) {
	var zones []pdnsZone
	if err := h.pdns(ctx, http.MethodGet, "/zones", nil, &zones); err != nil {
		return nil, err
	}
	catalog := h.dnsCatalog()
	out := make([]DNSZone, 0, len(zones))
	for _, z := range zones {
		out = append(out, DNSZone{Name: strings.TrimSuffix(z.Name, "."), Kind: z.Kind, Catalog: z.Kind == "Producer" || z.Kind == "Consumer" || catalog != "" && z.Name == catalog})
	}
	return out, nil
}

// nsec3 sets plain NSEC3 (RFC 9276: no extra iterations, no salt) on a
// signed zone and tells the secondaries. Not "narrow": PowerDNS computes
// narrow NSEC3 records on the fly and refuses to transfer such a zone ("not
// doing AXFR of an NSEC3 narrow zone"), so DNS-only servers never got a
// signed zone again (up to 0.9.4) and validating resolvers rejected their
// answers once the DS was at the registrar. The records change through the
// API, which rectifies the zone itself.
func (h *Helper) nsec3(ctx context.Context, zone string) {
	_, _ = h.Sys.Run(ctx, nil, "pdnsutil", "set-nsec3", zone, "1 0 0 -")
	_, _ = h.Sys.Run(ctx, nil, "pdnsutil", "rectify-zone", zone)
	h.zoneChanged(ctx, zone)
}

// zoneChanged raises the serial and sends NOTIFY: switching DNSSEC on or
// off does not touch the SOA, and the secondaries transfer a zone only
// when its serial rose.
func (h *Helper) zoneChanged(ctx context.Context, zone string) {
	_, _ = h.Sys.Run(ctx, nil, "pdnsutil", "increase-serial", zone)
	_ = h.pdns(ctx, http.MethodPut, "/zones/"+zone+"./notify", nil, nil)
}

// dnssecNoNarrow moves zones signed by 0.9.4 and older (NSEC3 narrow) to
// plain NSEC3 so the DNS-only servers can transfer them again (setup runs
// it after every update; zones already moved are skipped).
func (h *Helper) dnssecNoNarrow(ctx context.Context) {
	var zones []pdnsZone
	if err := h.pdns(ctx, http.MethodGet, "/zones", nil, &zones); err != nil {
		return
	}
	for _, z := range zones {
		name := strings.TrimSuffix(z.Name, ".")
		if !z.DNSSEC || !hosting.ValidDomain(name) {
			continue
		}
		out, err := h.Sys.Run(ctx, nil, "pdnsutil", "get-meta", name, "NSEC3NARROW")
		if err != nil || !strings.Contains(string(out), "NSEC3NARROW = 1") {
			continue
		}
		h.nsec3(ctx, name)
		h.logf("DNSSEC of %s moved from NSEC3 narrow to NSEC3 (secondaries can transfer it now)", name)
	}
}

type dnssecArgs struct {
	Zone string `json:"zone"`
	On   bool   `json:"on"`
}

// dnsDNSSEC signs or unsigns a zone and returns the DS records for the
// registrar.
func (h *Helper) dnsDNSSEC(ctx context.Context, a dnssecArgs) (any, error) {
	zone, err := hosting.NormalizeDomain(a.Zone)
	if err != nil {
		return nil, userErr(err.Error())
	}
	if !a.On {
		if _, err := h.Sys.Run(ctx, nil, "pdnsutil", "zone", "dnssec-disable", zone); err != nil {
			if _, err2 := h.Sys.Run(ctx, nil, "pdnsutil", "disable-dnssec", zone); err2 != nil {
				return nil, err
			}
		}
		h.zoneChanged(ctx, zone)
		return map[string]any{"ds": []string{}}, nil
	}
	if _, err := h.Sys.Run(ctx, nil, "pdnsutil", "secure-zone", zone); err != nil && !strings.Contains(err.Error(), "already secure") {
		return nil, err
	}
	h.nsec3(ctx, zone)
	out, err := h.Sys.Run(ctx, nil, "pdnsutil", "export-zone-ds", zone)
	if err != nil {
		return nil, err
	}
	var ds []string
	for _, l := range strings.Split(string(out), "\n") {
		f := strings.Fields(l)
		for i, x := range f {
			// "example.com. IN DS 12345 13 2 ab…": keep the SHA-256 digests
			if x == "DS" && len(f) == i+5 && f[i+3] == "2" {
				ds = append(ds, strings.Join(f[i+1:], " "))
			}
		}
	}
	return map[string]any{"ds": ds}, nil
}

type secondariesArgs struct {
	IPs []string `json:"ips"`
	// Catalog is the catalog zone (RFC 9432) the secondaries consume:
	// every zone of this server is listed in it, so a DNS-only server adds
	// and removes zones by itself.
	Catalog string `json:"catalog"`
}

const secondaryConf = "/etc/powerdns/pdns.d/hostzit-secondary.conf"

// dnsCatalog is the catalog zone new zones join ("" while none is set);
// it is kept as a comment in the secondaries file of PowerDNS.
func (h *Helper) dnsCatalog() string {
	b, err := h.Sys.ReadFile(secondaryConf)
	if err != nil {
		return ""
	}
	for _, l := range strings.Split(string(b), "\n") {
		if c, ok := strings.CutPrefix(l, "# catalog="); ok {
			return strings.TrimSpace(c)
		}
	}
	return ""
}

// secondaryConfText: only the entered secondaries may copy the zones and
// get NOTIFY. only-notify is empty so PowerDNS does not also notify the
// addresses of the NS records: found on h1 (0.9.4), where it notified the
// DNS-only servers' IPv6 addresses, they then asked for the zone over IPv6
// and were refused because only their IPv4 addresses were entered.
//
// Without secondaries nobody may copy the zones: PowerDNS allows AXFR from
// 127.0.0.0/8 and ::1 by default, and every hosting account reaches
// loopback, so a customer could download every zone and the catalog. An
// empty allow-axfr-ips allows nobody (the setting exists in every PowerDNS
// version, unlike disable-axfr, so an unknown option cannot stop pdns).
func secondaryConfText(catalog string, ips []string) string {
	if len(ips) == 0 {
		return "# HostZit (generated, do not edit)\n# catalog=\n# no secondaries: nobody may copy the zones (the default allows loopback, which every hosting account reaches)\nallow-axfr-ips=\nonly-notify=\n"
	}
	return "# HostZit (generated, do not edit)\n# catalog=" + catalog + "\nprimary=yes\nallow-axfr-ips=" + strings.Join(ips, ",") +
		"\nalso-notify=" + strings.Join(ips, ",") + "\nonly-notify=\n"
}

// pdnsConf is HostZit's main PowerDNS configuration (install.sh): when it
// is there, this server runs PowerDNS for its zones.
const pdnsConf = "/etc/powerdns/pdns.d/hostzit.conf"

// secondaryConfUpgrade (setup after an update) adds only-notify to a
// configuration written by 0.9.4 or older, and writes the configuration
// without secondaries where none was written yet (0.15 and older removed
// the file, which left PowerDNS's default AXFR from loopback).
func (h *Helper) secondaryConfUpgrade(ctx context.Context) {
	b, err := h.Sys.ReadFile(secondaryConf)
	if err != nil {
		if h.Sys.Exists(pdnsConf) && !h.Sys.Exists(secondaryConf) {
			if h.Sys.WriteFile(secondaryConf, []byte(secondaryConfText("", nil)), 0o644, 0, 0) == nil {
				_ = h.systemctl(ctx, "restart", "pdns")
			}
		}
		return
	}
	if strings.Contains(string(b), "\nonly-notify=") {
		return
	}
	if h.Sys.WriteFile(secondaryConf, append(bytes.TrimRight(b, "\n"), []byte("\nonly-notify=\n")...), 0o644, 0, 0) == nil {
		_ = h.systemctl(ctx, "restart", "pdns")
	}
}

// dnsSecondaries lets other name servers copy the zones (AXFR), tells them
// about changes (NOTIFY) and keeps every zone in the catalog zone.
func (h *Helper) dnsSecondaries(ctx context.Context, a secondariesArgs) (any, error) {
	ips, err := hosting.CleanNets(a.IPs)
	if err != nil {
		return nil, userErr(err.Error())
	}
	for _, ip := range ips {
		if strings.Contains(ip, "/") {
			return nil, userErr("enter single addresses of the secondary servers, not networks")
		}
	}
	catalog := ""
	if a.Catalog != "" {
		c, err := hosting.NormalizeDomain(a.Catalog)
		if err != nil {
			return nil, userErr("catalog zone: " + err.Error())
		}
		catalog = c + "."
	}
	// without secondaries the file stays, with AXFR closed (secondaryConfText)
	if err := h.Sys.WriteFile(secondaryConf, []byte(secondaryConfText(catalog, ips)), 0o644, 0, 0); err != nil {
		return nil, err
	}
	if err := h.systemctl(ctx, "restart", "pdns"); err != nil {
		return nil, err
	}
	members := 0
	if len(ips) > 0 && catalog != "" {
		if members, err = h.dnsFillCatalog(ctx, catalog); err != nil {
			return nil, err
		}
	}
	return map[string]int{"secondaries": len(ips), "catalog_zones": members}, nil
}

// dnsFillCatalog creates the producer catalog zone when missing and puts
// every primary zone into it; PowerDNS keeps the list current from then on
// (new zones join it at creation, deleted zones leave it).
func (h *Helper) dnsFillCatalog(ctx context.Context, catalog string) (int, error) {
	// PowerDNS may still be starting after the restart.
	var zones []pdnsZone
	var err error
	for i := 0; i < 20; i++ {
		if err = h.pdns(ctx, http.MethodGet, "/zones", nil, &zones); err == nil {
			break
		}
		time.Sleep(500 * time.Millisecond)
	}
	if err != nil {
		return 0, err
	}
	have := false
	for _, z := range zones {
		if z.Name == catalog {
			have = true
		}
	}
	if !have {
		// PowerDNS sets the serial of a producer zone to the Unix time on
		// every member change; the API default (SOA-EDIT-API DEFAULT) would
		// start it at YYYYMMDD01, which is larger until 2034, so secondaries
		// never fetched the catalog again (found on the first real servers).
		if err := h.pdns(ctx, http.MethodPost, "/zones", pdnsZone{Name: catalog, Kind: "Producer", SOAEdit: "OFF"}, nil); err != nil {
			return 0, err
		}
	}
	n := 0
	for _, z := range zones {
		// zones made before secondaries existed are Native: they become
		// primaries (send NOTIFY) like dnsApply does
		if z.Name == catalog || z.Kind != "Master" && z.Kind != "Primary" && z.Kind != "Native" {
			continue
		}
		n++
		if z.Catalog == catalog && z.Kind != "Native" && z.SOAEdit == soaEditAPI {
			continue
		}
		if err := h.pdns(ctx, http.MethodPut, "/zones/"+z.Name, map[string]string{"kind": "Master", "catalog": catalog, "soa_edit_api": soaEditAPI}, nil); err != nil {
			return n, err
		}
	}
	_ = h.pdns(ctx, http.MethodPut, "/zones/"+catalog+"/notify", nil, nil)
	return n, nil
}
