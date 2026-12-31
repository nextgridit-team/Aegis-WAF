package app

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
)

var cloudflareEdgeIDPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

const (
	cloudflareSealContext     = ":cloudflare-token"
	cloudflareConsoleLink     = "https://dash.cloudflare.com/profile/api-tokens"
	cloudflareMaxApplications = 512
)

type cloudflarePermissionDef struct {
	Key          string `json:"key"`
	Name         string `json:"name"`
	Purpose      string `json:"purpose"`
	Prefilled    bool   `json:"prefilled"`
	templateKey  string
	templateType string
}

var cloudflareRequiredPermissions = []cloudflarePermissionDef{
	{Key: "zone_read", Name: "Zone → Zone → Read", Purpose: "Find the Cloudflare zones that hold your applications.", templateKey: "zone", templateType: "read"},
	{Key: "dns_read", Name: "Zone → DNS → Read", Purpose: "Tell whether an application hostname is proxied by Cloudflare.", templateKey: "dns", templateType: "read"},
	{Key: "zone_waf_edit", Name: "Zone → Zone WAF → Edit", Purpose: "Write the block rule Aegis creates in each zone."},
	{Key: "filter_lists_edit", Name: "Account → Account Filter Lists → Edit", Purpose: "Create and maintain the Aegis blocklist."},
}

type cloudflarePermissionStatus struct {
	Key     string `json:"key"`
	Name    string `json:"name"`
	Purpose string `json:"purpose"`
	Status  string `json:"status"`
	Detail  string `json:"detail,omitempty"`
}

type cloudflareHostStatus struct {
	Hostname string `json:"hostname"`
	ZoneID   string `json:"zone_id,omitempty"`
	ZoneName string `json:"zone_name,omitempty"`
	Proxied  bool   `json:"proxied"`
	Status   string `json:"status"`
}

type cloudflareApplicationStatus struct {
	SiteID    int64                  `json:"site_id"`
	Name      string                 `json:"name"`
	Hostnames []string               `json:"hostnames"`
	Selected  bool                   `json:"selected"`
	Proxied   bool                   `json:"proxied"`
	ZoneID    string                 `json:"zone_id,omitempty"`
	ZoneName  string                 `json:"zone_name,omitempty"`
	Status    string                 `json:"status"`
	Hosts     []cloudflareHostStatus `json:"hosts"`
}

type cloudflareAccount struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

type cloudflareTestReport struct {
	OK             bool                          `json:"ok"`
	TokenStatus    string                        `json:"token_status"`
	TokenExpiresOn *time.Time                    `json:"token_expires_on"`
	Account        *cloudflareAccount            `json:"account,omitempty"`
	Permissions    []cloudflarePermissionStatus  `json:"permissions"`
	Applications   []cloudflareApplicationStatus `json:"applications"`
	Problems       []string                      `json:"problems"`
	CreateTokenURL string                        `json:"create_token_url"`
}

type cloudflareSite struct {
	ID        int64
	Name      string
	Hostnames []string
}

type cloudflareProbe struct {
	client         cloudflareAPI
	token          string
	apps           []cloudflareSite
	selected       map[int64]bool
	report         cloudflareTestReport
	zones          []cloudflareZone
	zonesLoaded    bool
	zonesTruncated bool
	dnsDenied      map[string]bool
	dnsCache       map[cloudflareDNSCacheKey][]cloudflareDNSRecord
}

type cloudflareDNSCacheKey struct {
	ZoneID   string
	Hostname string
}

// cloudflareCheck runs every read-only check a connection needs. It returns an
// error only when Cloudflare could not be reached or answered unexpectedly; a
// rejected token, missing permission or unusable account is a report with
// OK=false and a problem sentence.
func cloudflareCheck(ctx context.Context, client cloudflareAPI, token string, apps []cloudflareSite, selected map[int64]bool) (cloudflareTestReport, error) {
	ctx, cancel := context.WithTimeout(ctx, cloudflareEdgeTimeout)
	defer cancel()
	p := cloudflareProbe{
		client:   client,
		token:    token,
		apps:     apps,
		selected: selected,
		report: cloudflareTestReport{
			TokenStatus:    "unchecked",
			Permissions:    make([]cloudflarePermissionStatus, 0, len(cloudflareRequiredPermissions)),
			Applications:   make([]cloudflareApplicationStatus, 0, len(apps)),
			Problems:       []string{},
			CreateTokenURL: cloudflareCreateTokenURL(cloudflareRequiredPermissions),
		},
		dnsDenied: map[string]bool{},
		dnsCache:  map[cloudflareDNSCacheKey][]cloudflareDNSRecord{},
	}
	for _, def := range cloudflareRequiredPermissions {
		p.report.Permissions = append(p.report.Permissions, cloudflarePermissionStatus{
			Key: def.Key, Name: def.Name, Purpose: def.Purpose, Status: "unchecked",
		})
	}
	for _, app := range apps {
		status := cloudflareApplicationStatus{
			SiteID: app.ID, Name: app.Name, Hostnames: app.Hostnames,
			Selected: selected[app.ID], Status: "not_checked",
			Hosts: make([]cloudflareHostStatus, 0, len(app.Hostnames)),
		}
		for _, host := range app.Hostnames {
			status.Hosts = append(status.Hosts, cloudflareHostStatus{Hostname: host, Status: "not_checked"})
		}
		p.report.Applications = append(p.report.Applications, status)
	}
	if e := p.run(ctx); e != nil {
		return p.report, e
	}
	p.report.OK = p.report.TokenStatus == "active" && len(p.report.Problems) == 0 && p.permissionsOK()
	return p.report, nil
}

func (p *cloudflareProbe) permissionsOK() bool {
	for _, permission := range p.report.Permissions {
		if permission.Status != "ok" {
			return false
		}
	}
	return true
}

func (p *cloudflareProbe) problem(message string) {
	p.report.Problems = append(p.report.Problems, message)
}

func (p *cloudflareProbe) setPermission(key, status, detail string) {
	for i := range p.report.Permissions {
		if p.report.Permissions[i].Key == key {
			p.report.Permissions[i].Status = status
			p.report.Permissions[i].Detail = detail
			return
		}
	}
}

func (p *cloudflareProbe) permissionName(key string) string {
	for _, permission := range p.report.Permissions {
		if permission.Key == key {
			return permission.Name
		}
	}
	return key
}

func (p *cloudflareProbe) run(ctx context.Context) error {
	active, e := p.tokenCheck(ctx)
	if e != nil || !active {
		return e
	}
	if e = p.ensureZones(ctx); e != nil || len(p.zones) == 0 {
		return e
	}
	accounts := p.accountCheck()
	p.checkAccountLists(ctx, accounts)
	if e = p.checkZonesAndApplications(ctx); e != nil {
		return e
	}
	p.reportAccount(accounts)
	return nil
}

func (p *cloudflareProbe) accountCheck() []cloudflareAccount {
	accounts := cloudflareAccounts(p.zones)
	if len(accounts) > 1 {
		p.problem(fmt.Sprintf("This token reaches more than one Cloudflare account (%s). Create a token scoped to the single account whose applications Aegis protects.", cloudflareAccountNames(accounts)))
	}
	return accounts
}

func (p *cloudflareProbe) checkZonesAndApplications(ctx context.Context) error {
	used := p.usedZones()
	if e := p.checkZoneWAF(ctx, used); e != nil {
		return e
	}
	if e := p.checkZoneSettings(ctx, used); e != nil {
		return e
	}
	if e := p.checkZoneDNS(ctx, used); e != nil {
		return e
	}
	return p.resolveApplications(ctx)
}

func (p *cloudflareProbe) reportAccount(accounts []cloudflareAccount) {
	used := p.usedZones()
	if len(used) > 0 {
		p.report.Account = &cloudflareAccount{ID: used[0].AccountID, Name: used[0].AccountName}
		return
	}
	if len(accounts) == 1 {
		p.report.Account = &accounts[0]
	}
}

// tokenCheck verifies the token, falling back to account-owned token
// verification when the user-token endpoint refuses it but zone listing works.
func (p *cloudflareProbe) tokenCheck(ctx context.Context) (bool, error) {
	info, e := p.client.verifyUserToken(ctx, p.token)
	if e != nil {
		return false, e
	}
	switch info.Status {
	case "active":
		return p.tokenActive(info), nil
	case "expired", "disabled":
		p.tokenInactive(info)
		return false, nil
	}
	// The user-token endpoint refused; an account-owned token is verified at
	// its account once the zone list identifies one.
	return p.accountTokenCheck(ctx)
}

func (p *cloudflareProbe) accountTokenCheck(ctx context.Context) (bool, error) {
	zones, truncated, e := p.client.listZones(ctx, p.token)
	if e != nil {
		return p.listZonesRefusal(e)
	}
	p.applyZones(cloudflareZoneList{zones: zones, truncated: truncated})
	if len(zones) == 0 {
		p.report.TokenStatus = "active"
		p.problem("No Cloudflare zones are visible to this token. Scope the token to the zones that hold your applications.")
		return true, nil
	}
	info, e := p.client.verifyAccountToken(ctx, p.token, zones[0].AccountID)
	if e != nil {
		return false, e
	}
	if info.Status == "expired" || info.Status == "disabled" {
		p.tokenInactive(info)
		return false, nil
	}
	// Zone listing proved the token works; an account verification endpoint
	// that refuses it must not reject a working token, so keep it active with
	// no expiry claim.
	if info.Status != "active" {
		info = cloudflareTokenInfo{Status: "active"}
	}
	return p.tokenActive(info), nil
}

func (p *cloudflareProbe) listZonesRefusal(e error) (bool, error) {
	if errors.Is(e, errCloudflareInvalidToken) {
		p.report.TokenStatus = "invalid"
		p.problem("Cloudflare rejected this API token. Check that it is copied completely and has not been revoked.")
		return false, nil
	}
	if errors.Is(e, errCloudflareDenied) {
		p.report.TokenStatus = "unknown"
		p.setPermission("zone_read", "missing", "Denied by Cloudflare.")
		p.problem(p.permissionName("zone_read") + ": Cloudflare refused to list zones. Grant it for the zones Aegis should protect.")
		return false, nil
	}
	return false, e
}

type cloudflareZoneList struct {
	zones     []cloudflareZone
	truncated bool
}

func (p *cloudflareProbe) applyZones(list cloudflareZoneList) {
	p.zones, p.zonesTruncated, p.zonesLoaded = list.zones, list.truncated, true
	p.setPermission("zone_read", "ok", "")
	if list.truncated {
		p.problem("This token reaches more than 500 Cloudflare zones. Scope the token to the zones Aegis protects.")
	}
}

func (p *cloudflareProbe) tokenActive(info cloudflareTokenInfo) bool {
	p.report.TokenStatus = "active"
	p.report.TokenExpiresOn = info.ExpiresOn
	return true
}

func (p *cloudflareProbe) tokenInactive(info cloudflareTokenInfo) {
	p.report.TokenStatus = info.Status
	p.report.TokenExpiresOn = info.ExpiresOn
	switch info.Status {
	case "expired":
		if info.ExpiresOn != nil {
			p.problem("This Cloudflare API token expired on " + info.ExpiresOn.UTC().Format("2 Jan 2006") + ". Create a new token with the permissions listed below.")
		} else {
			p.problem("This Cloudflare API token is expired. Create a new token with the permissions listed below.")
		}
	case "disabled":
		p.problem("This Cloudflare API token is disabled. Enable it at Cloudflare or create a new token with the permissions listed below.")
	default:
		p.problem("Cloudflare rejected this API token. Check that it is copied completely and has not been revoked.")
	}
}

func (p *cloudflareProbe) ensureZones(ctx context.Context) error {
	if p.zonesLoaded {
		return nil
	}
	zones, truncated, e := p.client.listZones(ctx, p.token)
	if e != nil {
		if errors.Is(e, errCloudflareDenied) || errors.Is(e, errCloudflareInvalidToken) {
			_, refusal := p.listZonesRefusal(e)
			return refusal
		}
		return e
	}
	p.applyZones(cloudflareZoneList{zones: zones, truncated: truncated})
	if len(zones) == 0 {
		p.problem("No Cloudflare zones are visible to this token. Scope the token to the zones that hold your applications.")
	}
	return nil
}

func cloudflareAccounts(zones []cloudflareZone) []cloudflareAccount {
	seen := map[string]bool{}
	out := []cloudflareAccount{}
	for _, zone := range zones {
		if seen[zone.AccountID] {
			continue
		}
		seen[zone.AccountID] = true
		out = append(out, cloudflareAccount{ID: zone.AccountID, Name: zone.AccountName})
	}
	return out
}

func cloudflareShortText(s string) string {
	runes := []rune(strings.TrimSpace(s))
	if len(runes) > 80 {
		return string(runes[:80]) + "…"
	}
	return string(runes)
}

func cloudflareAccountNames(accounts []cloudflareAccount) string {
	names := make([]string, 0, 3)
	for i, account := range accounts {
		if i == 3 {
			names = append(names, fmt.Sprintf("and %d more", len(accounts)-3))
			break
		}
		if account.Name != "" {
			names = append(names, cloudflareShortText(account.Name))
		} else {
			names = append(names, account.ID)
		}
	}
	return strings.Join(names, ", ")
}

func (p *cloudflareProbe) checkAccountLists(ctx context.Context, accounts []cloudflareAccount) {
	denied := []string{}
	for _, account := range accounts {
		if e := p.client.probeAccountLists(ctx, p.token, account.ID); errors.Is(e, errCloudflareDenied) {
			denied = append(denied, cloudflareAccountLabel(account))
		}
	}
	if len(denied) > 0 {
		p.setPermission("filter_lists_edit", "missing", "Denied for "+cloudflareNameList(denied)+".")
		p.problem(p.permissionName("filter_lists_edit") + ": Cloudflare refused to read account filter lists for " + cloudflareNameList(denied) + ".")
		return
	}
	p.setPermission("filter_lists_edit", "ok", "")
}

func cloudflareAccountLabel(account cloudflareAccount) string {
	if account.Name != "" {
		return cloudflareShortText(account.Name)
	}
	return account.ID
}

func cloudflareNameList(names []string) string {
	if len(names) <= 3 {
		return strings.Join(names, ", ")
	}
	return strings.Join(names[:3], ", ") + fmt.Sprintf(" and %d more", len(names)-3)
}

func (p *cloudflareProbe) usedZones() []cloudflareZone {
	used := map[string]cloudflareZone{}
	for _, app := range p.apps {
		for _, host := range app.Hostnames {
			if zone, ok := cloudflareZoneForHost(host, p.zones); ok {
				used[zone.ID] = zone
			}
		}
	}
	out := make([]cloudflareZone, 0, len(used))
	for _, zone := range p.zones {
		if _, ok := used[zone.ID]; ok {
			out = append(out, zone)
		}
	}
	return out
}

func (p *cloudflareProbe) probeZones(used []cloudflareZone) []cloudflareZone {
	if len(used) > 0 {
		return used
	}
	if len(p.zones) > 0 {
		return p.zones[:1]
	}
	return nil
}

func (p *cloudflareProbe) checkZoneWAF(ctx context.Context, used []cloudflareZone) error {
	denied := []string{}
	for _, zone := range p.probeZones(used) {
		e := p.client.probeZoneWAF(ctx, p.token, zone.ID)
		if errors.Is(e, errCloudflareDenied) {
			denied = append(denied, cloudflareShortText(zone.Name))
			continue
		}
		if e != nil {
			return e
		}
	}
	if len(denied) > 0 {
		p.setPermission("zone_waf_edit", "missing", "Denied on "+cloudflareNameList(denied)+".")
		p.problem(p.permissionName("zone_waf_edit") + ": Cloudflare refused to read custom rules for " + cloudflareNameList(denied) + ".")
		return nil
	}
	p.setPermission("zone_waf_edit", "ok", "")
	return nil
}

func (p *cloudflareProbe) checkZoneDNS(ctx context.Context, used []cloudflareZone) error {
	denied := []string{}
	for _, zone := range p.probeZones(used) {
		e := p.client.probeZoneDNS(ctx, p.token, zone.ID)
		if errors.Is(e, errCloudflareDenied) {
			p.dnsDenied[zone.ID] = true
			denied = append(denied, cloudflareShortText(zone.Name))
			continue
		}
		if e != nil {
			return e
		}
	}
	if len(denied) > 0 {
		p.setPermission("dns_read", "missing", "Denied on "+cloudflareNameList(denied)+".")
		p.problem(p.permissionName("dns_read") + ": Cloudflare refused to read DNS records for " + cloudflareNameList(denied) + ".")
		return nil
	}
	p.setPermission("dns_read", "ok", "")
	return nil
}

func (p *cloudflareProbe) resolveApplications(ctx context.Context) error {
	for i := range p.report.Applications {
		app := &p.report.Applications[i]
		for j := range app.Hosts {
			host, e := p.resolveHost(ctx, app.Hosts[j].Hostname)
			if e != nil {
				return e
			}
			app.Hosts[j] = host
		}
		app.Proxied, app.Status, app.ZoneID, app.ZoneName = cloudflareApplicationSummary(app.Hosts)
	}
	return nil
}

func (p *cloudflareProbe) resolveHost(ctx context.Context, hostname string) (cloudflareHostStatus, error) {
	status := cloudflareHostStatus{Hostname: hostname, Status: "not_in_zone"}
	zone, ok := cloudflareZoneForHost(hostname, p.zones)
	if !ok {
		return status, nil
	}
	status.ZoneID, status.ZoneName = zone.ID, zone.Name
	if zone.Status != "active" {
		status.Status = "zone_inactive"
		return status, nil
	}
	if p.dnsDenied[zone.ID] {
		status.Status = "dns_unavailable"
		return status, nil
	}
	records, e := p.dnsForHost(ctx, zone.ID, hostname)
	if errors.Is(e, errCloudflareDenied) {
		p.dnsDenied[zone.ID] = true
		status.Status = "dns_unavailable"
		return status, nil
	}
	if e != nil {
		return status, e
	}
	if len(records) == 0 {
		status.Status = "no_dns_record"
		return status, nil
	}
	for _, record := range records {
		if record.Proxied {
			status.Proxied = true
			status.Status = "proxied"
			return status, nil
		}
	}
	status.Status = "not_proxied"
	return status, nil
}

func (p *cloudflareProbe) dnsForHost(ctx context.Context, zoneID, hostname string) ([]cloudflareDNSRecord, error) {
	key := cloudflareDNSCacheKey{ZoneID: zoneID, Hostname: hostname}
	if records, ok := p.dnsCache[key]; ok {
		return records, nil
	}
	records, e := p.client.dnsRecords(ctx, p.token, zoneID, hostname)
	if e != nil {
		return nil, e
	}
	p.dnsCache[key] = records
	return records, nil
}

// cloudflareZoneForHost returns the most specific accessible zone whose name
// equals the hostname or is a dot-bounded suffix of it.
func cloudflareZoneForHost(hostname string, zones []cloudflareZone) (cloudflareZone, bool) {
	host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(hostname), "."))
	var best cloudflareZone
	found := false
	for _, zone := range zones {
		name := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(zone.Name), "."))
		if name == "" || (host != name && !strings.HasSuffix(host, "."+name)) {
			continue
		}
		if !found || len(name) > len(best.Name) {
			best = zone
			found = true
		}
	}
	return best, found
}

func cloudflareApplicationSummary(hosts []cloudflareHostStatus) (bool, string, string, string) {
	for _, host := range hosts {
		if host.Proxied {
			return true, "proxied", host.ZoneID, host.ZoneName
		}
	}
	priority := []string{"zone_inactive", "dns_unavailable", "not_proxied", "no_dns_record", "not_in_zone", "not_checked"}
	status := "not_in_zone"
	found := false
	for _, want := range priority {
		for _, host := range hosts {
			if host.Status == want {
				status = want
				found = true
				break
			}
		}
		if found {
			break
		}
	}
	zoneID, zoneName := "", ""
	for _, host := range hosts {
		if host.ZoneID != "" {
			zoneID, zoneName = host.ZoneID, host.ZoneName
			break
		}
	}
	return false, status, zoneID, zoneName
}
