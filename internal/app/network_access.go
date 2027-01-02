package app

import (
	"net/netip"
	"sort"
	"strings"
)

type networkAccessSettings struct {
	BlockAddresses addressSelection `json:"block_addresses"`
	AllowAddresses addressSelection `json:"allow_addresses"`
	BlockCIDRs     []string         `json:"block_cidrs"`
	AllowCIDRs     []string         `json:"allow_cidrs"`
	AllowScope     string           `json:"allow_scope"`
	GeoMode        string           `json:"geo_mode"`
	GeoStrategy    string           `json:"geo_strategy"`
	Countries      []string         `json:"countries"`
	UnknownCountry string           `json:"unknown_country"`
}
type networkAccessPolicy struct {
	Settings         networkAccessSettings
	Mode             string
	blocked, allowed []netip.Prefix
	countries        map[string]bool
}
type networkAccessResult struct {
	Decision   string `json:"decision,omitempty"`
	Mode       string `json:"mode,omitempty"`
	CIDR       string `json:"cidr,omitempty"`
	AllowScope string `json:"allow_scope,omitempty"`
	Country    string `json:"country,omitempty"`
	GeoChecked bool   `json:"geo_checked,omitempty"`
	WouldBlock bool   `json:"would_block,omitempty"`
	Blocked    bool   `json:"blocked,omitempty"`
	BypassWAF  bool   `json:"bypass_waf,omitempty"`
	// IdentityUnreliable records that the decision ran on an unreliable
	// client identity (a missing, malformed or oversized forwarding chain), so
	// allow entries could not apply to it. Omitted when the identity was
	// reliable, and absent from records stored before it was recorded.
	IdentityUnreliable bool `json:"identity_unreliable,omitempty"`
}

// networkAccessOptionProblems lists every invalid network-access option in one
// refusal (#873).
func networkAccessOptionProblems(s networkAccessSettings) []refusalProblem {
	problems := []refusalProblem{}
	if s.AllowScope != "geo" && s.AllowScope != "all" {
		problems = append(problems, refusalProblem{Code: codeInvalidValue, Field: "spec.network_access.allow_scope", Received: s.AllowScope, Allowed: []string{"geo", "all"}, Hint: "set allow_scope to geo or all"})
	}
	if s.GeoMode != "off" && s.GeoMode != "observe" && s.GeoMode != "block" {
		problems = append(problems, refusalProblem{Code: codeInvalidValue, Field: "spec.network_access.geo_mode", Received: s.GeoMode, Allowed: []string{"off", "observe", "block"}, Hint: "set geo_mode to off, observe or block"})
	}
	if s.GeoStrategy != "block_selected" && s.GeoStrategy != "allow_selected" {
		problems = append(problems, refusalProblem{Code: codeInvalidValue, Field: "spec.network_access.geo_strategy", Received: s.GeoStrategy, Allowed: []string{"block_selected", "allow_selected"}, Hint: "set geo_strategy to block_selected or allow_selected"})
	}
	if s.UnknownCountry != "allow" && s.UnknownCountry != "block" {
		problems = append(problems, refusalProblem{Code: codeInvalidValue, Field: "spec.network_access.unknown_country", Received: s.UnknownCountry, Allowed: []string{"allow", "block"}, Hint: "set unknown_country to allow or block"})
	}
	return problems
}

func normalizeNetworkCIDRs(values []string) ([]string, []netip.Prefix, error) {
	p := defaultProtection()
	p.FloodExemptCIDRs = values
	compiled, e := compileProtection(p)
	if e != nil {
		return nil, nil, refused("provide up to 128 valid client IPs/CIDRs; all-address /0 entries are not accepted", refusalProblem{Code: codeInvalidValue, Field: "cidrs", Limit: maxLimit(128, "entries"), Hint: "use valid IP addresses or CIDRs, at most 128, none covering all addresses"})
	}
	normalized := append([]string{}, compiled.FloodExemptCIDRs...)
	sort.Strings(normalized)
	return normalized, compiled.floodExempt, nil
}
func compileNetworkAccess(s networkAccessSettings, mode string) (*networkAccessPolicy, error) {
	if s.AllowScope == "" {
		s.AllowScope = "geo"
	}
	if s.GeoMode == "" {
		s.GeoMode = "off"
	}
	if s.GeoStrategy == "" {
		s.GeoStrategy = "block_selected"
	}
	if s.UnknownCountry == "" {
		s.UnknownCountry = "allow"
	}
	if problems := networkAccessOptionProblems(s); len(problems) > 0 {
		return nil, refused("invalid network access or geographical policy option", problems...)
	}
	if mode == "" {
		mode = "off"
	}
	if mode != "off" && mode != "observe" && mode != "block" {
		return nil, refused("invalid network policy mode", refusalProblem{Code: codeInvalidValue, Field: "spec.mode", Received: mode, Allowed: []string{"off", "observe", "block"}, Hint: "set spec.mode to off, observe or block"})
	}
	var blocked, allowed []netip.Prefix
	var e error
	if s.BlockCIDRs, blocked, e = normalizeNetworkCIDRs(s.BlockCIDRs); e != nil {
		return nil, e
	}
	if s.AllowCIDRs, allowed, e = normalizeNetworkCIDRs(s.AllowCIDRs); e != nil {
		return nil, e
	}
	if len(s.Countries) > 250 {
		return nil, refused("at most 250 geographical country codes", refusalProblem{Code: codeTooMany, Field: "spec.network_access.countries", Received: len(s.Countries), Limit: maxLimit(250, "countries"), Hint: "list at most 250 country codes"})
	}
	countries := map[string]bool{}
	normalized := []string{}
	for _, country := range s.Countries {
		code := strings.ToUpper(strings.TrimSpace(country))
		if len(code) != 2 || code[0] < 'A' || code[0] > 'Z' || code[1] < 'A' || code[1] > 'Z' || code == "ZZ" || code == "XX" {
			return nil, refused("use two-letter country codes such as US, CA or GB; configure unknown locations separately", refusalProblem{Code: codeInvalidValue, Field: "spec.network_access.countries", Received: country, Hint: "use two-letter ISO country codes such as US, CA or GB"})
		}
		if !countries[code] {
			countries[code] = true
			normalized = append(normalized, code)
		}
	}
	if s.GeoMode != "off" && len(countries) == 0 {
		return nil, refused("select at least one country for a geographical policy", refusalProblem{Code: codeMissingField, Field: "spec.network_access.countries", Hint: "list at least one country code, or set geo_mode off"})
	}
	sort.Strings(normalized)
	s.Countries = normalized
	return &networkAccessPolicy{Settings: s, Mode: mode, blocked: blocked, allowed: allowed, countries: countries}, nil
}
func matchNetworkCIDR(prefixes []netip.Prefix, ip netip.Addr) string {
	for _, prefix := range prefixes {
		if prefix.Contains(ip.Unmap()) {
			return prefix.String()
		}
	}
	return ""
}

// No lookup is attempted until explicit CIDR decisions have been exhausted.
// The lookup callback reads the cached country database, never PostgreSQL/network.
func (p *networkAccessPolicy) evaluate(ip netip.Addr, reliable bool, lookup func() string) networkAccessResult {
	result := networkAccessResult{}
	if p == nil || p.Mode == "off" {
		return result
	}
	if cidr := matchNetworkCIDR(p.blocked, ip); cidr != "" {
		return networkAccessResult{Decision: "cidr_block", Mode: p.Mode, CIDR: cidr, WouldBlock: true, Blocked: p.Mode == "block", IdentityUnreliable: !reliable}
	}
	if reliable {
		if cidr := matchNetworkCIDR(p.allowed, ip); cidr != "" {
			return networkAccessResult{Decision: "cidr_allow", Mode: p.Mode, CIDR: cidr, AllowScope: p.Settings.AllowScope, BypassWAF: p.Settings.AllowScope == "all"}
		}
	}
	if p.Settings.GeoMode == "off" {
		return result
	}
	mode := p.Settings.GeoMode
	if p.Mode == "observe" {
		mode = "observe"
	}
	country := ""
	if lookup != nil {
		country = lookup()
	}
	result = networkAccessResult{Decision: "geo_allow", Mode: mode, Country: country, GeoChecked: true, IdentityUnreliable: !reliable}
	var deny bool
	if country == "" {
		deny = p.Settings.UnknownCountry == "block"
	} else if p.Settings.GeoStrategy == "allow_selected" {
		deny = !p.countries[country]
	} else {
		deny = p.countries[country]
	}
	if deny {
		result.Decision = "geo_block"
		result.WouldBlock = true
		result.Blocked = mode == "block"
	}
	return result
}
