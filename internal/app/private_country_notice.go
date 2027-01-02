package app

import (
	"context"
	"net/netip"
	"sort"
	"strings"
	"time"
)

// The dashboard notice for devices on the owner's own network that a country
// rule refused (issue #1396): a private client address has no country and
// counts as an unknown location, so a policy that blocks unknown locations
// refuses it unless an allow entry covers its network. The notice names the
// network, the application and how often, and carries the same reason and
// remedy the request explanation names. Nothing changes by itself: the offer
// only adds a local network to a policy's allow entries after the operator
// confirms it, and a client address taken from an untrusted forwarding header
// is never a recorded client address, so it never raises the offer.
const liveSummaryPrivateRefusalLimit = 3

// liveSummaryPrivateRefusals is the capped list of private-address refusals.
type liveSummaryPrivateRefusals struct {
	Items   []liveSummaryPrivateRefusal `json:"items"`
	Omitted int64                       `json:"omitted,omitempty"`
}

// liveSummaryPrivateRefusal is one network refused by a country rule on one
// application in the window.
type liveSummaryPrivateRefusal struct {
	Network   string            `json:"network"`
	Name      string            `json:"name,omitempty"`
	SiteID    int64             `json:"site_id"`
	SiteName  string            `json:"site_name,omitempty"`
	Count     int64             `json:"count"`
	FirstSeen time.Time         `json:"first_seen"`
	LastSeen  time.Time         `json:"last_seen"`
	Reason    string            `json:"reason"`
	Remedy    liveSummaryRemedy `json:"remedy"`
}

// liveSummaryRemedy is the fix the notice offers: adding the network to the
// allow entries of every policy that decides the application's clients in
// this scope, and what those allow entries do in that policy.
type liveSummaryRemedy struct {
	Code       string                    `json:"code"`
	Text       string                    `json:"text"`
	Operation  string                    `json:"operation,omitempty"`
	AllowScope string                    `json:"allow_scope,omitempty"`
	Policies   []liveSummaryRemedyPolicy `json:"policies,omitempty"`
	Addable    bool                      `json:"addable,omitempty"`
}

// liveSummaryRemedyPolicy names one policy the offer would change, with the
// revision the offer was computed from: the write refuses a stale revision.
type liveSummaryRemedyPolicy struct {
	ID       int64  `json:"id"`
	Revision int64  `json:"revision"`
	Name     string `json:"name,omitempty"`
}

// liveSummaryPrivateRefusalRow is one recorded address's refusal count on one
// application, split by whether the decision used a reliable client identity.
type liveSummaryPrivateRefusalRow struct {
	siteID      int64
	peer        string
	unreliable  bool
	count       int64
	first, last time.Time
}

// localAddressSQLPredicate repeats localPeerNetworks in SQL for one stored
// client address, without the display-location part of the LAN test: only a
// private, loopback or link-local address itself qualifies as local.
func localAddressSQLPredicate(peer string) string {
	host := "split_part(" + peer + ", '%', 1)"
	checks := make([]string, 0, len(localPeerNetworks))
	for _, network := range localPeerNetworks {
		checks = append(checks, host+"::inet <<= '"+network+"'::inet")
	}
	return "(pg_input_is_valid(" + host + ", 'inet') AND (" + strings.Join(checks, " OR ") + "))"
}

// liveSummaryPrivateRefusalRows reads the blocked requests of the window that
// a country rule refused on a local client address, per application and
// address. The recorded peer is the resolved client address the decision used;
// an address named only in an untrusted forwarding header is never stored as
// the peer, so it cannot appear here.
func (a *App) liveSummaryPrivateRefusalRows(ctx context.Context, filter liveTrafficFilter, from, at time.Time) ([]liveSummaryPrivateRefusalRow, error) {
	where, args := filter.where("l", []any{from, at})
	rows, e := a.db.Query(ctx, `SELECT l.site_id, l.peer, coalesce(l.network_access->>'identity_unreliable','false') = 'true', count(*), min(l.at), max(l.at)
		FROM access_logs l
		WHERE l.at >= $1 AND l.at <= $2 AND `+where+` AND l.blocked
		  AND coalesce(l.network_access->>'blocked','false') = 'true'
		  AND coalesce(l.network_access->>'decision','') = 'geo_block'
		  AND `+localAddressSQLPredicate("l.peer")+`
		GROUP BY 1, 2, 3`, args...)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := []liveSummaryPrivateRefusalRow{}
	for rows.Next() {
		var row liveSummaryPrivateRefusalRow
		if e = rows.Scan(&row.siteID, &row.peer, &row.unreliable, &row.count, &row.first, &row.last); e != nil {
			return nil, e
		}
		out = append(out, row)
	}
	return out, rows.Err()
}

// localRefusalNetwork picks the network a refused local address belongs to:
// the most specific address object that covers it, or the address's own host
// prefix when no object does. A wider network is never invented.
func localRefusalNetwork(ip netip.Addr, objects addressNames) (network, name string, ok bool) {
	if !ip.IsValid() {
		return "", "", false
	}
	best := -1
	var bestPrefix netip.Prefix
	for _, entry := range objects {
		if !entry.prefix.Contains(ip) || entry.prefix.Bits() <= best {
			continue
		}
		best, bestPrefix, name = entry.prefix.Bits(), entry.prefix, entry.name
	}
	if best < 0 {
		bestPrefix, name = netip.PrefixFrom(ip, ip.BitLen()), ""
	}
	return bestPrefix.String(), name, true
}

// privateRefusalPlan is what one refused address's current configuration says
// about fixing it: whether the country rule still refuses the address, the
// policies whose allow entries decide it and what an allow entry does there.
type privateRefusalPlan struct {
	refused      bool
	reliable     bool
	contributors []liveSummaryRemedyPolicy
	allowScope   string
}

// privateRefusalPlanFor resolves the plan for one refused local address from
// the active snapshot, evaluating with the same identity reliability the
// decision recorded. A policy whose entries already cover the address, or
// whose country rule is now off, reports refused=false so a stale notice is
// dropped instead of offered again. An unreliable identity never matches an
// allow entry, so an allow list that covers the address cannot clear its
// notice.
func privateRefusalPlanFor(snapshot *snapshot, siteID int64, ip netip.Addr, reliable bool) privateRefusalPlan {
	if snapshot == nil || siteID <= 0 {
		return privateRefusalPlan{}
	}
	binding := selectPolicy(snapshot.policyBindings[siteID], ip, reliable)
	if binding == nil || binding.Protection == nil || binding.Protection.network == nil {
		return privateRefusalPlan{}
	}
	result := binding.Protection.network.evaluate(ip, reliable, func() string { return countryFor(snapshot.geo, ip) })
	if result.Decision != "geo_block" {
		return privateRefusalPlan{}
	}
	plan := privateRefusalPlan{refused: true, reliable: reliable, allowScope: binding.Protection.network.Settings.AllowScope}
	for _, contributor := range binding.Contributors {
		plan.contributors = append(plan.contributors, liveSummaryRemedyPolicy{ID: contributor.ID, Revision: contributor.Revision, Name: contributor.Name})
	}
	if len(plan.contributors) == 0 {
		plan.contributors = append(plan.contributors, liveSummaryRemedyPolicy{ID: binding.ID, Revision: binding.Revision, Name: binding.Name})
	}
	return plan
}

// privateRefusalNoticeRemedy builds the remedy of one notice from its plan,
// dropping the offer when two refused addresses of the same network resolve to
// different policies: one click cannot change both. A refusal decided on an
// unreliable identity keeps the shared reason and names the forwarding chain
// cause, but offers no allow-network action because allow entries cannot apply
// to that identity.
func privateRefusalNoticeRemedy(entry *privateRefusalEntry, plan privateRefusalPlan) liveSummaryRemedy {
	remedy := liveSummaryRemedy{Code: privateCountryRemedyCode, Text: privateCountryRemedyText}
	if !plan.reliable {
		remedy.Text = privateCountryUnreliableRemedyText
		return remedy
	}
	if !entry.samePolicies || len(plan.contributors) == 0 {
		return remedy
	}
	remedy.Operation = privateCountryAllowRoute
	remedy.AllowScope = plan.allowScope
	remedy.Policies = plan.contributors
	remedy.Addable = true
	return remedy
}

// privateRefusalKey names one notice: one network on one application for one
// identity reliability, so a reliable refusal keeps its offer beside an
// unreliable refusal of the same network.
type privateRefusalKey struct {
	siteID     int64
	network    string
	unreliable bool
}

// privateRefusalEntry carries one notice while its addresses are collected.
type privateRefusalEntry struct {
	notice       *liveSummaryPrivateRefusal
	policies     string
	samePolicies bool
}

// liveSummaryPrivateRefusalsPart builds the private-address refusal notices
// from the raw rows and the active configuration.
func (a *App) liveSummaryPrivateRefusalsPart(ctx context.Context, data *liveSummaryData) (*liveSummaryPrivateRefusals, error) {
	if len(data.privateRefusals) == 0 {
		return nil, nil
	}
	objects, e := loadAddressNames(ctx, a.db)
	if e != nil {
		return nil, e
	}
	entries := privateRefusalEntries(data, objects, a.active.Load())
	return privateRefusalLimited(privateRefusalItems(entries)), nil
}

// privateRefusalEntries groups the raw refusal rows into one entry per
// network and application.
func privateRefusalEntries(data *liveSummaryData, objects addressNames, snapshot *snapshot) map[privateRefusalKey]*privateRefusalEntry {
	entries := map[privateRefusalKey]*privateRefusalEntry{}
	for _, row := range data.privateRefusals {
		privateRefusalAdd(entries, data, objects, snapshot, row)
	}
	return entries
}

// privateRefusalAdd adds one raw row to the notice of its network when the
// current configuration still refuses the address.
func privateRefusalAdd(entries map[privateRefusalKey]*privateRefusalEntry, data *liveSummaryData, objects addressNames, snapshot *snapshot, row liveSummaryPrivateRefusalRow) {
	ip, e := netip.ParseAddr(strings.TrimSpace(row.peer))
	if e != nil || row.siteID <= 0 {
		return
	}
	ip = ip.Unmap()
	network, name, ok := localRefusalNetwork(ip, objects)
	if !ok {
		return
	}
	plan := privateRefusalPlanFor(snapshot, row.siteID, ip, !row.unreliable)
	if !plan.refused {
		return
	}
	key := privateRefusalKey{siteID: row.siteID, network: network, unreliable: row.unreliable}
	entry := entries[key]
	if entry == nil {
		entry = &privateRefusalEntry{notice: &liveSummaryPrivateRefusal{
			Network: network, Name: name, SiteID: row.siteID,
			SiteName: liveSummarySiteNameOf(data, row.siteID),
			Reason:   privateCountryRefusalReason,
		}, policies: privateRefusalPolicyKey(plan), samePolicies: true}
		entries[key] = entry
	} else if privateRefusalPolicyKey(plan) != entry.policies {
		entry.samePolicies = false
	}
	privateRefusalAccumulate(entry, row, plan)
}

// privateRefusalAccumulate sums one row into its notice and refreshes the
// offered remedy from the current plan.
func privateRefusalAccumulate(entry *privateRefusalEntry, row liveSummaryPrivateRefusalRow, plan privateRefusalPlan) {
	entry.notice.Count += row.count
	if entry.notice.FirstSeen.IsZero() || row.first.Before(entry.notice.FirstSeen) {
		entry.notice.FirstSeen = row.first
	}
	if row.last.After(entry.notice.LastSeen) {
		entry.notice.LastSeen = row.last
	}
	entry.notice.Remedy = privateRefusalNoticeRemedy(entry, plan)
}

// privateRefusalItems orders the notices by refused requests, network and
// application.
func privateRefusalItems(entries map[privateRefusalKey]*privateRefusalEntry) []liveSummaryPrivateRefusal {
	items := make([]liveSummaryPrivateRefusal, 0, len(entries))
	for _, entry := range entries {
		items = append(items, *entry.notice)
	}
	sort.SliceStable(items, func(i, j int) bool {
		if items[i].Count != items[j].Count {
			return items[i].Count > items[j].Count
		}
		if items[i].Network != items[j].Network {
			return items[i].Network < items[j].Network
		}
		return items[i].SiteID < items[j].SiteID
	})
	return items
}

// privateRefusalLimited caps the notice list and counts what it left out.
func privateRefusalLimited(items []liveSummaryPrivateRefusal) *liveSummaryPrivateRefusals {
	out := &liveSummaryPrivateRefusals{}
	if len(items) > liveSummaryPrivateRefusalLimit {
		out.Omitted = int64(len(items) - liveSummaryPrivateRefusalLimit)
		items = items[:liveSummaryPrivateRefusalLimit]
	}
	out.Items = items
	return out
}

// privateRefusalPolicyKey renders the policy set of one plan so two addresses
// of the same network can be compared for the offer.
func privateRefusalPolicyKey(plan privateRefusalPlan) string {
	parts := make([]string, 0, len(plan.contributors))
	for _, contributor := range plan.contributors {
		parts = append(parts, itoa(contributor.ID)+"@"+itoa(contributor.Revision))
	}
	return strings.Join(parts, ",")
}
