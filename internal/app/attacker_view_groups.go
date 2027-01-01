package app

import (
	"fmt"
	"sort"
	"strings"
	"time"
)

// The attacker view groups recorded requests of one period by the addresses
// that behave alike. It reads only stored access-row metadata: the keyed
// connection fingerprint where fingerprinting is enabled, the matched rule
// ids, the path-class sequence, request timing and the stored browser-derived
// signals. Browser strings themselves are not stored in PostgreSQL, and one
// shared sign never forms a group: members share either the connection
// fingerprint or the matched rule set, plus at least one independent sign.

const (
	attackerGroupLimit       = 10
	attackerAddressListLimit = 50
	attackerRulesLimit       = 8
	attackerPathsLimit       = 8
	attackerMethodsLimit     = 8
	attackerApplicationsMax  = 10
	attackerPathSeqMax       = 8
	attackerGapMax           = 8
	attackerRulesPerPeer     = 32
	attackerPathsPerPeer     = 16
	attackerMethodsPerPeer   = 8
	attackerPathTextMax      = 120
	attackerNameTextMax      = 64
	attackerMethodTextMax    = 24
	attackerAddressTextMax   = 64
)

// attackerBounds bounds one grouping run. Row and address limits cut the data
// the answer covers; group and address-list limits cut only what one answer
// displays and carry their own omitted counters.
type attackerBounds struct {
	RowLimit         int
	AddressLimit     int
	GroupLimit       int
	AddressListLimit int
	// RowLimited reports that the loaded rows were already cut at RowLimit.
	RowLimited bool
}

// attackerRuleCount is one matched rule id and the requests it matched.
type attackerRuleCount struct {
	RuleID int64 `json:"rule_id"`
	Count  int64 `json:"count"`
}

// attackerPathCount is one path class and the requests that requested it.
type attackerPathCount struct {
	PathClass string `json:"path_class"`
	Count     int64  `json:"count"`
}

// attackerTried is what a group of addresses attempted.
type attackerTried struct {
	Rules   []attackerRuleCount `json:"rules"`
	Paths   []attackerPathCount `json:"paths"`
	Methods []string            `json:"methods"`
}

// attackerApp names one application a group reached.
type attackerApp struct {
	SiteID int64  `json:"site_id"`
	Name   string `json:"name"`
}

// attackerGroup is one set of addresses that behave alike. GotThrough counts
// requests the application answered (response_source upstream); refused
// requests were blocked or observed by Aegis or answered by the gateway.
type attackerGroup struct {
	Addresses           []string      `json:"addresses"`
	AddressesOmitted    int64         `json:"addresses_omitted,omitempty"`
	AddressCount        int           `json:"address_count"`
	Applications        []attackerApp `json:"applications"`
	ApplicationsOmitted int64         `json:"applications_omitted,omitempty"`
	FirstSeen           time.Time     `json:"first_seen"`
	LastSeen            time.Time     `json:"last_seen"`
	GotThrough          int64         `json:"got_through"`
	Blocked             int64         `json:"blocked"`
	Observed            int64         `json:"observed"`
	Requests            int64         `json:"requests"`
	Tried               attackerTried `json:"tried"`
	Signs               []string      `json:"signs"`
	Confidence          string        `json:"confidence"`
	ConfidenceText      string        `json:"confidence_text"`
	Why                 string        `json:"why"`
}

// attackerRow is one recorded request as the grouping reads it.
type attackerRow struct {
	at             time.Time
	peer           string
	siteID         int64
	siteName       string
	method         string
	pathClass      string
	blocked        bool
	observed       bool
	responseSource string
	signals        []string
	rules          []int64
	fingerprint    string
}

// addRule records one matched rule id once per request.
func (r *attackerRow) addRule(id int64) {
	if id < 1 {
		return
	}
	for _, existing := range r.rules {
		if existing == id {
			return
		}
	}
	if len(r.rules) < attackerRulesPerPeer {
		r.rules = append(r.rules, id)
	}
}

// attackerProfile accumulates one address's requests of the period.
type attackerProfile struct {
	peer           string
	first, last    time.Time
	requests       int64
	blocked        int64
	observed       int64
	gotThrough     int64
	sites          map[int64]string
	rules          map[int64]int64
	paths          map[string]int64
	methods        map[string]int64
	pathSeq        []string
	lastPath       string
	gaps           []string
	lastAt         time.Time
	timed          bool
	fingerprint    string
	multipleFP     bool
	browserSignals map[string]bool
}

func newAttackerProfile(peer string) *attackerProfile {
	return &attackerProfile{
		peer: peer, sites: map[int64]string{}, rules: map[int64]int64{},
		paths: map[string]int64{}, methods: map[string]int64{}, browserSignals: map[string]bool{},
	}
}

// add folds one request of the address into its profile.
func (p *attackerProfile) add(row attackerRow) {
	p.requests++
	if p.first.IsZero() || row.at.Before(p.first) {
		p.first = row.at
	}
	if row.at.After(p.last) {
		p.last = row.at
	}
	if row.blocked {
		p.blocked++
	}
	if row.observed {
		p.observed++
	}
	if row.responseSource == "upstream" && !row.blocked {
		p.gotThrough++
	}
	p.addSite(row.siteID, row.siteName)
	p.addTried(row)
	p.addTiming(row.at)
	p.addFingerprint(row.fingerprint)
	p.addBrowserSignals(row.signals)
}

// addSite records one application and its current display name.
func (p *attackerProfile) addSite(site int64, name string) {
	if name != "" {
		p.sites[site] = name
		return
	}
	if _, exists := p.sites[site]; !exists {
		p.sites[site] = ""
	}
}

// addTried folds the request's method, path class, path sequence and matched
// rules into the profile's bounded attempt maps.
func (p *attackerProfile) addTried(row attackerRow) {
	p.addMethodPath(row.method, row.pathClass)
	p.addRuleCounts(row.rules)
}

// addMethodPath records one request's method and path class.
func (p *attackerProfile) addMethodPath(method, pathClass string) {
	if method != "" && (p.methods[method] > 0 || len(p.methods) < attackerMethodsPerPeer) {
		p.methods[method]++
	}
	if pathClass == "" {
		return
	}
	if p.paths[pathClass] > 0 || len(p.paths) < attackerPathsPerPeer {
		p.paths[pathClass]++
	}
	if p.lastPath != pathClass && len(p.pathSeq) < attackerPathSeqMax {
		p.pathSeq = append(p.pathSeq, pathClass)
		p.lastPath = pathClass
	}
}

// addRuleCounts records one request's matched rule ids.
func (p *attackerProfile) addRuleCounts(rules []int64) {
	for _, id := range rules {
		if p.rules[id] > 0 || len(p.rules) < attackerRulesPerPeer {
			p.rules[id]++
		}
	}
}

// addTiming records the gaps between consecutive requests as bounded buckets.
func (p *attackerProfile) addTiming(at time.Time) {
	if p.timed && len(p.gaps) < attackerGapMax {
		p.gaps = append(p.gaps, attackerGapBucket(at.Sub(p.lastAt)))
	}
	p.lastAt = at
	p.timed = true
}

// addFingerprint records the address's single distinct fingerprint; more than
// one distinct value makes the address ineligible for the fingerprint sign.
func (p *attackerProfile) addFingerprint(value string) {
	if value == "" || p.multipleFP {
		return
	}
	if p.fingerprint == "" {
		p.fingerprint = value
		return
	}
	if p.fingerprint != value {
		p.multipleFP = true
	}
}

// addBrowserSignals records the stored browser-string bot signals.
func (p *attackerProfile) addBrowserSignals(signals []string) {
	for _, signal := range signals {
		switch signal {
		case "automation_user_agent":
			p.browserSignals["automation"] = true
		case "headless_user_agent":
			p.browserSignals["headless"] = true
		case "empty_user_agent":
			p.browserSignals["empty"] = true
		}
	}
}

// gapBucket classifies one inter-request gap into a small stable bucket.
func attackerGapBucket(gap time.Duration) string {
	switch {
	case gap < time.Second:
		return "0"
	case gap < 5*time.Second:
		return "1"
	case gap < 30*time.Second:
		return "2"
	default:
		return "3"
	}
}

// signValues returns the address's present signs. The values are map keys and
// are never returned in the response.
func (p *attackerProfile) signValues() map[string]string {
	signs := map[string]string{}
	if p.fingerprint != "" && !p.multipleFP {
		signs["fingerprint"] = p.fingerprint
	}
	if len(p.rules) > 0 {
		ids := make([]int64, 0, len(p.rules))
		for id := range p.rules {
			ids = append(ids, id)
		}
		sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
		parts := make([]string, 0, len(ids))
		for _, id := range ids {
			parts = append(parts, fmt.Sprintf("%d", id))
		}
		signs["rules"] = strings.Join(parts, ",")
	}
	if len(p.pathSeq) > 0 {
		signs["paths"] = strings.Join(p.pathSeq, "\x00")
	}
	if len(p.gaps) > 0 {
		signs["timing"] = strings.Join(p.gaps, "")
	}
	if len(p.browserSignals) > 0 {
		codes := make([]string, 0, len(p.browserSignals))
		for code := range p.browserSignals {
			codes = append(codes, code)
		}
		sort.Strings(codes)
		signs["browser_signal"] = strings.Join(codes, ",")
	}
	return signs
}

// attackerSignOrder fixes the display order of sign names.
var attackerSignOrder = []string{"fingerprint", "rules", "paths", "timing", "browser_signal"}

// attackerSignPairs are the independent sign pairs that may link addresses.
// Every pair carries the connection fingerprint or the matched rule set, so a
// shared browser signal, path or timing alone never forms a group.
var attackerSignPairs = [][2]string{
	{"fingerprint", "rules"},
	{"fingerprint", "paths"},
	{"fingerprint", "timing"},
	{"fingerprint", "browser_signal"},
	{"rules", "paths"},
	{"rules", "timing"},
	{"rules", "browser_signal"},
}

// attackerAggregate is the bounded result of one grouping run.
type attackerAggregate struct {
	groups              []attackerGroup
	groupOmitted        int64
	addressesConsidered int
	reasons             []string
}

// aggregateAttackerRows builds the groups from the loaded rows. Rows over the
// row limit or addresses over the address limit are left out and reported.
func aggregateAttackerRows(rows []attackerRow, bounds attackerBounds) attackerAggregate {
	profiles, addressLimited := buildAttackerProfiles(rows, bounds.AddressLimit)
	reasons := []string{}
	if bounds.RowLimited {
		reasons = append(reasons, "row_limit")
	}
	if addressLimited {
		reasons = append(reasons, "address_limit")
	}
	groups := attackerGroupsFromProfiles(profiles, bounds.AddressListLimit)
	sort.SliceStable(groups, func(i, j int) bool { return attackerGroupLess(groups[i], groups[j]) })
	omitted := int64(0)
	if bounds.GroupLimit > 0 && len(groups) > bounds.GroupLimit {
		omitted = int64(len(groups) - bounds.GroupLimit)
		groups = groups[:bounds.GroupLimit]
		reasons = append(reasons, "group_limit")
	}
	if groups == nil {
		groups = []attackerGroup{}
	}
	return attackerAggregate{groups: groups, groupOmitted: omitted, addressesConsidered: len(profiles), reasons: reasons}
}

// buildAttackerProfiles folds the rows per address, stopping at the address
// limit so memory stays bounded.
func buildAttackerProfiles(rows []attackerRow, addressLimit int) (map[string]*attackerProfile, bool) {
	if addressLimit < 1 {
		addressLimit = 1
	}
	profiles := map[string]*attackerProfile{}
	limited := false
	for _, row := range rows {
		profile := profiles[row.peer]
		if profile == nil {
			if len(profiles) >= addressLimit {
				limited = true
				break
			}
			profile = newAttackerProfile(row.peer)
			profiles[row.peer] = profile
		}
		profile.add(row)
	}
	return profiles, limited
}

// attackerBucket collects the addresses sharing one pair of sign values.
type attackerBucket struct {
	signs [2]string
	key   string
	peers []string
}

// attackerBuckets groups addresses by every allowed sign pair.
func attackerBuckets(peers []string, signs map[string]map[string]string) []attackerBucket {
	buckets := map[string]*attackerBucket{}
	for _, pair := range attackerSignPairs {
		for _, peer := range peers {
			values := signs[peer]
			first, okFirst := values[pair[0]]
			second, okSecond := values[pair[1]]
			if !okFirst || !okSecond {
				continue
			}
			key := pair[0] + "\x00" + first + "\x00" + pair[1] + "\x00" + second
			bucket := buckets[key]
			if bucket == nil {
				bucket = &attackerBucket{signs: pair, key: key}
				buckets[key] = bucket
			}
			bucket.peers = append(bucket.peers, peer)
		}
	}
	out := make([]attackerBucket, 0, len(buckets))
	for _, bucket := range buckets {
		if len(bucket.peers) >= 2 {
			out = append(out, *bucket)
		}
	}
	return out
}

// attackerGroupsFromProfiles greedily forms disjoint groups from the buckets,
// strongest confidence and largest bucket first.
func attackerGroupsFromProfiles(profiles map[string]*attackerProfile, addressListLimit int) []attackerGroup {
	peers := make([]string, 0, len(profiles))
	for peer := range profiles {
		peers = append(peers, peer)
	}
	sort.Strings(peers)
	signs := make(map[string]map[string]string, len(peers))
	for _, peer := range peers {
		signs[peer] = profiles[peer].signValues()
	}
	buckets := attackerBuckets(peers, signs)
	sort.SliceStable(buckets, func(i, j int) bool {
		return attackerBucketLess(buckets[i], buckets[j])
	})
	assigned := map[string]bool{}
	groups := []attackerGroup{}
	for _, bucket := range buckets {
		members := make([]string, 0, len(bucket.peers))
		for _, peer := range bucket.peers {
			if !assigned[peer] {
				members = append(members, peer)
			}
		}
		if len(members) < 2 {
			continue
		}
		for _, peer := range members {
			assigned[peer] = true
		}
		groups = append(groups, attackerGroupFromMembers(members, profiles, signs, addressListLimit))
	}
	return groups
}

// attackerBucketLess orders buckets by pair confidence, then size.
func attackerBucketLess(left, right attackerBucket) bool {
	leftRank, rightRank := attackerConfidenceRank(attackerConfidence(left.signs[:])), attackerConfidenceRank(attackerConfidence(right.signs[:]))
	if leftRank != rightRank {
		return leftRank < rightRank
	}
	if len(left.peers) != len(right.peers) {
		return len(left.peers) > len(right.peers)
	}
	return left.key < right.key
}

// attackerConfidenceRank orders confidence names with high first.
func attackerConfidenceRank(confidence string) int {
	switch confidence {
	case "high":
		return 0
	case "medium":
		return 1
	default:
		return 2
	}
}

// attackerGroupLess orders groups with what got through first, then blocks and
// address count.
func attackerGroupLess(left, right attackerGroup) bool {
	if left.GotThrough != right.GotThrough {
		return left.GotThrough > right.GotThrough
	}
	if left.Blocked != right.Blocked {
		return left.Blocked > right.Blocked
	}
	if left.AddressCount != right.AddressCount {
		return left.AddressCount > right.AddressCount
	}
	leftFirst, rightFirst := "", ""
	if len(left.Addresses) > 0 {
		leftFirst = left.Addresses[0]
	}
	if len(right.Addresses) > 0 {
		rightFirst = right.Addresses[0]
	}
	return leftFirst < rightFirst
}

// attackerConfidence says how sure the shared signs make the group.
func attackerConfidence(signs []string) string {
	has := map[string]bool{}
	for _, sign := range signs {
		has[sign] = true
	}
	if len(signs) >= 3 {
		return "high"
	}
	if has["fingerprint"] {
		if has["rules"] || has["paths"] {
			return "high"
		}
		return "medium"
	}
	if has["rules"] && has["paths"] {
		return "medium"
	}
	return "low"
}

// attackerConfidenceText is the display label of one confidence level.
func attackerConfidenceText(confidence string) string {
	switch confidence {
	case "high":
		return "High confidence"
	case "medium":
		return "Medium confidence"
	default:
		return "Low confidence"
	}
}

// attackerWhy explains in one bounded sentence why the members belong
// together and how sure the grouping is.
func attackerWhy(signs []string, confidenceText string) string {
	labels := map[string]string{
		"fingerprint":    "the connection fingerprint",
		"rules":          "the same matched rules",
		"paths":          "the same path order",
		"timing":         "a similar request timing",
		"browser_signal": "the same stored browser signal",
	}
	parts := make([]string, 0, len(signs))
	for _, sign := range signs {
		if label := labels[sign]; label != "" {
			parts = append(parts, label)
		}
	}
	return confidenceText + ": shares " + attackerJoinLabels(parts) + "."
}

// attackerJoinLabels joins labels with commas and a final "and".
func attackerJoinLabels(parts []string) string {
	switch len(parts) {
	case 0:
		return "no sign"
	case 1:
		return parts[0]
	default:
		return strings.Join(parts[:len(parts)-1], ", ") + " and " + parts[len(parts)-1]
	}
}

// attackerSharedSigns returns the sign categories whose value every member
// shares, in display order.
func attackerSharedSigns(members []string, signs map[string]map[string]string) []string {
	shared := map[string]string{}
	for n, peer := range members {
		values := signs[peer]
		for category := range shared {
			if value, ok := values[category]; !ok || value != shared[category] {
				delete(shared, category)
			}
		}
		if n == 0 {
			for category, value := range values {
				shared[category] = value
			}
		}
	}
	out := make([]string, 0, len(shared))
	for _, category := range attackerSignOrder {
		if _, ok := shared[category]; ok {
			out = append(out, category)
		}
	}
	return out
}

// attackerGroupFromMembers builds one group from its member addresses.
func attackerGroupFromMembers(members []string, profiles map[string]*attackerProfile, signs map[string]map[string]string, addressListLimit int) attackerGroup {
	shared := attackerSharedSigns(members, signs)
	confidence := attackerConfidence(shared)
	confidenceText := attackerConfidenceText(confidence)
	group := attackerGroup{
		Signs: shared, Confidence: confidence, ConfidenceText: confidenceText,
		Why: attackerWhy(shared, confidenceText),
	}
	triedRules := map[int64]int64{}
	triedPaths := map[string]int64{}
	triedMethods := map[string]int64{}
	applications := map[int64]string{}
	for _, peer := range members {
		profile := profiles[peer]
		attackerAddProfileCounts(&group, profile)
		attackerMergeCounts(triedRules, profile.rules)
		attackerMergeStringCounts(triedPaths, profile.paths)
		attackerMergeStringCounts(triedMethods, profile.methods)
		for id, name := range profile.sites {
			if current, exists := applications[id]; !exists || (current == "" && name != "") {
				applications[id] = name
			}
		}
	}
	group.AddressCount = len(members)
	group.Addresses, group.AddressesOmitted = attackerAddressList(members, profiles, addressListLimit)
	group.Applications, group.ApplicationsOmitted = attackerApplicationList(applications)
	group.Tried = attackerTried{
		Rules: attackerTopRules(triedRules), Paths: attackerTopPaths(triedPaths),
		Methods: attackerTopMethods(triedMethods),
	}
	return group
}

// attackerAddProfileCounts folds one member's counters and time span into the
// group.
func attackerAddProfileCounts(group *attackerGroup, profile *attackerProfile) {
	group.Requests += profile.requests
	group.Blocked += profile.blocked
	group.Observed += profile.observed
	group.GotThrough += profile.gotThrough
	if group.FirstSeen.IsZero() || profile.first.Before(group.FirstSeen) {
		group.FirstSeen = profile.first
	}
	if profile.last.After(group.LastSeen) {
		group.LastSeen = profile.last
	}
}

// attackerMergeCounts adds one profile's numeric counts into a total map.
func attackerMergeCounts(total, source map[int64]int64) {
	for key, value := range source {
		total[key] += value
	}
}

// attackerMergeStringCounts adds one profile's string counts into a total map.
func attackerMergeStringCounts(total, source map[string]int64) {
	for key, value := range source {
		total[key] += value
	}
}

// attackerAddressList lists the group's addresses, busiest first, bounded to
// the display limit.
func attackerAddressList(members []string, profiles map[string]*attackerProfile, limit int) ([]string, int64) {
	sorted := append([]string{}, members...)
	sort.SliceStable(sorted, func(i, j int) bool {
		left, right := profiles[sorted[i]], profiles[sorted[j]]
		if left.blocked != right.blocked {
			return left.blocked > right.blocked
		}
		if left.requests != right.requests {
			return left.requests > right.requests
		}
		return sorted[i] < sorted[j]
	})
	if limit < 1 {
		limit = 1
	}
	shown := len(sorted)
	if shown > limit {
		shown = limit
	}
	out := make([]string, 0, shown)
	for _, peer := range sorted[:shown] {
		out = append(out, liveClipText(peer, attackerAddressTextMax))
	}
	return out, int64(len(sorted) - shown)
}

// attackerApplicationList lists the applications a group reached, by id.
func attackerApplicationList(applications map[int64]string) ([]attackerApp, int64) {
	ids := make([]int64, 0, len(applications))
	for id := range applications {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	shown := len(ids)
	if shown > attackerApplicationsMax {
		shown = attackerApplicationsMax
	}
	out := make([]attackerApp, 0, shown)
	for _, id := range ids[:shown] {
		out = append(out, attackerApp{SiteID: id, Name: liveClipText(applications[id], attackerNameTextMax)})
	}
	return out, int64(len(ids) - shown)
}

// attackerTopRules sorts matched rules by count, then id, bounded.
func attackerTopRules(counts map[int64]int64) []attackerRuleCount {
	items := make([]attackerRuleCount, 0, len(counts))
	for id, count := range counts {
		items = append(items, attackerRuleCount{RuleID: id, Count: count})
	}
	sort.SliceStable(items, func(i, j int) bool {
		if items[i].Count != items[j].Count {
			return items[i].Count > items[j].Count
		}
		return items[i].RuleID < items[j].RuleID
	})
	if len(items) > attackerRulesLimit {
		items = items[:attackerRulesLimit]
	}
	return items
}

// attackerTopPaths sorts attempted path classes by count, then text, bounded.
func attackerTopPaths(counts map[string]int64) []attackerPathCount {
	items := make([]attackerPathCount, 0, len(counts))
	for path, count := range counts {
		items = append(items, attackerPathCount{PathClass: liveClipText(path, attackerPathTextMax), Count: count})
	}
	sort.SliceStable(items, func(i, j int) bool {
		if items[i].Count != items[j].Count {
			return items[i].Count > items[j].Count
		}
		return items[i].PathClass < items[j].PathClass
	})
	if len(items) > attackerPathsLimit {
		items = items[:attackerPathsLimit]
	}
	return items
}

// attackerTopMethods sorts attempted methods by count, then text, bounded.
func attackerTopMethods(counts map[string]int64) []string {
	type named struct {
		name  string
		count int64
	}
	items := make([]named, 0, len(counts))
	for name, count := range counts {
		items = append(items, named{name: liveClipText(name, attackerMethodTextMax), count: count})
	}
	sort.SliceStable(items, func(i, j int) bool {
		if items[i].count != items[j].count {
			return items[i].count > items[j].count
		}
		return items[i].name < items[j].name
	})
	if len(items) > attackerMethodsLimit {
		items = items[:attackerMethodsLimit]
	}
	out := make([]string, 0, len(items))
	for _, item := range items {
		out = append(out, item.name)
	}
	return out
}
