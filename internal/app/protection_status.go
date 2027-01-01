package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"

	"github.com/jackc/pgx/v5"
)

// Protection states reported for an application and its client scopes.
const (
	protectionStateProtected   = "protected"
	protectionStateWatching    = "watching"
	protectionStatePartial     = "partial"
	protectionStateUnprotected = "unprotected"
	protectionStateOff         = "off"
)

// protectionStatus is the server-side verdict for one application. State is
// one of the five stable values; Reason is a short plain sentence; Scopes
// describes each client scope the gateway can select; WebSocket reports the
// effective WebSocket control mode and whether messages are inspected.
// UntrustedProxy is present when the newest traffic sample shows a few
// addresses sending a client address header their address is not trusted to
// supply.
type protectionStatus struct {
	State          string                    `json:"state"`
	Reason         string                    `json:"reason"`
	Scopes         []protectionScopeStatus   `json:"scopes"`
	WebSocket      protectionWebsocketStatus `json:"websocket"`
	UntrustedProxy *protectionUntrustedProxy `json:"untrusted_proxy,omitempty"`
}

// protectionWebsocketStatus reports whether WebSocket messages are checked and
// under which effective mode. Mode is off (messages pass without inspection),
// observe (messages are checked and would-block matches are recorded), block
// (messages are checked and a match or inspection failure closes the socket),
// or mixed when client scopes differ (MessagesChecked is true when at least
// one scope inspects messages).
type protectionWebsocketStatus struct {
	Mode            string `json:"mode"`
	MessagesChecked bool   `json:"messages_checked"`
}

// protectionScopeStatus is one client scope: its source CIDRs (empty means
// every client without a more specific scope), effective level and policies.
type protectionScopeStatus struct {
	Addresses []string                  `json:"addresses"`
	Level     string                    `json:"level"`
	Reason    string                    `json:"reason,omitempty"`
	Policies  []protectionScopePolicy   `json:"policies"`
	WebSocket protectionWebsocketStatus `json:"websocket"`
	evalError bool
}

// protectionScopePolicy names one policy stacked in a client scope.
type protectionScopePolicy struct {
	ID       int64  `json:"id"`
	Name     string `json:"name"`
	Revision int64  `json:"revision"`
	Mode     string `json:"mode"`
	Priority int    `json:"priority"`
}

// protectionTotals counts applications in each reported state.
type protectionTotals struct {
	Protected   int `json:"protected"`
	Watching    int `json:"watching"`
	Partial     int `json:"partial"`
	Unprotected int `json:"unprotected"`
	Off         int `json:"off"`
}

func (t *protectionTotals) add(state string) {
	switch state {
	case protectionStateProtected:
		t.Protected++
	case protectionStateWatching:
		t.Watching++
	case protectionStatePartial:
		t.Partial++
	case protectionStateUnprotected:
		t.Unprotected++
	case protectionStateOff:
		t.Off++
	}
}

// protectionApplication groups an application name with its status for the
// dashboard response and MCP callers.
type protectionApplication struct {
	SiteID           int64            `json:"site_id"`
	Name             string           `json:"name"`
	ProtectionStatus protectionStatus `json:"protection_status"`
}

type protectionScopeMember struct {
	member scopeMember
	err    error
}

type protectionScopeInput struct {
	cidrs   []string
	members []protectionScopeMember
}

// scopeProtectionStatuses computes every visible application's protection
// status and the totals per state. scope limits the sites to those the caller
// may read; nil means all applications. A non-empty technology selects only
// applications carrying that label, and the totals describe that same set.
func (a *App) scopeProtectionStatuses(ctx context.Context, scope []int64, technology string) ([]protectionApplication, protectionTotals, error) {
	tx, e := a.db.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if e != nil {
		return nil, protectionTotals{}, e
	}
	defer func() {
		if rollbackErr := tx.Rollback(ctx); rollbackErr != nil && !errors.Is(rollbackErr, pgx.ErrTxClosed) {
			slog.Warn("protection status rollback failed", "error", rollbackErr)
		}
	}()
	out, totals, e := protectionStatusesTx(ctx, tx, scope, technology)
	if e != nil {
		return nil, protectionTotals{}, e
	}
	if e = tx.Commit(ctx); e != nil {
		return nil, protectionTotals{}, e
	}
	return out, totals, nil
}

// protectionStatusesTx computes the protection statuses inside the caller's
// transaction, so a policy save can answer with the result its own uncommitted
// change produces.
func protectionStatusesTx(ctx context.Context, tx pgx.Tx, scope []int64, technology string) ([]protectionApplication, protectionTotals, error) {
	sites, e := loadStatusSites(ctx, tx, scope, technology)
	if e != nil {
		return nil, protectionTotals{}, e
	}
	inputs, e := loadProtectionScopeInputs(ctx, tx, scope)
	if e != nil {
		return nil, protectionTotals{}, e
	}
	catalog, e := loadAddressCatalog(ctx, tx)
	if e != nil {
		return nil, protectionTotals{}, e
	}
	local, e := loadLocalProtectionActive(ctx, tx, scope)
	if e != nil {
		return nil, protectionTotals{}, e
	}
	identities, e := loadProtectionClientIdentities(ctx, tx, sites)
	if e != nil {
		return nil, protectionTotals{}, e
	}
	evaluator := protectionEvaluator{ctx: ctx, tx: tx, catalog: catalog, sets: map[string]managedSetLoad{}, compilePool: newRuleCompilePool()}
	out := make([]protectionApplication, 0, len(sites))
	totals := protectionTotals{}
	for _, site := range sites {
		status := evaluator.application(site, inputs[site.id], local[site.id])
		status.UntrustedProxy = identities[site.id]
		out = append(out, protectionApplication{SiteID: site.id, Name: site.name, ProtectionStatus: status})
		totals.add(status.State)
	}
	return out, totals, nil
}

type statusSite struct {
	id           int64
	name         string
	enabled      bool
	technologies []string
}

type managedSetLoad struct {
	set signatureSet
	err error
}

type localProtectionState struct {
	rateOrBot   bool
	trustedPeer bool
}

type protectionEvaluator struct {
	ctx         context.Context
	tx          pgx.Tx
	catalog     addressCatalog
	sets        map[string]managedSetLoad
	compilePool *ruleCompilePool
}

func loadStatusSites(ctx context.Context, tx pgx.Tx, scope []int64, technology string) ([]statusSite, error) {
	rows, e := tx.Query(ctx, "SELECT id,name,enabled,technologies FROM sites WHERE ($1::bigint[] IS NULL OR id=ANY($1)) AND ($2::text='' OR $2::text=ANY(technologies)) ORDER BY id", scope, technology)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := []statusSite{}
	for rows.Next() {
		var site statusSite
		if e = rows.Scan(&site.id, &site.name, &site.enabled, &site.technologies); e != nil {
			return nil, e
		}
		out = append(out, site)
	}
	return out, rows.Err()
}

// loadProtectionScopeInputs reads every assignment for the visible sites and
// keeps a per-member evaluation error instead of failing the whole read: a
// policy that cannot be read lowers that scope's reported state.
func loadProtectionScopeInputs(ctx context.Context, tx pgx.Tx, scope []int64) (map[int64][]protectionScopeInput, error) {
	rows, e := tx.Query(ctx, `SELECT b.site_id,b.source_cidrs,b.priority,p.id,p.revision,coalesce(p.spec->>'name',''),p.spec
		FROM policy_assignments b JOIN policies p ON p.id=b.policy_id JOIN sites s ON s.id=b.site_id
		WHERE ($1::bigint[] IS NULL OR b.site_id=ANY($1)) ORDER BY b.site_id,b.priority,p.id`, scope)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := map[int64][]protectionScopeInput{}
	for rows.Next() {
		var site int64
		var cidrs []string
		var member scopeMember
		var raw []byte
		if e = rows.Scan(&site, &cidrs, &member.Priority, &member.ID, &member.Revision, &member.Name, &raw); e != nil {
			return nil, e
		}
		entry := parseProtectionScopeMember(member, cidrs, raw)
		out[site] = appendScopeInput(out[site], cidrs, entry)
	}
	return out, rows.Err()
}

func parseProtectionScopeMember(member scopeMember, cidrs []string, raw []byte) protectionScopeMember {
	entry := protectionScopeMember{member: member}
	entry.member.CIDRs = cidrs
	spec, managed, problem := parseMemberSpec(raw, member.Name)
	if problem != "" {
		entry.err = errors.New(problem)
	}
	entry.member.Spec = spec
	entry.member.managed = managed
	return entry
}

func parseMemberSpec(raw []byte, name string) (policySpec, managedSignatureOptions, string) {
	var spec policySpec
	if e := json.Unmarshal(raw, &spec); e != nil {
		return spec, managedSignatureOptions{}, fmt.Sprintf("policy %q could not be read", name)
	}
	managed, e := normalizeManagedSignatures(spec.ManagedSignatures)
	if e != nil {
		return spec, managedSignatureOptions{}, fmt.Sprintf("policy %q could not be evaluated: %v", name, e)
	}
	return spec, effectiveManagedOptions(managed, spec.Mode), ""
}

func appendScopeInput(scopes []protectionScopeInput, cidrs []string, entry protectionScopeMember) []protectionScopeInput {
	key := scopeKey(cidrs)
	for n := range scopes {
		if scopeKey(scopes[n].cidrs) == key {
			scopes[n].members = append(scopes[n].members, entry)
			return scopes
		}
	}
	return append(scopes, protectionScopeInput{cidrs: cidrs, members: []protectionScopeMember{entry}})
}

// loadLocalProtectionActive reports whether a site has local rate-limit or
// bot settings enabled. They never count as inspection but the reason text
// names them when active.
func loadLocalProtectionActive(ctx context.Context, tx pgx.Tx, scope []int64) (map[int64]localProtectionState, error) {
	rows, e := tx.Query(ctx, "SELECT site_id,settings FROM protection_settings WHERE ($1::bigint[] IS NULL OR site_id=ANY($1))", scope)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := map[int64]localProtectionState{}
	for rows.Next() {
		var site int64
		var raw []byte
		if e = rows.Scan(&site, &raw); e != nil {
			return nil, e
		}
		settings := ProtectionSettings{}
		if e = json.Unmarshal(raw, &settings); e != nil {
			continue
		}
		trusted := len(settings.TrustedProxies) > 0 || len(settings.TrustedAddresses.ObjectIDs)+len(settings.TrustedAddresses.GroupIDs) > 0
		out[site] = localProtectionState{rateOrBot: settings.Mode != "off" || settings.BotMode != "off" || settings.BotChallenge.Enabled, trustedPeer: trusted}
	}
	return out, rows.Err()
}

func (e *protectionEvaluator) application(site statusSite, inputs []protectionScopeInput, local localProtectionState) protectionStatus {
	scopes := []protectionScopeStatus{}
	for n := range inputs {
		scopes = append(scopes, e.scope(site.id, &inputs[n], site.technologies))
	}
	if !site.enabled {
		return protectionStatus{State: protectionStateOff, Reason: "Application is disabled.", Scopes: scopes, WebSocket: summarizeWebsocketScopes(scopes)}
	}
	trusted := local.trustedPeer && hasScopedAddresses(scopes)
	if len(scopes) > 0 && !hasDefaultScope(scopes) {
		reason := "Clients outside the listed ranges have no policy."
		if trusted {
			reason = "Clients outside the listed ranges or with an unresolved identity have no policy."
		}
		scopes = append(scopes, protectionScopeStatus{Addresses: []string{}, Level: protectionStateUnprotected, Reason: reason, Policies: []protectionScopePolicy{}, WebSocket: protectionWebsocketStatus{Mode: "off"}})
	}
	if len(scopes) == 0 {
		scopes = append(scopes, protectionScopeStatus{Addresses: []string{}, Level: protectionStateUnprotected, Reason: "No policy is assigned.", Policies: []protectionScopePolicy{}, WebSocket: protectionWebsocketStatus{Mode: "off"}})
	}
	if trusted {
		qualifyIdentityScopes(scopes)
	}
	return summarizeProtectionStatus(scopes, local)
}

func hasScopedAddresses(scopes []protectionScopeStatus) bool {
	for _, scope := range scopes {
		if len(scope.Addresses) > 0 {
			return true
		}
	}
	return false
}

// qualifyIdentityScopes states that CIDR scopes require a reliable client
// identity, and which scope serves clients whose identity could not be resolved.
func qualifyIdentityScopes(scopes []protectionScopeStatus) {
	for n := range scopes {
		if len(scopes[n].Addresses) > 0 {
			scopes[n].Reason += " Applies only to reliably resolved client identities."
			continue
		}
		if len(scopes[n].Policies) > 0 {
			scopes[n].Reason += " Clients with an unresolved identity also use this scope."
		}
	}
}

func hasDefaultScope(scopes []protectionScopeStatus) bool {
	for _, scope := range scopes {
		if len(scope.Addresses) == 0 {
			return true
		}
	}
	return false
}

func (e *protectionEvaluator) scope(site int64, input *protectionScopeInput, technologies []string) protectionScopeStatus {
	status := protectionScopeStatus{Addresses: append([]string{}, input.cidrs...), Policies: scopePolicySummaries(input.members), Level: protectionStateUnprotected, WebSocket: protectionWebsocketStatus{Mode: "off"}}
	scope := policyScope{CIDRs: input.cidrs, Technologies: technologies, Members: make([]scopeMember, 0, len(input.members))}
	for n := range input.members {
		if input.members[n].err != nil {
			status.Reason = input.members[n].err.Error()
			status.evalError = true
			return status
		}
		scope.Members = append(scope.Members, input.members[n].member)
	}
	binding, err := compileScopeBinding(site, &scope, e.catalog, nil, e.compilePool)
	if err != nil {
		status.Reason = "The scope policy could not be evaluated."
		status.evalError = true
		return status
	}
	if err = e.validateManagedSet(binding); err != nil {
		status.Reason = "The signature set for this scope could not be evaluated."
		status.evalError = true
		return status
	}
	status.Level, status.Reason = scopeProtectionLevel(binding)
	status.WebSocket = websocketStatusFor(binding.Protection)
	return status
}

func websocketStatusFor(policy *protectionPolicy) protectionWebsocketStatus {
	if policy == nil || policy.websocket == nil || policy.websocket.Mode == "" || policy.websocket.Mode == "off" {
		return protectionWebsocketStatus{Mode: "off"}
	}
	return protectionWebsocketStatus{Mode: policy.websocket.Mode, MessagesChecked: true}
}

func summarizeWebsocketScopes(scopes []protectionScopeStatus) protectionWebsocketStatus {
	if len(scopes) == 0 {
		return protectionWebsocketStatus{Mode: "off"}
	}
	mode := websocketScopeMode(scopes[0])
	checked := scopes[0].WebSocket.MessagesChecked
	mixed := false
	for _, scope := range scopes[1:] {
		if websocketScopeMode(scope) != mode {
			mixed = true
		}
		checked = checked || scope.WebSocket.MessagesChecked
	}
	if mixed {
		return protectionWebsocketStatus{Mode: "mixed", MessagesChecked: checked}
	}
	return protectionWebsocketStatus{Mode: mode, MessagesChecked: checked}
}

// websocketScopeMode reads a scope's WebSocket mode, treating an unset field
// as off so a scope that failed evaluation counts the same as one with no
// WebSocket control.
func websocketScopeMode(scope protectionScopeStatus) string {
	if scope.WebSocket.Mode == "" {
		return "off"
	}
	return scope.WebSocket.Mode
}

// validateManagedSet checks that an active managed-signature binding names a
// loaded, valid signature set. The gateway cannot inspect without it.
func (e *protectionEvaluator) validateManagedSet(binding *compiledPolicyBinding) error {
	options := binding.ManagedOptions
	if options.Mode == "off" || options.Mode == "" {
		return nil
	}
	loaded, ok := e.sets[options.SetID]
	if !ok {
		loaded.set, loaded.err = readSignatureSet(e.ctx, e.tx, options.SetID)
		e.sets[options.SetID] = loaded
	}
	if loaded.err != nil {
		return loaded.err
	}
	_, err := validateManagedOptions(loaded.set, options)
	return err
}

func scopePolicySummaries(members []protectionScopeMember) []protectionScopePolicy {
	out := make([]protectionScopePolicy, 0, len(members))
	for _, entry := range members {
		out = append(out, protectionScopePolicy{ID: entry.member.ID, Name: entry.member.Name, Revision: entry.member.Revision, Mode: entry.member.Spec.Mode, Priority: entry.member.Priority})
	}
	return out
}

func scopeProtectionLevel(binding *compiledPolicyBinding) (string, string) {
	managed := binding.ManagedOptions.Mode
	if managed != "off" && managed != "" || len(binding.Rules) > 0 {
		if managed == "block" || rulesBlock(binding.Rules) {
			return protectionStateProtected, "Request inspection blocks attacks."
		}
		return protectionStateWatching, "Request inspection is in Observe mode."
	}
	return protectionStateUnprotected, "No request inspection is active."
}

func rulesBlock(rules []compiledRule) bool {
	for _, rule := range rules {
		if rule.Action == "block" || deceptionAction(rule.Action) {
			return true
		}
	}
	return false
}

type scopeCounts struct {
	inspected, blocking, watching, errors int
	errReason                             string
}

func countScopeLevels(scopes []protectionScopeStatus) scopeCounts {
	counts := scopeCounts{}
	for _, scope := range scopes {
		switch scope.Level {
		case protectionStateProtected:
			counts.inspected++
			counts.blocking++
		case protectionStateWatching:
			counts.inspected++
			counts.watching++
		default:
			if scope.evalError {
				counts.errors++
				if counts.errReason == "" {
					counts.errReason = scope.Reason
				}
			}
		}
	}
	return counts
}

func summarizeProtectionStatus(scopes []protectionScopeStatus, local localProtectionState) protectionStatus {
	counts := countScopeLevels(scopes)
	websocket := summarizeWebsocketScopes(scopes)
	if counts.inspected == 0 {
		return protectionStatus{State: protectionStateUnprotected, Reason: unprotectedReason(scopes, local, counts.errReason), Scopes: scopes, WebSocket: websocket}
	}
	if counts.inspected == len(scopes) && counts.errors == 0 {
		if counts.blocking == len(scopes) {
			return protectionStatus{State: protectionStateProtected, Reason: "Request inspection blocks attacks for every client.", Scopes: scopes, WebSocket: websocket}
		}
		if counts.watching == len(scopes) {
			return protectionStatus{State: protectionStateWatching, Reason: "Request inspection records matches and allows traffic for every client.", Scopes: scopes, WebSocket: websocket}
		}
	}
	reason := partialReason(counts.inspected, len(scopes), counts.blocking, counts.watching, counts.errReason)
	if local.trustedPeer && hasScopedAddresses(scopes) {
		reason += " Scoped policies apply only to reliably resolved client identities."
	}
	return protectionStatus{State: protectionStatePartial, Reason: reason, Scopes: scopes, WebSocket: websocket}
}

func partialReason(inspected, total, blocking, watching int, errReason string) string {
	if errReason != "" {
		return errReason
	}
	if inspected < total {
		return "Some clients have no request inspection."
	}
	if blocking > 0 && watching > 0 {
		return "Some clients block attacks; others only record matches."
	}
	return "Some client scopes have less protection than others."
}

func unprotectedReason(scopes []protectionScopeStatus, local localProtectionState, errReason string) string {
	if errReason != "" {
		return errReason
	}
	assigned := false
	for _, scope := range scopes {
		if len(scope.Policies) > 0 {
			assigned = true
			break
		}
	}
	reason := "Assigned policies inspect nothing; rate limits or bot checks may be active, but requests are not inspected."
	if !assigned {
		reason = "No policy is assigned; rate limits and bot checks do not inspect requests."
	}
	if local.rateOrBot {
		reason += " Local rate limits and bot checks are active but do not inspect requests."
	}
	return reason
}
