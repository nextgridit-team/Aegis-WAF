package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// Store, preview and management API for attacker-view group actions (#1432).

// attackerGroupAddressStat is one address's recent traffic in the preview.
type attackerGroupAddressStat struct {
	requests   int64
	gotThrough int64
	blocked    int64
	signedIn   bool
}

// attackerGroupExclusionSets loads every application's exclusion addresses and
// the owner's own addresses, using the same exclusion sets the suggestion
// safety rules use (trusted proxies, exemptions, allowlists, address objects
// and the operator's own addresses).
func attackerGroupExclusionSets(ctx context.Context, tx pgx.Tx) (map[int64]*suggestionSiteConfig, suggestionExclusions, error) {
	catalog, e := loadAddressCatalog(ctx, tx)
	if e != nil {
		return nil, suggestionExclusions{}, e
	}
	owner, e := loadOwnerAddresses(ctx, tx)
	if e != nil {
		return nil, suggestionExclusions{}, e
	}
	configs, e := suggestionProtectionConfigs(ctx, tx, catalog, owner)
	if e != nil {
		return nil, suggestionExclusions{}, e
	}
	if e = suggestionPolicyConfigs(ctx, tx, catalog, configs); e != nil {
		return nil, suggestionExclusions{}, e
	}
	return configs, owner, nil
}

// attackerGroupOwnNetwork reports whether an address is not a public visitor
// address: private, loopback, link-local, multicast, unspecified, or in a
// special-purpose range.
func attackerGroupOwnNetwork(addr netip.Addr) bool {
	a := addr.Unmap()
	if !a.IsValid() || !a.IsGlobalUnicast() || a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast() || a.IsMulticast() || a.IsUnspecified() {
		return true
	}
	return matchesSuggestionPrefixes(nonPublicSuggestionPrefixes, a)
}

// attackerGroupLeftOutReason names why an address can never be part of a
// group action, or the empty string when it may be. The order puts an invalid
// spelling first, then each exclusion class the page names.
func attackerGroupLeftOutReason(addr netip.Addr, sites []int64, configs map[int64]*suggestionSiteConfig, owner suggestionExclusions) string {
	if !addr.IsValid() {
		return "invalid_address"
	}
	a := addr.Unmap()
	if matchesSuggestionPrefixes(cloudflareProxyPrefixes, a) {
		return "known_proxy"
	}
	if owner.contains(a) {
		return "operator_address"
	}
	if attackerGroupOwnNetwork(a) {
		return "own_network"
	}
	return attackerGroupSiteExclusionReason(a, sites, configs)
}

// attackerGroupSiteExclusionReason reports the first application-level
// exclusion class that covers addr.
func attackerGroupSiteExclusionReason(addr netip.Addr, sites []int64, configs map[int64]*suggestionSiteConfig) string {
	for _, site := range sites {
		if cfg := configs[site]; cfg != nil && cfg.compiled != nil && matchesCIDRs(cfg.compiled.trusted, addr) {
			return "known_proxy"
		}
	}
	for _, site := range sites {
		if cfg := configs[site]; cfg != nil && cfg.exclusions.contains(addr) {
			return "trusted_address"
		}
	}
	return ""
}

// attackerGroupLeftOutText is the short human wording of a left-out reason.
func attackerGroupLeftOutText(reason string) string {
	switch reason {
	case "operator_address":
		return "the operator's own address"
	case "known_proxy":
		return "a known proxy"
	case "trusted_address":
		return "a trusted address"
	case "own_network":
		return "the own network"
	case "invalid_address":
		return "not a valid address"
	}
	return reason
}

// loadAttackerGroupAddressStats reads the recent access rows of the candidate
// addresses on the target applications, bounded to the atomically marked row
// cap and the caller's context deadline.
func loadAttackerGroupAddressStats(ctx context.Context, tx pgx.Tx, addresses []string, sites []int64, minutes int) (map[string]attackerGroupAddressStat, error) {
	query := `WITH recent AS (
		SELECT peer, blocked, response_source, signals FROM access_logs
		WHERE at >= now() - make_interval(mins => $1) AND at <= now() AND peer = ANY($2) AND site_id = ANY($3)
		ORDER BY at DESC LIMIT $4)
		SELECT peer, count(*), count(*) FILTER (WHERE response_source='upstream' AND NOT blocked),
			count(*) FILTER (WHERE blocked), coalesce(bool_or(signals ? 'application_session'), false)
		FROM recent GROUP BY peer`
	rows, e := tx.Query(ctx, query, minutes, addresses, sites, attackerGroupPreviewRowLimit)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := map[string]attackerGroupAddressStat{}
	for rows.Next() {
		var stat attackerGroupAddressStat
		var peer string
		if e = rows.Scan(&peer, &stat.requests, &stat.gotThrough, &stat.blocked, &stat.signedIn); e != nil {
			return nil, e
		}
		out[peer] = stat
	}
	return out, rows.Err()
}

// loadAttackerGroupApplications names the target applications in id order.
func loadAttackerGroupApplications(ctx context.Context, tx pgx.Tx, sites []int64) ([]attackerApp, error) {
	rows, e := tx.Query(ctx, "SELECT id, coalesce(name,'') FROM sites WHERE id=ANY($1) ORDER BY id", sites)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := []attackerApp{}
	for rows.Next() {
		var app attackerApp
		if e = rows.Scan(&app.SiteID, &app.Name); e != nil {
			return nil, e
		}
		out = append(out, app)
	}
	return out, rows.Err()
}

// attackerGroupVerifySites refuses a missing application and returns the
// sites in input order.
func attackerGroupVerifySites(ctx context.Context, tx pgx.Tx, sites []int64) error {
	existing := map[int64]bool{}
	rows, e := tx.Query(ctx, "SELECT id FROM sites WHERE id=ANY($1)", sites)
	if e != nil {
		return e
	}
	defer rows.Close()
	for rows.Next() {
		var id int64
		if e = rows.Scan(&id); e != nil {
			return e
		}
		existing[id] = true
	}
	if e = rows.Err(); e != nil {
		return e
	}
	for n, id := range sites {
		if !existing[id] {
			return refusedAt(404, "site not found", refusalProblem{Code: codeNotFound, Field: fmt.Sprintf("site_ids[%d]", n), Received: id, Hint: "use application ids from the group preview"})
		}
	}
	return nil
}

// attackerGroupCheckExclusions refuses any address that can never be part of
// an action on the target applications.
func attackerGroupCheckExclusions(ctx context.Context, tx pgx.Tx, addresses []string, sites []int64) error {
	configs, owner, e := attackerGroupExclusionSets(ctx, tx)
	if e != nil {
		return e
	}
	for n, value := range addresses {
		addr, parseErr := netip.ParseAddr(value)
		if parseErr != nil {
			return refused("invalid address", refusalProblem{Code: codeInvalidValue, Field: fmt.Sprintf("addresses[%d]", n), Received: value, Hint: "use an IPv4 or IPv6 address without a zone"})
		}
		if reason := attackerGroupLeftOutReason(addr, sites, configs, owner); reason != "" {
			return refused("address cannot be part of a group action: "+attackerGroupLeftOutText(reason), refusalProblem{Code: codeInvalidValue, Field: fmt.Sprintf("addresses[%d]", n), Received: value, Hint: "remove the left-out address; trusted addresses, the own network, the operator address and known proxies are never part of a group action"})
		}
	}
	return nil
}

// attackerGroupCheckActiveCapacity enforces the per-application active-action
// cap, shared with the temporary-block overlay's social bound.
func attackerGroupCheckActiveCapacity(ctx context.Context, tx pgx.Tx, sites []int64) error {
	rows, e := tx.Query(ctx, `SELECT s.site_id, count(*) FROM attacker_group_actions a
		JOIN attacker_group_action_sites s ON s.action_id=a.id
		WHERE a.cancelled_at IS NULL AND a.expires_at>now() AND s.site_id=ANY($1)
		GROUP BY s.site_id`, sites)
	if e != nil {
		return e
	}
	defer rows.Close()
	counts := map[int64]int{}
	for rows.Next() {
		var site int64
		var active int
		if e = rows.Scan(&site, &active); e != nil {
			return e
		}
		counts[site] = active
	}
	if e = rows.Err(); e != nil {
		return e
	}
	for _, site := range sites {
		if counts[site] >= attackerGroupActivePerSite {
			return refusedAt(409, fmt.Sprintf("group action limit reached for this application (%d active)", attackerGroupActivePerSite), refusalProblem{Code: codeTooMany, Field: "site_ids", Received: site, Limit: maxLimit(attackerGroupActivePerSite, "active group actions"), Hint: "end an active group action or wait for one to expire"})
		}
	}
	return nil
}

// attackerGroupAgentCaps applies a tighten-only key's lifetime cap and active
// blocking-entry cap to a new group action or added members. One group action
// counts as many blocks as it has addresses.
func (a *App) attackerGroupAgentCaps(ctx context.Context, tx pgx.Tx, i identity, ttl, count int) error {
	if !i.TightenOnly {
		return nil
	}
	if i.AgentCaps.MaxExclusionSeconds > 0 && ttl > i.AgentCaps.MaxExclusionSeconds {
		message := fmt.Sprintf("this key may place blocks of at most %d seconds", i.AgentCaps.MaxExclusionSeconds)
		a.auditTightenRefusal(ctx, i.Username, message)
		return refused(message, refusalProblem{Code: codeCapExceeded, Field: "ttl_seconds", Received: ttl, Limit: maxLimit(i.AgentCaps.MaxExclusionSeconds, "seconds"), Hint: fmt.Sprintf("use ttl_seconds at most %d", i.AgentCaps.MaxExclusionSeconds)})
	}
	if i.AgentCaps.MaxActiveBlocks <= 0 {
		return nil
	}
	ownBlocks, e := a.agentActiveTemporaryBlockCount(ctx, tx, i.Username)
	if e != nil {
		return e
	}
	ownRules, e := agentActiveBlockCount(ctx, tx, i.Username)
	if e != nil {
		return e
	}
	ownEmergency, e := agentActiveEmergencyRuleCount(ctx, tx, i.Username)
	if e != nil {
		return e
	}
	ownGroup, e := agentActiveGroupActionAddressCount(ctx, tx, i.Username)
	if e != nil {
		return e
	}
	if ownBlocks+ownRules+ownEmergency+ownGroup+count > i.AgentCaps.MaxActiveBlocks {
		message := fmt.Sprintf("this key may keep at most %d active blocking rules", i.AgentCaps.MaxActiveBlocks)
		a.auditTightenRefusal(ctx, i.Username, message)
		return refused(message, refusalProblem{Code: codeCapExceeded, Received: count, Limit: maxLimit(i.AgentCaps.MaxActiveBlocks, "active blocking rules"), Hint: "end one of this key's active blocking entries or add fewer addresses at once"})
	}
	return nil
}

// attackerGroupAgentExtendTTL bounds a tighten-only key's extension lifetime.
func (a *App) attackerGroupAgentExtendTTL(ctx context.Context, i identity, ttl int) error {
	if !i.TightenOnly || i.AgentCaps.MaxExclusionSeconds <= 0 || ttl <= i.AgentCaps.MaxExclusionSeconds {
		return nil
	}
	message := fmt.Sprintf("this key may place blocks of at most %d seconds", i.AgentCaps.MaxExclusionSeconds)
	a.auditTightenRefusal(ctx, i.Username, message)
	return refused(message, refusalProblem{Code: codeCapExceeded, Field: "ttl_seconds", Received: ttl, Limit: maxLimit(i.AgentCaps.MaxExclusionSeconds, "seconds"), Hint: fmt.Sprintf("use ttl_seconds at most %d", i.AgentCaps.MaxExclusionSeconds)})
}

// agentActiveGroupActionAddressCount counts the active addresses of a key's
// group actions under the shared active-blocking-entry cap.
func agentActiveGroupActionAddressCount(ctx context.Context, q rowQuerierAgent, actor string) (int, error) {
	var count int
	e := q.QueryRow(ctx, `SELECT count(*) FROM attacker_group_action_members m
		JOIN attacker_group_actions a ON a.id=m.action_id
		WHERE a.created_by=$1 AND a.cancelled_at IS NULL AND a.expires_at>now() AND m.removed_at IS NULL`, actor).Scan(&count)
	return count, e
}

// attackerGroupAuditResource records the group, reason, person (actor) and end
// on the one audit entry of a group action.
func attackerGroupAuditResource(id int64, view attackerGroupActionView, reason string, end time.Time) string {
	first := int64(0)
	if len(view.Sites) > 0 {
		first = view.Sites[0].SiteID
	}
	return fmt.Sprintf("attacker_group_action:%d site:%d action:%s addresses:%d group:%s reason:%s end:%s",
		id, first, view.Action, len(view.Addresses), attackerGroupAuditText(strings.Join(view.Group.Signs, ",")), attackerGroupAuditText(reason), end.UTC().Format(time.RFC3339))
}

// attackerGroupAuditText removes control characters from an audit resource
// field so one journal row stays one readable line.
func attackerGroupAuditText(value string) string {
	return strings.Map(func(r rune) rune {
		if r == '\n' || r == '\r' || r == '\t' {
			return ' '
		}
		return r
	}, value)
}

// createAttackerGroupAction serves POST /api/attacker-group-actions.
func (a *App) createAttackerGroupAction(w http.ResponseWriter, r *http.Request, i identity) error {
	var in attackerGroupActionInput
	if e := decode(w, r, &in); e != nil {
		return e
	}
	normalized, summary, rawSummary, e := normalizeAttackerGroupCreateInput(in)
	if e != nil {
		return e
	}
	if i.ApplicationScope != nil && !scopeCovers(i.ApplicationScope, normalized.SiteIDs) {
		return apiError{403, "application is outside this caller's application scope"}
	}
	var view attackerGroupActionView
	ctx := r.Context()
	e = a.change(ctx, func(tx pgx.Tx) error {
		var err error
		view, err = a.createAttackerGroupActionTx(ctx, tx, i, attackerGroupCreateSpec{input: normalized, summary: summary, rawSummary: rawSummary})
		return err
	})
	if e != nil {
		return e
	}
	respond(w, 200, view)
	return nil
}

// normalizeAttackerGroupCreateInput validates a create payload and returns the
// normalized input, its summary and the encoded summary stored on the row.
func normalizeAttackerGroupCreateInput(in attackerGroupActionInput) (attackerGroupActionInput, attackerGroupSummary, []byte, error) {
	action, e := normalizeAttackerGroupAction(in.Action)
	if e != nil {
		return in, attackerGroupSummary{}, nil, e
	}
	addresses, e := normalizeAttackerGroupAddresses(in.Addresses)
	if e != nil {
		return in, attackerGroupSummary{}, nil, e
	}
	sites, e := normalizeAttackerGroupSites(in.SiteIDs)
	if e != nil {
		return in, attackerGroupSummary{}, nil, e
	}
	ttl, e := normalizeAttackerGroupTTL(in.TTLSeconds)
	if e != nil {
		return in, attackerGroupSummary{}, nil, e
	}
	reason, e := normalizeAttackerGroupReason(in.Reason)
	if e != nil {
		return in, attackerGroupSummary{}, nil, e
	}
	summary, raw, e := normalizeAttackerGroupSummary(in)
	if e != nil {
		return in, attackerGroupSummary{}, nil, e
	}
	normalized := attackerGroupActionInput{Action: action, Addresses: addresses, SiteIDs: sites, TTLSeconds: ttl, Reason: reason}
	return normalized, summary, raw, nil
}

// attackerGroupCreateSpec is one validated create request and its encoded
// group summary.
type attackerGroupCreateSpec struct {
	input      attackerGroupActionInput
	summary    attackerGroupSummary
	rawSummary []byte
}

// createAttackerGroupActionTx writes the action, its members, its sites and
// the one audit entry inside the caller's transaction.
func (a *App) createAttackerGroupActionTx(ctx context.Context, tx pgx.Tx, i identity, spec attackerGroupCreateSpec) (attackerGroupActionView, error) {
	in := spec.input
	if e := a.attackerGroupCreateChecks(ctx, tx, i, in); e != nil {
		return attackerGroupActionView{}, e
	}
	id, expires, e := insertAttackerGroupActionRow(ctx, tx, i, spec)
	if e != nil {
		return attackerGroupActionView{}, e
	}
	if e = insertAttackerGroupActionTargets(ctx, tx, id, in); e != nil {
		return attackerGroupActionView{}, e
	}
	view := attackerGroupActionView{ID: id, Action: in.Action, Reason: in.Reason, CreatedBy: i.Username, ExpiresAt: expires, Status: "active", Addresses: in.Addresses, AddressCount: len(in.Addresses), Group: spec.summary}
	for _, site := range in.SiteIDs {
		view.Sites = append(view.Sites, attackerApp{SiteID: site})
	}
	if e = audit(ctx, tx, i.Username, "attacker_group_action.created", attackerGroupAuditResource(id, view, in.Reason, expires)); e != nil {
		return attackerGroupActionView{}, e
	}
	return loadAttackerGroupActionViewTx(ctx, tx, id)
}

// attackerGroupCreateChecks verifies targets, capacity, tighten caps and
// exclusions before anything is written.
func (a *App) attackerGroupCreateChecks(ctx context.Context, tx pgx.Tx, i identity, in attackerGroupActionInput) error {
	if e := attackerGroupVerifySites(ctx, tx, in.SiteIDs); e != nil {
		return e
	}
	if e := attackerGroupCheckActiveCapacity(ctx, tx, in.SiteIDs); e != nil {
		return e
	}
	if e := a.attackerGroupAgentCaps(ctx, tx, i, in.TTLSeconds, len(in.Addresses)); e != nil {
		return e
	}
	return attackerGroupCheckExclusions(ctx, tx, in.Addresses, in.SiteIDs)
}

// insertAttackerGroupActionRow writes the action row and returns its id and end.
func insertAttackerGroupActionRow(ctx context.Context, tx pgx.Tx, i identity, spec attackerGroupCreateSpec) (int64, time.Time, error) {
	var id int64
	var expires time.Time
	e := tx.QueryRow(ctx, `INSERT INTO attacker_group_actions(action,reason,group_summary,created_by,expires_at)
		VALUES($1,$2,$3,$4,now()+$5::integer*interval '1 second') RETURNING id,expires_at`,
		spec.input.Action, spec.input.Reason, string(spec.rawSummary), i.Username, spec.input.TTLSeconds).Scan(&id, &expires)
	return id, expires, e
}

// insertAttackerGroupActionTargets writes the action's applications and addresses.
func insertAttackerGroupActionTargets(ctx context.Context, tx pgx.Tx, id int64, in attackerGroupActionInput) error {
	for _, site := range in.SiteIDs {
		if _, e := tx.Exec(ctx, "INSERT INTO attacker_group_action_sites(action_id,site_id) VALUES($1,$2)", id, site); e != nil {
			return e
		}
	}
	for _, address := range in.Addresses {
		if _, e := tx.Exec(ctx, "INSERT INTO attacker_group_action_members(action_id,address) VALUES($1,$2)", id, address); e != nil {
			return e
		}
	}
	return nil
}

// attackerGroupActionAPI registers the group-action management routes.
func attackerGroupActionAPI(a *App, m *http.ServeMux) {
	m.HandleFunc("GET /api/attacker-group-actions", a.wrap(true, a.listAttackerGroupActions))
	m.HandleFunc("POST /api/attacker-group-actions", a.wrap(true, a.createAttackerGroupAction))
	m.HandleFunc("POST /api/attacker-group-actions/{id}/extend", a.wrap(true, a.extendAttackerGroupAction))
	m.HandleFunc("POST /api/attacker-group-actions/{id}/end", a.wrap(true, a.endAttackerGroupAction))
	m.HandleFunc("POST /api/attacker-group-actions/{id}/members", a.wrap(true, a.addAttackerGroupMembers))
	m.HandleFunc("POST /api/attacker-group-actions/{id}/members/remove", a.wrap(true, a.removeAttackerGroupMember))
}

func init() { registerRoutes(attackerGroupActionAPI) }

// listAttackerGroupActions serves GET /api/attacker-group-actions with an
// optional site_id filter; active actions sort ahead of ended history.
func (a *App) listAttackerGroupActions(w http.ResponseWriter, r *http.Request, who identity) error {
	values := r.URL.Query()
	for name := range values {
		if name != "site_id" {
			return invalid("unknown parameter " + name)
		}
	}
	query, args, e := attackerGroupListQuery(values.Get("site_id"), who.ApplicationScope)
	if e != nil {
		return e
	}
	ids, e := queryAttackerGroupActionIDs(r.Context(), a.db, query, args...)
	if e != nil {
		return e
	}
	out, e := loadAttackerGroupActionViews(r.Context(), a.db, ids)
	if e != nil {
		return e
	}
	respond(w, 200, out)
	return nil
}

// attackerGroupListQuery builds the list query from the optional site filter
// and the caller's application scope.
func attackerGroupListQuery(rawSite string, scope []int64) (string, []any, error) {
	query := "SELECT a.id FROM attacker_group_actions a WHERE EXISTS (SELECT 1 FROM attacker_group_action_sites s WHERE s.action_id=a.id"
	args := []any{}
	if rawSite != "" {
		site, e := strconv.ParseInt(rawSite, 10, 64)
		if e != nil || site < 1 {
			return "", nil, invalid("site_id must be a positive integer")
		}
		if scope != nil && !scopeCovers(scope, []int64{site}) {
			return "", nil, apiError{403, "application is outside this caller's application scope"}
		}
		query += " AND s.site_id=$1"
		args = append(args, site)
	}
	if scope != nil {
		args = append(args, scope)
		query += fmt.Sprintf(" AND s.site_id=ANY($%d)", len(args))
	}
	query += ") ORDER BY (a.cancelled_at IS NULL AND a.expires_at>now()) DESC, a.created_at DESC, a.id DESC LIMIT 200"
	return query, args, nil
}

// queryAttackerGroupActionIDs runs a list query that selects action ids.
func queryAttackerGroupActionIDs(ctx context.Context, q attackerGroupActionQueryer, query string, args ...any) ([]int64, error) {
	rows, e := q.Query(ctx, query, args...)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	ids := []int64{}
	for rows.Next() {
		var id int64
		if e = rows.Scan(&id); e != nil {
			return nil, e
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

// attackerGroupActionQueryer is the pool/transaction query surface the view
// loader reads.
type attackerGroupActionQueryer interface {
	Query(context.Context, string, ...any) (pgx.Rows, error)
	QueryRow(context.Context, string, ...any) pgx.Row
}

// loadAttackerGroupActionViewTx loads one action view inside a transaction.
func loadAttackerGroupActionViewTx(ctx context.Context, tx attackerGroupActionQueryer, id int64) (attackerGroupActionView, error) {
	views, e := loadAttackerGroupActionViews(ctx, tx, []int64{id})
	if e != nil {
		return attackerGroupActionView{}, e
	}
	if len(views) == 0 {
		return attackerGroupActionView{}, refusedAt(404, "group action not found", refusalProblem{Code: codeNotFound, Field: "id", Received: id, Hint: "list group actions to find a current id"})
	}
	return views[0], nil
}

// loadAttackerGroupActionViews loads the views for the requested ids in id
// order with their members and named applications.
func loadAttackerGroupActionViews(ctx context.Context, q attackerGroupActionQueryer, ids []int64) ([]attackerGroupActionView, error) {
	if len(ids) == 0 {
		return []attackerGroupActionView{}, nil
	}
	byID, e := scanAttackerGroupActionViews(ctx, q, ids)
	if e != nil {
		return nil, e
	}
	if e = loadAttackerGroupActionMembers(ctx, q, ids, byID); e != nil {
		return nil, e
	}
	if e = loadAttackerGroupActionSites(ctx, q, ids, byID); e != nil {
		return nil, e
	}
	out := make([]attackerGroupActionView, 0, len(ids))
	for _, id := range ids {
		if v := byID[id]; v != nil {
			v.AddressCount = len(v.Addresses)
			out = append(out, *v)
		}
	}
	return out, nil
}

// scanAttackerGroupActionViews reads the action rows into a map keyed by id.
func scanAttackerGroupActionViews(ctx context.Context, q attackerGroupActionQueryer, ids []int64) (map[int64]*attackerGroupActionView, error) {
	rows, e := q.Query(ctx, `SELECT id,action,reason,group_summary,created_by,created_at,expires_at,extended_at,coalesce(extended_by,''),cancelled_at,coalesce(cancelled_by,''),
		CASE WHEN cancelled_at IS NOT NULL THEN 'ended' WHEN expires_at<=now() THEN 'expired' ELSE 'active' END,
		CASE WHEN cancelled_at IS NULL AND expires_at>now() THEN GREATEST(0,EXTRACT(EPOCH FROM (expires_at-now()))::bigint) ELSE 0 END
		FROM attacker_group_actions WHERE id=ANY($1)`, ids)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	byID := map[int64]*attackerGroupActionView{}
	for rows.Next() {
		v, scanErr := scanAttackerGroupActionView(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		byID[v.ID] = &v
	}
	return byID, rows.Err()
}

// scanAttackerGroupActionView reads one action row and decodes its summary.
func scanAttackerGroupActionView(rows pgx.Rows) (attackerGroupActionView, error) {
	var v attackerGroupActionView
	var summary string
	if e := rows.Scan(&v.ID, &v.Action, &v.Reason, &summary, &v.CreatedBy, &v.CreatedAt, &v.ExpiresAt, &v.ExtendedAt, &v.ExtendedBy, &v.EndedAt, &v.EndedBy, &v.Status, &v.RemainingSeconds); e != nil {
		return v, e
	}
	if e := json.Unmarshal([]byte(summary), &v.Group); e != nil {
		return v, fmt.Errorf("decode group summary: %w", e)
	}
	v.Addresses, v.Sites = []string{}, []attackerApp{}
	return v, nil
}

// loadAttackerGroupActionMembers fills the active and removed addresses.
func loadAttackerGroupActionMembers(ctx context.Context, q attackerGroupActionQueryer, ids []int64, byID map[int64]*attackerGroupActionView) error {
	rows, e := q.Query(ctx, "SELECT action_id,address,removed_at FROM attacker_group_action_members WHERE action_id=ANY($1) ORDER BY action_id,address", ids)
	if e != nil {
		return e
	}
	defer rows.Close()
	for rows.Next() {
		var id int64
		var address string
		var removed *time.Time
		if e = rows.Scan(&id, &address, &removed); e != nil {
			return e
		}
		v := byID[id]
		if v == nil {
			continue
		}
		if removed != nil {
			v.RemovedAddresses = append(v.RemovedAddresses, address)
			continue
		}
		v.Addresses = append(v.Addresses, address)
	}
	return rows.Err()
}

// loadAttackerGroupActionSites fills the named target applications.
func loadAttackerGroupActionSites(ctx context.Context, q attackerGroupActionQueryer, ids []int64, byID map[int64]*attackerGroupActionView) error {
	rows, e := q.Query(ctx, `SELECT s.action_id,s.site_id,coalesce(t.name,'') FROM attacker_group_action_sites s
		LEFT JOIN sites t ON t.id=s.site_id WHERE s.action_id=ANY($1) ORDER BY s.action_id,s.site_id`, ids)
	if e != nil {
		return e
	}
	defer rows.Close()
	for rows.Next() {
		var id, site int64
		var name string
		if e = rows.Scan(&id, &site, &name); e != nil {
			return e
		}
		if v := byID[id]; v != nil {
			v.Sites = append(v.Sites, attackerApp{SiteID: site, Name: name})
		}
	}
	return rows.Err()
}

// extendAttackerGroupActionInput is the extend payload; zero means 1 hour.
type extendAttackerGroupActionInput struct {
	TTLSeconds int `json:"ttl_seconds,omitempty"`
}

// extendAttackerGroupAction serves POST /api/attacker-group-actions/{id}/extend.
func (a *App) extendAttackerGroupAction(w http.ResponseWriter, r *http.Request, i identity) error {
	var in extendAttackerGroupActionInput
	if e := decode(w, r, &in); e != nil {
		return e
	}
	ttl := in.TTLSeconds
	if ttl == 0 {
		ttl = attackerGroupDefaultTTLSeconds
	}
	if ttl < attackerGroupMinTTLSeconds || ttl > attackerGroupMaxTTLSeconds {
		return refused(fmt.Sprintf("ttl_seconds must be between %d and %d", attackerGroupMinTTLSeconds, attackerGroupMaxTTLSeconds), refusalProblem{Code: codeOutOfRange, Field: "ttl_seconds", Received: ttl, Limit: rangeLimit(attackerGroupMinTTLSeconds, attackerGroupMaxTTLSeconds), Hint: "use ttl_seconds between 60 and 86400"})
	}
	id, e := resourceID(r)
	if e != nil {
		return e
	}
	var view attackerGroupActionView
	ctx := r.Context()
	e = a.change(ctx, func(tx pgx.Tx) error {
		if e := a.extendAttackerGroupActionTx(ctx, tx, i, id, ttl); e != nil {
			return e
		}
		var err error
		view, err = loadAttackerGroupActionViewTx(ctx, tx, id)
		return err
	})
	if e != nil {
		return e
	}
	respond(w, 200, view)
	return nil
}

// extendAttackerGroupActionTx moves the end time later, never past 24 hours
// from the action's creation.
func (a *App) extendAttackerGroupActionTx(ctx context.Context, tx pgx.Tx, i identity, id int64, ttl int) error {
	createdBy, createdAt, expires, cancelledAt, e := loadAttackerGroupActionRowForUpdate(ctx, tx, id)
	if e != nil {
		return e
	}
	if e := a.agentOwnsRow(ctx, i, agentRowOwnership{ID: id, CreatedBy: createdBy, Message: "tighten-only keys may only extend their own group actions", Hint: "extend a group action this key created"}); e != nil {
		return e
	}
	if cancelledAt != nil || !time.Now().Before(expires) {
		return refusedAt(409, "group action is not active", refusalProblem{Code: codeConflict, Field: "id", Received: id, Hint: "only an active group action can be extended"})
	}
	newExpires := expires.Add(time.Duration(ttl) * time.Second)
	maxExpires := createdAt.Add(attackerGroupMaxTTLSeconds * time.Second)
	if newExpires.After(maxExpires) {
		return refused("a group action can last at most 24 hours from when it was created", refusalProblem{Code: codeOutOfRange, Field: "ttl_seconds", Received: ttl, Limit: maxLimit(int(maxExpires.Sub(expires)/time.Second), "seconds remaining"), Hint: "extend by at most the remaining time inside the 24-hour limit"})
	}
	if e := a.attackerGroupAgentExtendTTL(ctx, i, int(time.Until(newExpires)/time.Second)); e != nil {
		return e
	}
	if _, e = tx.Exec(ctx, "UPDATE attacker_group_actions SET expires_at=$2,extended_at=now(),extended_by=$3 WHERE id=$1", id, newExpires, i.Username); e != nil {
		return e
	}
	view, loadErr := loadAttackerGroupActionViewTx(ctx, tx, id)
	if loadErr != nil {
		return loadErr
	}
	return audit(ctx, tx, i.Username, "attacker_group_action.extended", attackerGroupAuditResource(id, view, view.Reason, newExpires))
}

// loadAttackerGroupActionRowForUpdate locks one action row and returns what
// the mutations and ownership checks read.
func loadAttackerGroupActionRowForUpdate(ctx context.Context, tx pgx.Tx, id int64) (string, time.Time, time.Time, *time.Time, error) {
	var createdBy string
	var createdAt, expires time.Time
	var cancelledAt *time.Time
	e := tx.QueryRow(ctx, "SELECT created_by,created_at,expires_at,cancelled_at FROM attacker_group_actions WHERE id=$1 FOR UPDATE", id).Scan(&createdBy, &createdAt, &expires, &cancelledAt)
	if errors.Is(e, pgx.ErrNoRows) {
		return "", time.Time{}, time.Time{}, nil, refusedAt(404, "group action not found", refusalProblem{Code: codeNotFound, Field: "id", Received: id, Hint: "list group actions to find a current id"})
	}
	return createdBy, createdAt, expires, cancelledAt, e
}

// endAttackerGroupAction serves POST /api/attacker-group-actions/{id}/end.
func (a *App) endAttackerGroupAction(w http.ResponseWriter, r *http.Request, i identity) error {
	var body struct{}
	if e := decode(w, r, &body); e != nil {
		return e
	}
	id, e := resourceID(r)
	if e != nil {
		return e
	}
	ctx := r.Context()
	e = a.change(ctx, func(tx pgx.Tx) error {
		return a.endAttackerGroupActionTx(ctx, tx, i, id)
	})
	if e != nil {
		return e
	}
	respond(w, 200, map[string]any{"id": id, "status": "ended"})
	return nil
}

// endAttackerGroupActionTx ends the whole action at once; its addresses stop
// being enforced immediately.
func (a *App) endAttackerGroupActionTx(ctx context.Context, tx pgx.Tx, i identity, id int64) error {
	createdBy, _, expires, cancelledAt, e := loadAttackerGroupActionRowForUpdate(ctx, tx, id)
	if e != nil {
		return e
	}
	if e := a.agentOwnsRow(ctx, i, agentRowOwnership{ID: id, CreatedBy: createdBy, Message: "tighten-only keys may only end their own group actions", Hint: "end a group action this key created"}); e != nil {
		return e
	}
	if cancelledAt != nil || !time.Now().Before(expires) {
		return refusedAt(409, "group action is not active", refusalProblem{Code: codeConflict, Field: "id", Received: id, Hint: "only an active group action can be ended"})
	}
	if _, e = tx.Exec(ctx, "UPDATE attacker_group_actions SET cancelled_at=now(),cancelled_by=$2 WHERE id=$1", id, i.Username); e != nil {
		return e
	}
	view, loadErr := loadAttackerGroupActionViewTx(ctx, tx, id)
	if loadErr != nil {
		return loadErr
	}
	return audit(ctx, tx, i.Username, "attacker_group_action.ended", attackerGroupAuditResource(id, view, view.Reason, time.Now()))
}

// removeMemberInput names one address to take out of an active action.
type removeMemberInput struct {
	Address string `json:"address"`
}

// removeAttackerGroupMember serves
// POST /api/attacker-group-actions/{id}/members/remove.
func (a *App) removeAttackerGroupMember(w http.ResponseWriter, r *http.Request, i identity) error {
	var in removeMemberInput
	if e := decode(w, r, &in); e != nil {
		return e
	}
	address, e := normalizeAttackerGroupAddress(in.Address, 0)
	if e != nil {
		return e
	}
	id, e := resourceID(r)
	if e != nil {
		return e
	}
	ctx := r.Context()
	var view attackerGroupActionView
	e = a.change(ctx, func(tx pgx.Tx) error {
		if e := a.removeAttackerGroupMemberTx(ctx, tx, i, id, address); e != nil {
			return e
		}
		var err error
		view, err = loadAttackerGroupActionViewTx(ctx, tx, id)
		return err
	})
	if e != nil {
		return e
	}
	respond(w, 200, view)
	return nil
}

// removeAttackerGroupMemberTx takes one address out by setting its removal
// stamp; the row stays as history.
func (a *App) removeAttackerGroupMemberTx(ctx context.Context, tx pgx.Tx, i identity, id int64, address string) error {
	createdBy, _, expires, cancelledAt, e := loadAttackerGroupActionRowForUpdate(ctx, tx, id)
	if e != nil {
		return e
	}
	if e := a.agentOwnsRow(ctx, i, agentRowOwnership{ID: id, CreatedBy: createdBy, Message: "tighten-only keys may only change their own group actions", Hint: "take out an address of a group action this key created"}); e != nil {
		return e
	}
	if cancelledAt != nil || !time.Now().Before(expires) {
		return refusedAt(409, "group action is not active", refusalProblem{Code: codeConflict, Field: "id", Received: id, Hint: "only an active group action can be changed"})
	}
	tag, e := tx.Exec(ctx, "UPDATE attacker_group_action_members SET removed_at=now(),removed_by=$3 WHERE action_id=$1 AND address=$2 AND removed_at IS NULL", id, address, i.Username)
	if e != nil {
		return e
	}
	if tag.RowsAffected() == 0 {
		return refusedAt(404, "address is not part of this group action", refusalProblem{Code: codeNotFound, Field: "address", Received: address, Hint: "use an active address from the group action's list"})
	}
	view, loadErr := loadAttackerGroupActionViewTx(ctx, tx, id)
	if loadErr != nil {
		return loadErr
	}
	return audit(ctx, tx, i.Username, "attacker_group_action.member_removed", attackerGroupAuditResource(id, view, view.Reason, view.ExpiresAt))
}

// addMembersInput names addresses that joined the group later.
type addMembersInput struct {
	Addresses []string `json:"addresses"`
}

// addAttackerGroupMembers serves POST /api/attacker-group-actions/{id}/members.
func (a *App) addAttackerGroupMembers(w http.ResponseWriter, r *http.Request, i identity) error {
	var in addMembersInput
	if e := decode(w, r, &in); e != nil {
		return e
	}
	addresses, e := normalizeAttackerGroupAddresses(in.Addresses)
	if e != nil {
		return e
	}
	id, e := resourceID(r)
	if e != nil {
		return e
	}
	ctx := r.Context()
	var view attackerGroupActionView
	e = a.change(ctx, func(tx pgx.Tx) error {
		if e := a.addAttackerGroupMembersTx(ctx, tx, i, id, addresses); e != nil {
			return e
		}
		var err error
		view, err = loadAttackerGroupActionViewTx(ctx, tx, id)
		return err
	})
	if e != nil {
		return e
	}
	respond(w, 200, view)
	return nil
}

// addAttackerGroupMembersTx adds explicit addresses to an active action,
// keeping the 16-address cap, the exclusion check and the tighten-only caps.
func (a *App) addAttackerGroupMembersTx(ctx context.Context, tx pgx.Tx, i identity, id int64, addresses []string) error {
	createdBy, _, expires, cancelledAt, e := loadAttackerGroupActionRowForUpdate(ctx, tx, id)
	if e != nil {
		return e
	}
	if e := a.agentOwnsRow(ctx, i, agentRowOwnership{ID: id, CreatedBy: createdBy, Message: "tighten-only keys may only add addresses to their own group actions", Hint: "add addresses to a group action this key created"}); e != nil {
		return e
	}
	if cancelledAt != nil || !time.Now().Before(expires) {
		return refusedAt(409, "group action is not active", refusalProblem{Code: codeConflict, Field: "id", Received: id, Hint: "only an active group action can be changed"})
	}
	sites, active, e := loadAttackerGroupMemberState(ctx, tx, id)
	if e != nil {
		return e
	}
	fresh := freshAttackerGroupAddresses(addresses, active)
	if len(fresh) == 0 {
		return nil
	}
	if e := a.attackerGroupAddMemberChecks(ctx, tx, i, attackerGroupAddCheck{expires: expires, sites: sites, active: active, fresh: fresh}); e != nil {
		return e
	}
	if e := insertAttackerGroupMembers(ctx, tx, id, fresh); e != nil {
		return e
	}
	view, loadErr := loadAttackerGroupActionViewTx(ctx, tx, id)
	if loadErr != nil {
		return loadErr
	}
	return audit(ctx, tx, i.Username, "attacker_group_action.members_added", attackerGroupAuditResource(id, view, view.Reason, view.ExpiresAt))
}

// attackerGroupAddCheck carries what adding addresses to an active action
// must validate.
type attackerGroupAddCheck struct {
	expires time.Time
	sites   []int64
	active  map[string]bool
	fresh   []string
}

// attackerGroupAddMemberChecks validates the active cap, tighten caps and
// exclusions for addresses added to an active action.
func (a *App) attackerGroupAddMemberChecks(ctx context.Context, tx pgx.Tx, i identity, check attackerGroupAddCheck) error {
	if len(check.active)+len(check.fresh) > attackerGroupMaxAddresses {
		return refused(fmt.Sprintf("at most %d addresses may be active in one group action", attackerGroupMaxAddresses), refusalProblem{Code: codeTooMany, Field: "addresses", Received: len(check.active) + len(check.fresh), Limit: maxLimit(attackerGroupMaxAddresses, "addresses"), Hint: "take out an address first or add fewer at once"})
	}
	if e := a.attackerGroupAgentCaps(ctx, tx, i, int(time.Until(check.expires)/time.Second), len(check.fresh)); e != nil {
		return e
	}
	return attackerGroupCheckExclusions(ctx, tx, check.fresh, check.sites)
}

// freshAttackerGroupAddresses keeps the addresses not already active.
func freshAttackerGroupAddresses(addresses []string, active map[string]bool) []string {
	fresh := []string{}
	for _, address := range addresses {
		if !active[address] {
			fresh = append(fresh, address)
		}
	}
	return fresh
}

// insertAttackerGroupMembers adds fresh addresses and revives previously
// removed ones.
func insertAttackerGroupMembers(ctx context.Context, tx pgx.Tx, id int64, addresses []string) error {
	for _, address := range addresses {
		if _, e := tx.Exec(ctx, `INSERT INTO attacker_group_action_members(action_id,address) VALUES($1,$2)
			ON CONFLICT(action_id,address) DO UPDATE SET removed_at=NULL,removed_by=NULL`, id, address); e != nil {
			return e
		}
	}
	return nil
}

// loadAttackerGroupMemberState returns the action's sites and its active
// address set.
func loadAttackerGroupMemberState(ctx context.Context, tx pgx.Tx, id int64) ([]int64, map[string]bool, error) {
	rows, e := tx.Query(ctx, "SELECT site_id FROM attacker_group_action_sites WHERE action_id=$1 ORDER BY site_id", id)
	if e != nil {
		return nil, nil, e
	}
	sites := []int64{}
	for rows.Next() {
		var site int64
		if e = rows.Scan(&site); e != nil {
			rows.Close()
			return nil, nil, e
		}
		sites = append(sites, site)
	}
	e = rows.Err()
	rows.Close()
	if e != nil {
		return nil, nil, e
	}
	rows, e = tx.Query(ctx, "SELECT address FROM attacker_group_action_members WHERE action_id=$1 AND removed_at IS NULL", id)
	if e != nil {
		return nil, nil, e
	}
	defer rows.Close()
	active := map[string]bool{}
	for rows.Next() {
		var address string
		if e = rows.Scan(&address); e != nil {
			return nil, nil, e
		}
		active[address] = true
	}
	return sites, active, rows.Err()
}
