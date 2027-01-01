package app

import (
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	cloudflareBlocklistSyncTimeout = 45 * time.Second
	cloudflareSyncLockKey          = int64(0x43464C42)
)

type cloudflareListAPI interface {
	accountLists(ctx context.Context, token, accountID string) ([]cloudflareIPList, error)
	createIPList(ctx context.Context, token, accountID string, spec cloudflareListCreate) (string, error)
	deleteIPList(ctx context.Context, token, accountID, listID string) error
	listIPListItems(ctx context.Context, token, accountID, listID string) ([]cloudflareListItem, error)
	addIPListItems(ctx context.Context, token, accountID string, add cloudflareListAdd) error
	deleteIPListItems(ctx context.Context, token, accountID string, del cloudflareListDelete) error
}

type cloudflareRuleAPI interface {
	zoneCustomRules(ctx context.Context, token, zoneID string) (bool, string, []cloudflareZoneRule, error)
	createZoneRulesetRule(ctx context.Context, token, zoneID string, rule cloudflareRuleSpec) (string, string, error)
	createZoneCustomRule(ctx context.Context, token string, ref cloudflareZoneRuleRef, rule cloudflareRuleSpec) (string, error)
	updateZoneCustomRule(ctx context.Context, token string, ref cloudflareZoneRuleRef, rule cloudflareRuleSpec) error
	deleteZoneCustomRule(ctx context.Context, token string, ref cloudflareZoneRuleRef) error
}

type cloudflareSyncApp struct {
	SiteID    int64
	Name      string
	Hostnames []string
	ZoneID    string
	ZoneName  string
}

type cloudflareSyncState struct {
	Token         string
	AccountID     string
	ListID        string
	BlockGroupIDs []int64
	AllowGroupIDs []int64
	AllowlistOnly bool
	AutoBlockMode string
	Apps          []cloudflareSyncApp
}

type cloudflareRuleMode struct {
	AllowlistOnly bool
}

type cloudflareRuleSync struct {
	Client cloudflareRuleAPI
	State  cloudflareSyncState
	ZoneID string
	Rule   cloudflareRuleSpec
}

type cloudflareZoneTarget struct {
	ZoneName  string
	Hostnames []string
}

func cloudflareSyncError(e error) error {
	switch {
	case errors.Is(e, errCloudflareInvalidToken):
		return apiError{502, "Cloudflare rejected the API token; replace it before the blocklist can sync"}
	case errors.Is(e, errCloudflareDenied):
		return apiError{502, "Cloudflare refused the request; the token needs Zone WAF Edit and Account Filter Lists Edit"}
	default:
		return e
	}
}

func (a *App) readCloudflareSyncState(ctx context.Context) (cloudflareSyncState, error) {
	var state cloudflareSyncState
	var cipher []byte
	var keyID string
	e := a.db.QueryRow(ctx, "SELECT token_cipher,key_id,account_id,list_id,block_group_ids,allow_group_ids,allowlist_only,auto_block_mode FROM cloudflare_connections WHERE id").
		Scan(&cipher, &keyID, &state.AccountID, &state.ListID, &state.BlockGroupIDs, &state.AllowGroupIDs, &state.AllowlistOnly, &state.AutoBlockMode)
	if errors.Is(e, pgx.ErrNoRows) {
		return state, refusedAt(409, "connect Cloudflare first", refusalProblem{Code: codePrecondition, Field: "connection", Hint: "connect Cloudflare before syncing a blocklist"})
	}
	if e != nil {
		return state, e
	}
	key, e := a.cfg.keyFor(keyID)
	if e != nil {
		return state, apiError{500, "Cloudflare connection encryption key is unavailable"}
	}
	plain, e := open(key, keyID+cloudflareSealContext, cipher)
	if e != nil {
		return state, apiError{500, "Cloudflare connection token could not be decrypted"}
	}
	state.Token = string(plain)
	apps, e := a.readCloudflareSyncApps(ctx)
	if e != nil {
		return state, e
	}
	state.Apps = apps
	return state, nil
}

func (a *App) readCloudflareSyncApps(ctx context.Context) ([]cloudflareSyncApp, error) {
	rows, e := a.db.Query(ctx, "SELECT s.id,s.name,s.hostnames,ca.zone_id,ca.zone_name FROM cloudflare_applications ca JOIN sites s ON s.id=ca.site_id ORDER BY s.id")
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := []cloudflareSyncApp{}
	for rows.Next() {
		var app cloudflareSyncApp
		if e = rows.Scan(&app.SiteID, &app.Name, &app.Hostnames, &app.ZoneID, &app.ZoneName); e != nil {
			return nil, e
		}
		out = append(out, app)
	}
	return out, rows.Err()
}

func (a *App) lockCloudflareSync(ctx context.Context, conn *pgxpool.Conn) error {
	var locked bool
	if e := conn.QueryRow(ctx, "SELECT pg_try_advisory_lock($1)", cloudflareSyncLockKey).Scan(&locked); e != nil {
		return e
	}
	if !locked {
		return apiError{409, "another Cloudflare blocklist operation is already running; try again"}
	}
	return nil
}

func (a *App) unlockCloudflareSync(ctx context.Context, conn *pgxpool.Conn) {
	unlockCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
	defer cancel()
	if _, e := conn.Exec(unlockCtx, "SELECT pg_advisory_unlock($1)", cloudflareSyncLockKey); e != nil {
		slog.WarnContext(ctx, "Cloudflare blocklist sync lock release failed", "error", e)
	}
}

func cloudflareSyncFailureText(e error) string {
	text := strings.TrimSpace(e.Error())
	if len(text) > 500 {
		text = text[:500] + "…"
	}
	return text
}

func (a *App) recordCloudflareSyncFailure(ctx context.Context, actor string, syncErr error) {
	workCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	message := cloudflareSyncFailureText(syncErr)
	if _, e := a.db.Exec(workCtx, "UPDATE cloudflare_connections SET blocklist_error=$1 WHERE id", message); e != nil {
		slog.WarnContext(workCtx, "Cloudflare blocklist sync error could not be stored", "error", e)
	}
	if actor != "" {
		if _, e := a.db.Exec(workCtx, "INSERT INTO audit_events(actor,action,resource) VALUES($1,'cloudflare.blocklist.sync_failed','cloudflare')", actor); e != nil {
			slog.WarnContext(workCtx, "Cloudflare blocklist sync failure audit could not be stored", "error", e)
		}
	}
}

func (a *App) auditCloudflareSync(ctx context.Context, actor, action string) error {
	if actor == "" {
		return nil
	}
	workCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if _, e := a.db.Exec(workCtx, "INSERT INTO audit_events(actor,action,resource) VALUES($1,$2,'cloudflare')", actor, action); e != nil {
		return e
	}
	return nil
}

func rollbackCloudflareTx(ctx context.Context, tx pgx.Tx) {
	if e := tx.Rollback(ctx); e != nil && !errors.Is(e, pgx.ErrTxClosed) {
		slog.WarnContext(ctx, "Cloudflare transaction rollback failed", "error", e)
	}
}

// syncCloudflareBlocklist pushes Aegis's blocklist selection to Cloudflare and
// repairs drift in the resources Aegis created. Local enforcement never waits
// for this call.
func (a *App) syncCloudflareBlocklist(ctx context.Context, actor string) error {
	ctx, cancel := context.WithTimeout(ctx, cloudflareBlocklistSyncTimeout)
	defer cancel()
	conn, e := a.db.Acquire(ctx)
	if e != nil {
		return e
	}
	defer conn.Release()
	if e = a.lockCloudflareSync(ctx, conn); e != nil {
		return e
	}
	defer a.unlockCloudflareSync(ctx, conn)
	if e = a.runCloudflareBlocklistSync(ctx, actor); e != nil {
		a.recordCloudflareSyncFailure(ctx, actor, e)
		return e
	}
	return nil
}

func (a *App) runCloudflareBlocklistSync(ctx context.Context, actor string) error {
	state, e := a.readCloudflareSyncState(ctx)
	if e != nil {
		return e
	}
	desired, e := a.cloudflareSyncDesiredEntries(ctx, state)
	if e != nil {
		return e
	}
	if len(desired) == 0 {
		return a.clearCloudflareBlocklistResources(ctx, state, actor)
	}
	client := a.cloudflareClient()
	listID, e := a.ensureCloudflareList(ctx, client, state)
	if e != nil {
		return e
	}
	if listID != state.ListID {
		if _, e = a.db.Exec(ctx, "UPDATE cloudflare_connections SET list_id=$1 WHERE id", listID); e != nil {
			return e
		}
	}
	if e = a.syncCloudflareListEntries(ctx, client, state, listID, desired); e != nil {
		return e
	}
	if e = a.syncCloudflareZoneRules(ctx, client, state); e != nil {
		return e
	}
	if e = a.applyCloudflareMirror(ctx, listID, desired); e != nil {
		return e
	}
	return a.auditCloudflareSync(ctx, actor, "cloudflare.blocklist.synced")
}

func (a *App) cloudflareSyncDesiredEntries(ctx context.Context, state cloudflareSyncState) ([]string, error) {
	tx, e := a.db.Begin(ctx)
	if e != nil {
		return nil, e
	}
	defer rollbackCloudflareTx(ctx, tx)
	settings := cloudflareBlocklistSettings{BlockGroupIDs: state.BlockGroupIDs, AllowGroupIDs: state.AllowGroupIDs, AllowlistOnly: state.AllowlistOnly}
	static, e := cloudflareBlocklistDesiredEntries(ctx, tx, settings)
	if e != nil {
		return nil, e
	}
	if state.AutoBlockMode != cloudflareAutoModeOn || settings.AllowlistOnly {
		return static, nil
	}
	auto, e := cloudflareAutoSyncEntries(ctx, tx, settings)
	if e != nil {
		return nil, e
	}
	return cloudflareMergeDesiredEntries(static, auto), nil
}

// cloudflareAutoSyncEntries returns the active, sent automatic entries a
// Cloudflare list may carry, excluding any address the shared allowlist
// covers and keeping the longest-lived entries when the list is near its
// entry limit.
func cloudflareAutoSyncEntries(ctx context.Context, tx pgx.Tx, settings cloudflareBlocklistSettings) ([]string, error) {
	var allowed []netip.Prefix
	if len(settings.AllowGroupIDs) > 0 {
		catalog, e := loadAddressCatalog(ctx, tx)
		if e != nil {
			return nil, e
		}
		if allowed, e = cloudflareSelectionPrefixes(catalog, addressSelection{GroupIDs: settings.AllowGroupIDs}, "allow_group_ids"); e != nil {
			return nil, e
		}
	}
	rows, e := tx.Query(ctx, "SELECT address FROM cloudflare_auto_blocks WHERE connection_id AND sent AND expires_at>now() ORDER BY expires_at DESC,address")
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var address string
		if e = rows.Scan(&address); e != nil {
			return nil, e
		}
		addr, ok := cloudflareAutoParseAddress(address)
		if !ok || matchesCIDRs(allowed, addr) {
			continue
		}
		out = append(out, addr.String())
	}
	return out, rows.Err()
}

func cloudflareMergeDesiredEntries(static, auto []string) []string {
	seen := make(map[string]bool, len(static)+len(auto))
	out := make([]string, 0, len(static)+len(auto))
	for _, entry := range static {
		if !seen[entry] {
			seen[entry] = true
			out = append(out, entry)
		}
	}
	room := cloudflareMaxEntries - len(out)
	for _, entry := range auto {
		if room <= 0 {
			break
		}
		if seen[entry] {
			continue
		}
		seen[entry] = true
		out = append(out, entry)
		room--
	}
	sort.Strings(out)
	return out
}

func ownedCloudflareListID(lists []cloudflareIPList, storedID string) (string, bool) {
	for _, list := range lists {
		if storedID != "" && list.ID == storedID {
			return list.ID, true
		}
		if list.Kind == "ip" && list.Name == cloudflareListName && list.Description == cloudflareListDescription {
			return list.ID, true
		}
	}
	return "", false
}

func cloudflareListConflictError(list cloudflareIPList) error {
	name := list.Name
	if name == "" {
		name = list.ID
	}
	return refusedAt(409, "the Cloudflare account already has a filter list ("+cloudflareShortText(name)+"); the free plan allows one list and Aegis will not reuse or change a list it did not create", refusalProblem{Code: codeConflict, Field: "cloudflare", Hint: "delete that list at Cloudflare or use an account with a free list; Aegis creates and owns its own list"})
}

func (a *App) ensureCloudflareList(ctx context.Context, client cloudflareListAPI, state cloudflareSyncState) (string, error) {
	lists, e := client.accountLists(ctx, state.Token, state.AccountID)
	if e != nil {
		return "", cloudflareSyncError(e)
	}
	if id, ok := ownedCloudflareListID(lists, state.ListID); ok {
		return id, nil
	}
	if len(lists) > 0 {
		return "", cloudflareListConflictError(lists[0])
	}
	id, e := client.createIPList(ctx, state.Token, state.AccountID, cloudflareListCreate{Name: cloudflareListName, Description: cloudflareListDescription, Kind: "ip"})
	if e != nil {
		return "", cloudflareSyncError(e)
	}
	return id, nil
}

func cloudflareStringSet(values []string) map[string]bool {
	out := make(map[string]bool, len(values))
	for _, value := range values {
		out[value] = true
	}
	return out
}

func cloudflareListChanges(remote []cloudflareListItem, desired []string) ([]string, []string) {
	want := cloudflareStringSet(desired)
	seen := map[string]bool{}
	deletes := []string{}
	for _, item := range remote {
		if !want[item.IP] || seen[item.IP] {
			deletes = append(deletes, item.ID)
			continue
		}
		seen[item.IP] = true
	}
	adds := []string{}
	for _, entry := range desired {
		if !seen[entry] {
			adds = append(adds, entry)
		}
	}
	return adds, deletes
}

func (a *App) syncCloudflareListEntries(ctx context.Context, client cloudflareListAPI, state cloudflareSyncState, listID string, desired []string) error {
	remote, e := client.listIPListItems(ctx, state.Token, state.AccountID, listID)
	if e != nil {
		return cloudflareSyncError(e)
	}
	adds, deletes := cloudflareListChanges(remote, desired)
	if len(deletes) > 0 {
		if e = client.deleteIPListItems(ctx, state.Token, state.AccountID, cloudflareListDelete{ListID: listID, IDs: deletes}); e != nil {
			return cloudflareSyncError(e)
		}
	}
	if len(adds) > 0 {
		if e = client.addIPListItems(ctx, state.Token, state.AccountID, cloudflareListAdd{ListID: listID, Entries: adds}); e != nil {
			return cloudflareSyncError(e)
		}
	}
	return nil
}

func cloudflareHostInZone(host, zoneName string) bool {
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	zone := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(zoneName), "."))
	return zone == "" || host == zone || strings.HasSuffix(host, "."+zone)
}

func cloudflareZoneTargets(apps []cloudflareSyncApp) map[string]cloudflareZoneTarget {
	targets := map[string]cloudflareZoneTarget{}
	for _, app := range apps {
		if app.ZoneID == "" {
			continue
		}
		target := targets[app.ZoneID]
		target.ZoneName = app.ZoneName
		for _, host := range app.Hostnames {
			if !cloudflareHostInZone(host, app.ZoneName) {
				continue
			}
			found := false
			for _, existing := range target.Hostnames {
				if existing == host {
					found = true
					break
				}
			}
			if !found {
				target.Hostnames = append(target.Hostnames, host)
			}
		}
		sort.Strings(target.Hostnames)
		targets[app.ZoneID] = target
	}
	return targets
}

func cloudflareBlockExpression(hostnames []string, mode cloudflareRuleMode) string {
	quoted := make([]string, 0, len(hostnames))
	for _, host := range hostnames {
		quoted = append(quoted, strconv.Quote(host))
	}
	hosts := "http.host in {" + strings.Join(quoted, " ") + "}"
	if mode.AllowlistOnly {
		return "(not ip.src in $" + cloudflareListName + " and " + hosts + ")"
	}
	return "(ip.src in $" + cloudflareListName + " and " + hosts + ")"
}

func cloudflareBlockRuleSpec(hostnames []string, mode cloudflareRuleMode) cloudflareRuleSpec {
	return cloudflareRuleSpec{
		Ref:         cloudflareRuleRef,
		Description: cloudflareRuleDescription,
		Expression:  cloudflareBlockExpression(hostnames, mode),
		Action:      cloudflareRuleAction,
		Enabled:     true,
	}
}

func (a *App) readCloudflareZoneRuleRefs(ctx context.Context) (map[string]cloudflareZoneRuleRef, error) {
	rows, e := a.db.Query(ctx, "SELECT zone_id,ruleset_id,rule_id FROM cloudflare_zone_rules WHERE connection_id")
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := map[string]cloudflareZoneRuleRef{}
	for rows.Next() {
		var ref cloudflareZoneRuleRef
		if e = rows.Scan(&ref.ZoneID, &ref.RulesetID, &ref.RuleID); e != nil {
			return nil, e
		}
		out[ref.ZoneID] = ref
	}
	return out, rows.Err()
}

func (a *App) persistCloudflareZoneRule(ctx context.Context, ref cloudflareZoneRuleRef) error {
	_, e := a.db.Exec(ctx, "INSERT INTO cloudflare_zone_rules(connection_id,zone_id,ruleset_id,rule_id,updated_at) VALUES(true,$1,$2,$3,now()) ON CONFLICT(connection_id,zone_id) DO UPDATE SET ruleset_id=excluded.ruleset_id,rule_id=excluded.rule_id,updated_at=now()", ref.ZoneID, ref.RulesetID, ref.RuleID)
	return e
}

func (a *App) deleteCloudflareZoneRuleRow(ctx context.Context, zoneID string) error {
	_, e := a.db.Exec(ctx, "DELETE FROM cloudflare_zone_rules WHERE connection_id AND zone_id=$1", zoneID)
	return e
}

func cloudflareRuleIsOurs(rule cloudflareZoneRule, stored cloudflareZoneRuleRef) bool {
	marked := rule.Ref == cloudflareRuleRef && rule.Description == cloudflareRuleDescription
	return marked || (stored.RuleID != "" && rule.ID == stored.RuleID)
}

func findOwnedCloudflareRule(rules []cloudflareZoneRule, stored cloudflareZoneRuleRef) *cloudflareZoneRule {
	for i := range rules {
		if cloudflareRuleIsOurs(rules[i], stored) {
			return &rules[i]
		}
	}
	return nil
}

func cloudflareRuleMatches(rule *cloudflareZoneRule, spec cloudflareRuleSpec) bool {
	return rule.Ref == spec.Ref && rule.Description == spec.Description &&
		rule.Expression == spec.Expression && rule.Action == spec.Action && rule.Enabled == spec.Enabled
}

func (a *App) ensureCloudflareZoneRule(ctx context.Context, work cloudflareRuleSync) error {
	stored := cloudflareZoneRuleRef{ZoneID: work.ZoneID}
	e := a.db.QueryRow(ctx, "SELECT ruleset_id,rule_id FROM cloudflare_zone_rules WHERE connection_id AND zone_id=$1", work.ZoneID).Scan(&stored.RulesetID, &stored.RuleID)
	if e != nil && !errors.Is(e, pgx.ErrNoRows) {
		return e
	}
	exists, rulesetID, rules, e := work.Client.zoneCustomRules(ctx, work.State.Token, work.ZoneID)
	if e != nil {
		return cloudflareSyncError(e)
	}
	ours := findOwnedCloudflareRule(rules, stored)
	if ours != nil {
		return a.repairCloudflareZoneRule(ctx, work, cloudflareZoneRuleRef{ZoneID: work.ZoneID, RulesetID: rulesetID, RuleID: ours.ID}, ours)
	}
	if !exists || rulesetID == "" {
		rulesetID, ruleID, e := work.Client.createZoneRulesetRule(ctx, work.State.Token, work.ZoneID, work.Rule)
		if e != nil {
			return cloudflareSyncError(e)
		}
		return a.persistCloudflareZoneRule(ctx, cloudflareZoneRuleRef{ZoneID: work.ZoneID, RulesetID: rulesetID, RuleID: ruleID})
	}
	ruleID, e := work.Client.createZoneCustomRule(ctx, work.State.Token, cloudflareZoneRuleRef{ZoneID: work.ZoneID, RulesetID: rulesetID}, work.Rule)
	if e != nil {
		return cloudflareSyncError(e)
	}
	return a.persistCloudflareZoneRule(ctx, cloudflareZoneRuleRef{ZoneID: work.ZoneID, RulesetID: rulesetID, RuleID: ruleID})
}

func (a *App) repairCloudflareZoneRule(ctx context.Context, work cloudflareRuleSync, ref cloudflareZoneRuleRef, existing *cloudflareZoneRule) error {
	if !cloudflareRuleMatches(existing, work.Rule) {
		if e := work.Client.updateZoneCustomRule(ctx, work.State.Token, ref, work.Rule); e != nil {
			return cloudflareSyncError(e)
		}
	}
	return a.persistCloudflareZoneRule(ctx, ref)
}

func (a *App) syncCloudflareZoneRules(ctx context.Context, client cloudflareRuleAPI, state cloudflareSyncState) error {
	targets := cloudflareZoneTargets(state.Apps)
	zones := make([]string, 0, len(targets))
	for zoneID := range targets {
		zones = append(zones, zoneID)
	}
	sort.Strings(zones)
	for _, zoneID := range zones {
		target := targets[zoneID]
		if len(target.Hostnames) == 0 {
			continue
		}
		if len(target.Hostnames) > cloudflareMaxRuleHostnames {
			return refused("a Cloudflare block rule allows at most 128 hostnames per zone", refusalProblem{Code: codeTooMany, Field: "application_ids", Received: len(target.Hostnames), Limit: maxLimit(cloudflareMaxRuleHostnames, "hostnames"), Hint: "select applications with fewer hostnames in this zone"})
		}
		spec := cloudflareBlockRuleSpec(target.Hostnames, cloudflareRuleMode{AllowlistOnly: state.AllowlistOnly})
		work := cloudflareRuleSync{Client: client, State: state, ZoneID: zoneID, Rule: spec}
		if e := a.ensureCloudflareZoneRule(ctx, work); e != nil {
			return e
		}
	}
	return a.deleteStaleCloudflareZoneRules(ctx, client, state, targets)
}

func (a *App) deleteStaleCloudflareZoneRules(ctx context.Context, client cloudflareRuleAPI, state cloudflareSyncState, targets map[string]cloudflareZoneTarget) error {
	refs, e := a.readCloudflareZoneRuleRefs(ctx)
	if e != nil {
		return e
	}
	zones := make([]string, 0, len(refs))
	for zoneID := range refs {
		if _, active := targets[zoneID]; !active {
			zones = append(zones, zoneID)
		}
	}
	sort.Strings(zones)
	for _, zoneID := range zones {
		if e = client.deleteZoneCustomRule(ctx, state.Token, refs[zoneID]); e != nil {
			return cloudflareSyncError(e)
		}
		if e = a.deleteCloudflareZoneRuleRow(ctx, zoneID); e != nil {
			return e
		}
	}
	return nil
}

func (a *App) applyCloudflareMirror(ctx context.Context, listID string, entries []string) error {
	tx, e := a.db.Begin(ctx)
	if e != nil {
		return e
	}
	defer rollbackCloudflareTx(ctx, tx)
	if _, e = tx.Exec(ctx, "DELETE FROM cloudflare_blocklist_entries WHERE connection_id"); e != nil {
		return e
	}
	if len(entries) > 0 {
		if _, e = tx.Exec(ctx, "INSERT INTO cloudflare_blocklist_entries(connection_id,entry) SELECT true,unnest($1::text[]) ON CONFLICT DO NOTHING", entries); e != nil {
			return e
		}
	}
	if _, e = tx.Exec(ctx, "UPDATE cloudflare_connections SET list_id=$1,blocklist_synced_at=now(),blocklist_error='' WHERE id", listID); e != nil {
		return e
	}
	return tx.Commit(ctx)
}

func (a *App) clearCloudflareBlocklistResources(ctx context.Context, state cloudflareSyncState, actor string) error {
	client := a.cloudflareClient()
	refs, e := a.readCloudflareZoneRuleRefs(ctx)
	if e != nil {
		return e
	}
	zoneIDs := make([]string, 0, len(refs))
	for zoneID := range refs {
		zoneIDs = append(zoneIDs, zoneID)
	}
	sort.Strings(zoneIDs)
	for _, zoneID := range zoneIDs {
		if e = client.deleteZoneCustomRule(ctx, state.Token, refs[zoneID]); e != nil {
			return cloudflareSyncError(e)
		}
		if e = a.deleteCloudflareZoneRuleRow(ctx, zoneID); e != nil {
			return e
		}
	}
	if state.ListID != "" {
		if e = client.deleteIPList(ctx, state.Token, state.AccountID, state.ListID); e != nil {
			return cloudflareSyncError(e)
		}
	}
	if e = a.applyCloudflareMirror(ctx, "", nil); e != nil {
		return e
	}
	return a.auditCloudflareSync(ctx, actor, "cloudflare.blocklist.synced")
}

func (a *App) syncCloudflareBlocklistIfConfigured(ctx context.Context, actor string) error {
	var blocks, allows []int64
	var allowlistOnly bool
	var autoMode, listID string
	e := a.db.QueryRow(ctx, "SELECT block_group_ids,allow_group_ids,allowlist_only,auto_block_mode,list_id FROM cloudflare_connections WHERE id").Scan(&blocks, &allows, &allowlistOnly, &autoMode, &listID)
	if errors.Is(e, pgx.ErrNoRows) {
		return nil
	}
	if e != nil {
		return e
	}
	if len(blocks) == 0 && !allowlistOnly && autoMode != cloudflareAutoModeOn && listID == "" {
		return nil
	}
	return a.syncCloudflareBlocklist(ctx, actor)
}

// cleanupCloudflareConnection removes every list and rule Aegis created for
// this connection, matching only rows Aegis stored or resources carrying the
// Aegis marker. It never touches the owner's own lists and rules.
func cloudflareCleanupZones(refs map[string]cloudflareZoneRuleRef, apps []cloudflareSyncApp) []string {
	zoneSet := map[string]bool{}
	for zoneID := range refs {
		zoneSet[zoneID] = true
	}
	for _, app := range apps {
		if app.ZoneID != "" {
			zoneSet[app.ZoneID] = true
		}
	}
	zones := make([]string, 0, len(zoneSet))
	for zoneID := range zoneSet {
		zones = append(zones, zoneID)
	}
	sort.Strings(zones)
	return zones
}

func (a *App) cleanupCloudflareConnection(ctx context.Context, state cloudflareSyncState, actor string) error {
	refs, e := a.readCloudflareZoneRuleRefs(ctx)
	if e != nil {
		return e
	}
	switches, e := a.readCloudflareUnderAttackAllRows(ctx)
	if e != nil {
		return e
	}
	if state.ListID == "" && len(refs) == 0 && len(switches) == 0 {
		return nil
	}
	client := a.cloudflareClient()
	if e = a.restoreCloudflareUnderAttackForDisconnect(ctx, client, state.Token, actor, switches); e != nil {
		return e
	}
	for _, zoneID := range cloudflareCleanupZones(refs, state.Apps) {
		if e = a.deleteCloudflareZoneRulesIn(ctx, client, state.Token, zoneID, refs[zoneID]); e != nil {
			return e
		}
	}
	return a.deleteOwnedCloudflareLists(ctx, client, state)
}

func (a *App) deleteOwnedCloudflareLists(ctx context.Context, client cloudflareListAPI, state cloudflareSyncState) error {
	lists, e := client.accountLists(ctx, state.Token, state.AccountID)
	if e != nil {
		return cloudflareSyncError(e)
	}
	for _, list := range lists {
		ours := list.ID == state.ListID || (list.Kind == "ip" && list.Name == cloudflareListName && list.Description == cloudflareListDescription)
		if !ours {
			continue
		}
		if e = client.deleteIPList(ctx, state.Token, state.AccountID, list.ID); e != nil {
			return cloudflareSyncError(e)
		}
	}
	return nil
}

func (a *App) deleteCloudflareZoneRulesIn(ctx context.Context, client cloudflareRuleAPI, token, zoneID string, stored cloudflareZoneRuleRef) error {
	exists, rulesetID, rules, e := client.zoneCustomRules(ctx, token, zoneID)
	if e != nil {
		return cloudflareSyncError(e)
	}
	if exists {
		for _, rule := range rules {
			if !cloudflareRuleIsOurs(rule, stored) {
				continue
			}
			ref := cloudflareZoneRuleRef{ZoneID: zoneID, RulesetID: rulesetID, RuleID: rule.ID}
			if e = client.deleteZoneCustomRule(ctx, token, ref); e != nil {
				return cloudflareSyncError(e)
			}
		}
	}
	return a.deleteCloudflareZoneRuleRow(ctx, zoneID)
}

// CloudflareSyncWorker periodically repairs the Cloudflare copy while Aegis
// remains the source of truth.
func (a *App) CloudflareSyncWorker(ctx context.Context) {
	if !a.waitInitialized(ctx) {
		return
	}
	ticker := time.NewTicker(5 * time.Minute)
	defer ticker.Stop()
	for ctx.Err() == nil {
		work, cancel := context.WithTimeout(ctx, cloudflareBlocklistSyncTimeout)
		if e := a.syncCloudflareBlocklistIfConfigured(work, ""); e != nil && ctx.Err() == nil {
			slog.WarnContext(ctx, "Cloudflare blocklist sync unavailable; Aegis keeps blocking locally", "error", e)
		}
		cancel()
		select {
		case <-ctx.Done():
			return
		case <-a.cloudflareSyncKick:
		case <-ticker.C:
		}
	}
}

var (
	_ cloudflareListAPI = (*cloudflareAPIClient)(nil)
	_ cloudflareRuleAPI = (*cloudflareAPIClient)(nil)
)

// disconnectCloudflareResources removes the Cloudflare resources and Under
// Attack switches of the connection. The caller holds the Under Attack
// operation lock across this cleanup and the connection row delete that
// follows, so no switch operation can start in between; enable, cancel and the
// worker never take the sync lock taken here, so the lock order cannot cycle.
func (a *App) disconnectCloudflareResources(ctx context.Context, actor string) error {
	workCtx, cancel := context.WithTimeout(ctx, cloudflareBlocklistSyncTimeout)
	defer cancel()
	conn, e := a.db.Acquire(workCtx)
	if e != nil {
		return e
	}
	defer conn.Release()
	if e = a.lockCloudflareSync(workCtx, conn); e != nil {
		return e
	}
	defer a.unlockCloudflareSync(workCtx, conn)
	refs, e := a.readCloudflareZoneRuleRefs(workCtx)
	if e != nil {
		return e
	}
	var listID string
	var switches bool
	if e = a.db.QueryRow(workCtx, "SELECT list_id,EXISTS(SELECT 1 FROM cloudflare_under_attack WHERE connection_id) FROM cloudflare_connections WHERE id").Scan(&listID, &switches); e != nil {
		return e
	}
	if listID == "" && len(refs) == 0 && !switches {
		return nil
	}
	state, e := a.readCloudflareSyncState(workCtx)
	if e != nil {
		return e
	}
	return a.cleanupCloudflareConnection(workCtx, state, actor)
}
