package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"sort"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
)

// simulationDependencyDocument is the configuration a simulation receipt
// depends on (#609). It is a canonical copy of the stored configuration rows
// the simulated result was derived from, never the global configuration
// version: an unreferenced address object or another application's change
// does not appear here and therefore leaves a receipt valid.
//
// For every application the simulation evaluated or the candidate changes it
// records the application row and headers, protection, capture settings,
// application access, field declarations, API contract and its enforcement
// settings, and the policies
// assigned to it with their specs and assignments. It also records the rule
// library rows, feed entries and resolved address objects and groups those
// applications resolve, plus the shared catalogue, detection pack, signature
// set and identity provider inputs a candidate can resolve. Global inputs
// are the enabled-site routing table, geolocation database and rate-state
// settings. Anything outside this set is refused by default: a receipt whose
// stored dependency cannot be proved unchanged is stale.
type simulationDependencyDocument struct {
	Geo          string                   `json:"geo"`
	RateState    json.RawMessage          `json:"rate_state,omitempty"`
	SiteHosts    map[string]int64         `json:"site_hosts"`
	Global       string                   `json:"global"`
	Applications []simulationSiteDocument `json:"applications"`
	SiteRules    []simulationRuleRow      `json:"site_rules"`
	Feeds        []simulationFeedRow      `json:"feeds"`
	FeedItems    []simulationFeedItemRow  `json:"feed_items"`
	Objects      map[string]string        `json:"objects"`
	Groups       map[string][]int64       `json:"groups"`
}

// simulationSiteDocument is one application's share of the dependency.
type simulationSiteDocument struct {
	SiteID          int64                         `json:"site_id"`
	Site            *simulationSiteRow            `json:"site,omitempty"`
	Headers         json.RawMessage               `json:"headers,omitempty"`
	Protection      json.RawMessage               `json:"protection,omitempty"`
	Traffic         json.RawMessage               `json:"traffic,omitempty"`
	Access          json.RawMessage               `json:"access,omitempty"`
	Declarations    json.RawMessage               `json:"declarations,omitempty"`
	Contract        json.RawMessage               `json:"contract,omitempty"`
	Policies        []simulationSitePolicy        `json:"policies"`
	EmergencyRules  []simulationEmergencyRuleRow  `json:"emergency_rules,omitempty"`
	TemporaryBlocks []simulationTemporaryBlockRow `json:"temporary_blocks"`
	GroupActions    []simulationAttackerGroupRow  `json:"group_actions,omitempty"`

	ContractEnforcement json.RawMessage `json:"contract_enforcement,omitempty"`
}

type simulationSiteRow struct {
	ID                int64           `json:"id"`
	Name              string          `json:"name"`
	Hostnames         []string        `json:"hostnames"`
	Technologies      []string        `json:"technologies"`
	Upstream          string          `json:"upstream"`
	CertificateID     *int64          `json:"certificate_id"`
	RedirectHTTPS     bool            `json:"redirect_https"`
	PreserveHost      bool            `json:"preserve_host"`
	Enabled           bool            `json:"enabled"`
	TrafficProfile    string          `json:"traffic_profile"`
	StreamWindowBytes int             `json:"stream_window_bytes"`
	BlockTitle        string          `json:"block_title"`
	BlockContact      string          `json:"block_contact"`
	BlockReference    string          `json:"block_reference"`
	UpstreamTLS       json.RawMessage `json:"upstream_tls"`
	RecoveryPending   bool            `json:"recovery_pending"`
}

type simulationSitePolicy struct {
	PolicyID     int64                      `json:"policy_id"`
	Spec         json.RawMessage            `json:"spec"`
	Applications []simulationSiteAssignment `json:"applications"`
}

type simulationSiteAssignment struct {
	SourceCIDRs []string `json:"source_cidrs"`
	Priority    int      `json:"priority"`
}

type simulationAssignmentRow struct {
	PolicyID    int64    `json:"policy_id"`
	SiteID      int64    `json:"site_id"`
	SourceCIDRs []string `json:"source_cidrs"`
	Priority    int      `json:"priority"`
}

// simulationRuleRow is one stored rule-library row, enabled or draft, so a
// candidate that activates or references it depends on its current content.
type simulationRuleRow struct {
	ID       int64           `json:"id"`
	SiteID   int64           `json:"site_id"`
	Spec     json.RawMessage `json:"spec"`
	Enabled  bool            `json:"enabled"`
	Expires  *time.Time      `json:"expires_at,omitempty"`
	Revision int64           `json:"revision"`
}

// simulationEmergencyRuleRow is one emergency-rule overlay attachment on an
// application, so a candidate that adds or extends one marks the application
// as changed and a receipt depends on the attachment state it evaluated.
type simulationEmergencyRuleRow struct {
	ID          int64      `json:"id"`
	SiteID      int64      `json:"site_id"`
	RuleID      int64      `json:"rule_id"`
	Reason      string     `json:"reason"`
	Permanent   bool       `json:"permanent"`
	ExpiresAt   *time.Time `json:"expires_at,omitempty"`
	CancelledAt *time.Time `json:"cancelled_at,omitempty"`
}

// simulationTemporaryBlockRow is one active temporary-block overlay on an
// application, so a candidate that adds a block marks each target application
// as changed and a receipt depends on the active blocks it evaluated.
type simulationTemporaryBlockRow struct {
	ID          int64     `json:"id"`
	SiteID      int64     `json:"site_id"`
	SourceCIDRs []string  `json:"source_cidrs"`
	PathPrefix  string    `json:"path_prefix"`
	Reason      string    `json:"reason"`
	CreatedBy   string    `json:"created_by"`
	ExpiresAt   time.Time `json:"expires_at"`
}

// simulationAttackerGroupRow is one active attacker-view group action, so a
// candidate that adds one marks each target application as changed and a
// receipt depends on the action it evaluated.
type simulationAttackerGroupRow struct {
	ID        int64     `json:"id"`
	Action    string    `json:"action"`
	Reason    string    `json:"reason"`
	CreatedBy string    `json:"created_by"`
	ExpiresAt time.Time `json:"expires_at"`
	Sites     []int64   `json:"sites"`
	Addresses []string  `json:"addresses"`
}

type simulationFeedRow struct {
	ID               int    `json:"id"`
	SiteID           *int64 `json:"site_id,omitempty"`
	URL              string `json:"url"`
	ManifestRevision int    `json:"manifest_revision"`
	ManifestDigest   string `json:"manifest_digest"`
}

type simulationFeedItemRow struct {
	FeedID       int             `json:"feed_id"`
	EntryID      string          `json:"entry_id"`
	Spec         json.RawMessage `json:"spec"`
	Available    bool            `json:"available"`
	ImportedSpec json.RawMessage `json:"imported_spec,omitempty"`
	RuleID       *int64          `json:"rule_id,omitempty"`
}

type simulationCatalogRow struct {
	ID        int64           `json:"id"`
	FeedID    int             `json:"feed_id"`
	EntryID   string          `json:"entry_id"`
	Revision  int             `json:"revision"`
	Digest    string          `json:"digest"`
	Spec      json.RawMessage `json:"spec"`
	Metadata  json.RawMessage `json:"metadata"`
	Available bool            `json:"available"`
}

type simulationBuiltInFeedRow struct {
	Key    string `json:"key"`
	FeedID int    `json:"feed_id"`
}

type simulationPackRow struct {
	FeedID   int             `json:"feed_id"`
	Revision int             `json:"revision"`
	Digest   string          `json:"digest"`
	Files    json.RawMessage `json:"files"`
}

type simulationSetRow struct {
	ID        string          `json:"id"`
	Name      string          `json:"name"`
	Version   string          `json:"version"`
	Digest    string          `json:"digest"`
	RuleCount int             `json:"rule_count"`
	Curation  json.RawMessage `json:"curation,omitempty"`
}

type simulationProviderRow struct {
	ID       int64  `json:"id"`
	Type     string `json:"type"`
	Enabled  string `json:"enabled"`
	Revision int64  `json:"revision"`
}

type simulationGlobalInputs struct {
	Catalog        []simulationCatalogRow     `json:"rule_catalog"`
	BuiltInFeeds   []simulationBuiltInFeedRow `json:"built_in_rule_feeds"`
	DetectionPacks []simulationPackRow        `json:"detection_packs"`
	SignatureSets  []simulationSetRow         `json:"signature_sets"`
	Providers      []simulationProviderRow    `json:"identity_providers"`
}

// simulationReceiptDependency is the stored pointer list a receipt uses to
// recompute its dependency digest: the applications it covered and the
// library rules, address objects and groups their configuration resolves.
type simulationReceiptDependency struct {
	Sites   []int64 `json:"sites"`
	Rules   []int64 `json:"rules,omitempty"`
	Objects []int64 `json:"objects,omitempty"`
	Groups  []int64 `json:"groups,omitempty"`
}

// simulationConfigState is one read of the stored configuration rows that
// feed the dependency document.
type simulationConfigState struct {
	Global          string
	Geo             string
	RateState       json.RawMessage
	Rules           []simulationRuleRow
	EmergencyRules  []simulationEmergencyRuleRow
	TemporaryBlocks []simulationTemporaryBlockRow
	GroupActions    []simulationAttackerGroupRow
	Feeds           []simulationFeedRow
	FeedItems       []simulationFeedItemRow
	Objects         map[int64]string
	Groups          map[int64][]int64
	Sites           map[int64]simulationSiteRow
	Headers         map[int64]json.RawMessage
	Protection      map[int64]json.RawMessage
	Traffic         map[int64]json.RawMessage
	Access          map[int64]json.RawMessage
	Declarations    map[int64]json.RawMessage
	Contracts       map[int64]json.RawMessage
	Policies        map[int64]json.RawMessage
	Assignments     []simulationAssignmentRow

	ContractEnforcement map[int64]json.RawMessage
}

// loadEnabledSiteHosts reads the enabled applications and the hostname to
// application map the simulator uses to resolve test payload hosts. Rows are
// ordered so a duplicate hostname (rejected by configuration validation)
// would still resolve identically on every call.
func loadEnabledSiteHosts(ctx context.Context, tx pgx.Tx) (map[int64]bool, map[string]int64, error) {
	sites := map[int64]bool{}
	hosts := map[string]int64{}
	rows, e := tx.Query(ctx, "SELECT id,hostnames FROM sites WHERE enabled ORDER BY id")
	if e != nil {
		return sites, hosts, e
	}
	for rows.Next() {
		var id int64
		var hostnames []string
		if e = rows.Scan(&id, &hostnames); e != nil {
			rows.Close()
			return sites, hosts, e
		}
		sites[id] = true
		for _, host := range hostnames {
			hosts[host] = id
		}
	}
	e = rows.Err()
	rows.Close()
	return sites, hosts, e
}

// loadSimulationConfigState reads the configuration rows a receipt's
// dependency covers. It reads stored rows directly and never compiles them,
// so a stored configuration the refresh path currently rejects (an aged
// scoped exclusion, for example) still produces a comparable dependency.
func loadSimulationConfigState(ctx context.Context, tx pgx.Tx) (simulationConfigState, error) {
	state := simulationConfigState{Objects: map[int64]string{}, Groups: map[int64][]int64{}, Sites: map[int64]simulationSiteRow{}, Headers: map[int64]json.RawMessage{}, Protection: map[int64]json.RawMessage{}, Traffic: map[int64]json.RawMessage{}, Access: map[int64]json.RawMessage{}, Declarations: map[int64]json.RawMessage{}, Contracts: map[int64]json.RawMessage{}, ContractEnforcement: map[int64]json.RawMessage{}, Policies: map[int64]json.RawMessage{}}
	loaders := []func(context.Context, pgx.Tx, *simulationConfigState) error{
		loadSimulationGlobal,
		loadSimulationGeo,
		loadSimulationRateState,
		loadSimulationRuleRows,
		loadSimulationEmergencyRuleRows,
		loadSimulationTemporaryBlockRows,
		loadSimulationAttackerGroupRows,
		loadSimulationFeedRows,
		loadSimulationFeedItemRows,
		loadSimulationAddressCatalog,
		loadSimulationSiteRows,
		loadSimulationSiteSettings,
		loadSimulationPolicies,
	}
	for _, load := range loaders {
		if e := load(ctx, tx, &state); e != nil {
			return state, e
		}
	}
	return state, nil
}

func loadSimulationGlobal(ctx context.Context, tx pgx.Tx, state *simulationConfigState) error {
	global := simulationGlobalInputs{}
	var e error
	if global.Catalog, e = loadSimulationCatalogRows(ctx, tx); e != nil {
		return e
	}
	if global.BuiltInFeeds, e = loadSimulationBuiltInFeedRows(ctx, tx); e != nil {
		return e
	}
	if global.DetectionPacks, e = loadSimulationPackRows(ctx, tx); e != nil {
		return e
	}
	if global.SignatureSets, e = loadSimulationSetRows(ctx, tx); e != nil {
		return e
	}
	if global.Providers, e = loadSimulationProviderRows(ctx, tx); e != nil {
		return e
	}
	raw, e := json.Marshal(global)
	if e != nil {
		return e
	}
	state.Global = hash(string(raw))
	return nil
}

func loadSimulationGeo(ctx context.Context, tx pgx.Tx, state *simulationConfigState) error {
	var data []byte
	e := tx.QueryRow(ctx, "SELECT data FROM geo_database WHERE id").Scan(&data)
	if errors.Is(e, pgx.ErrNoRows) {
		return nil
	}
	if e != nil {
		return e
	}
	state.Geo = hash(string(data))
	return nil
}

func loadSimulationRateState(ctx context.Context, tx pgx.Tx, state *simulationConfigState) error {
	var raw []byte
	e := tx.QueryRow(ctx, "SELECT jsonb_build_object('settings',settings,'namespace',namespace) FROM rate_state WHERE id").Scan(&raw)
	if errors.Is(e, pgx.ErrNoRows) {
		return nil
	}
	if e != nil {
		return e
	}
	state.RateState = raw
	return nil
}

func loadSimulationCatalogRows(ctx context.Context, tx pgx.Tx) ([]simulationCatalogRow, error) {
	rows, e := tx.Query(ctx, "SELECT id,feed_id,entry_id,revision,digest,spec,metadata,available FROM rule_catalog ORDER BY id")
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := []simulationCatalogRow{}
	for rows.Next() {
		var row simulationCatalogRow
		if e = rows.Scan(&row.ID, &row.FeedID, &row.EntryID, &row.Revision, &row.Digest, &row.Spec, &row.Metadata, &row.Available); e != nil {
			return nil, e
		}
		out = append(out, row)
	}
	return out, rows.Err()
}

func loadSimulationBuiltInFeedRows(ctx context.Context, tx pgx.Tx) ([]simulationBuiltInFeedRow, error) {
	rows, e := tx.Query(ctx, "SELECT key,coalesce(feed_id,0) FROM built_in_rule_feeds ORDER BY key")
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := []simulationBuiltInFeedRow{}
	for rows.Next() {
		var row simulationBuiltInFeedRow
		if e = rows.Scan(&row.Key, &row.FeedID); e != nil {
			return nil, e
		}
		out = append(out, row)
	}
	return out, rows.Err()
}

func loadSimulationPackRows(ctx context.Context, tx pgx.Tx) ([]simulationPackRow, error) {
	rows, e := tx.Query(ctx, "SELECT feed_id,revision,digest,files FROM detection_packs ORDER BY feed_id")
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := []simulationPackRow{}
	for rows.Next() {
		var row simulationPackRow
		if e = rows.Scan(&row.FeedID, &row.Revision, &row.Digest, &row.Files); e != nil {
			return nil, e
		}
		out = append(out, row)
	}
	return out, rows.Err()
}

func loadSimulationSetRows(ctx context.Context, tx pgx.Tx) ([]simulationSetRow, error) {
	rows, e := tx.Query(ctx, "SELECT id,name,version,digest,rule_count,curation FROM signature_sets ORDER BY id")
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := []simulationSetRow{}
	for rows.Next() {
		var row simulationSetRow
		if e = rows.Scan(&row.ID, &row.Name, &row.Version, &row.Digest, &row.RuleCount, &row.Curation); e != nil {
			return nil, e
		}
		out = append(out, row)
	}
	return out, rows.Err()
}

func loadSimulationProviderRows(ctx context.Context, tx pgx.Tx) ([]simulationProviderRow, error) {
	rows, e := tx.Query(ctx, "SELECT id,coalesce(settings->>'type',''),coalesce(settings->>'enabled','false'),revision FROM identity_providers ORDER BY id")
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := []simulationProviderRow{}
	for rows.Next() {
		var row simulationProviderRow
		if e = rows.Scan(&row.ID, &row.Type, &row.Enabled, &row.Revision); e != nil {
			return nil, e
		}
		out = append(out, row)
	}
	return out, rows.Err()
}

func loadSimulationRuleRows(ctx context.Context, tx pgx.Tx, state *simulationConfigState) error {
	rows, e := tx.Query(ctx, "SELECT id,site_id,spec,enabled,expires_at,revision FROM rules ORDER BY id")
	if e != nil {
		return e
	}
	defer rows.Close()
	state.Rules = []simulationRuleRow{}
	for rows.Next() {
		var row simulationRuleRow
		if e = rows.Scan(&row.ID, &row.SiteID, &row.Spec, &row.Enabled, &row.Expires, &row.Revision); e != nil {
			return e
		}
		state.Rules = append(state.Rules, row)
	}
	return rows.Err()
}

func loadSimulationEmergencyRuleRows(ctx context.Context, tx pgx.Tx, state *simulationConfigState) error {
	rows, e := tx.Query(ctx, "SELECT id,site_id,rule_id,reason,permanent,expires_at,cancelled_at FROM emergency_rules ORDER BY id")
	if e != nil {
		return e
	}
	defer rows.Close()
	state.EmergencyRules = []simulationEmergencyRuleRow{}
	for rows.Next() {
		var row simulationEmergencyRuleRow
		if e = rows.Scan(&row.ID, &row.SiteID, &row.RuleID, &row.Reason, &row.Permanent, &row.ExpiresAt, &row.CancelledAt); e != nil {
			return e
		}
		state.EmergencyRules = append(state.EmergencyRules, row)
	}
	return rows.Err()
}

func loadSimulationTemporaryBlockRows(ctx context.Context, tx pgx.Tx, state *simulationConfigState) error {
	rows, e := tx.Query(ctx, "SELECT id,site_id,source_cidrs,path_prefix,reason,created_by,expires_at FROM temporary_blocks WHERE cancelled_at IS NULL AND expires_at>now() ORDER BY id")
	if e != nil {
		return e
	}
	defer rows.Close()
	state.TemporaryBlocks = []simulationTemporaryBlockRow{}
	for rows.Next() {
		var row simulationTemporaryBlockRow
		if e = rows.Scan(&row.ID, &row.SiteID, &row.SourceCIDRs, &row.PathPrefix, &row.Reason, &row.CreatedBy, &row.ExpiresAt); e != nil {
			return e
		}
		if row.SourceCIDRs == nil {
			row.SourceCIDRs = []string{}
		}
		state.TemporaryBlocks = append(state.TemporaryBlocks, row)
	}
	return rows.Err()
}

// loadSimulationAttackerGroupRows reads the active attacker-view group
// actions with their sites and active addresses.
func loadSimulationAttackerGroupRows(ctx context.Context, tx pgx.Tx, state *simulationConfigState) error {
	rows, e := tx.Query(ctx, `SELECT a.id,a.action,a.reason,a.created_by,a.expires_at,
		COALESCE((SELECT array_agg(site_id ORDER BY site_id) FROM attacker_group_action_sites s WHERE s.action_id=a.id), '{}'::bigint[]),
		COALESCE((SELECT array_agg(address ORDER BY address) FROM attacker_group_action_members m WHERE m.action_id=a.id AND m.removed_at IS NULL), '{}'::text[])
		FROM attacker_group_actions a WHERE a.cancelled_at IS NULL AND a.expires_at>now() ORDER BY a.id`)
	if e != nil {
		return e
	}
	defer rows.Close()
	state.GroupActions = []simulationAttackerGroupRow{}
	for rows.Next() {
		var row simulationAttackerGroupRow
		if e = rows.Scan(&row.ID, &row.Action, &row.Reason, &row.CreatedBy, &row.ExpiresAt, &row.Sites, &row.Addresses); e != nil {
			return e
		}
		if row.Sites == nil {
			row.Sites = []int64{}
		}
		if row.Addresses == nil {
			row.Addresses = []string{}
		}
		state.GroupActions = append(state.GroupActions, row)
	}
	return rows.Err()
}

func loadSimulationFeedRows(ctx context.Context, tx pgx.Tx, state *simulationConfigState) error {
	rows, e := tx.Query(ctx, "SELECT id,site_id,url,manifest_revision,manifest_digest FROM rule_feeds ORDER BY id")
	if e != nil {
		return e
	}
	defer rows.Close()
	state.Feeds = []simulationFeedRow{}
	for rows.Next() {
		var row simulationFeedRow
		if e = rows.Scan(&row.ID, &row.SiteID, &row.URL, &row.ManifestRevision, &row.ManifestDigest); e != nil {
			return e
		}
		state.Feeds = append(state.Feeds, row)
	}
	return rows.Err()
}

func loadSimulationFeedItemRows(ctx context.Context, tx pgx.Tx, state *simulationConfigState) error {
	rows, e := tx.Query(ctx, "SELECT feed_id,entry_id,spec,available,imported_spec,rule_id FROM rule_feed_items ORDER BY feed_id,entry_id")
	if e != nil {
		return e
	}
	defer rows.Close()
	state.FeedItems = []simulationFeedItemRow{}
	for rows.Next() {
		var row simulationFeedItemRow
		if e = rows.Scan(&row.FeedID, &row.EntryID, &row.Spec, &row.Available, &row.ImportedSpec, &row.RuleID); e != nil {
			return e
		}
		state.FeedItems = append(state.FeedItems, row)
	}
	return rows.Err()
}

func loadSimulationAddressCatalog(ctx context.Context, tx pgx.Tx, state *simulationConfigState) error {
	rows, e := tx.Query(ctx, "SELECT id,value FROM address_objects ORDER BY id")
	if e != nil {
		return e
	}
	for rows.Next() {
		var id int64
		var value string
		if e = rows.Scan(&id, &value); e != nil {
			rows.Close()
			return e
		}
		state.Objects[id] = value
	}
	e = rows.Err()
	rows.Close()
	if e != nil {
		return e
	}
	rows, e = tx.Query(ctx, "SELECT id,object_ids FROM address_groups ORDER BY id")
	if e != nil {
		return e
	}
	for rows.Next() {
		var id int64
		var members []int64
		if e = rows.Scan(&id, &members); e != nil {
			rows.Close()
			return e
		}
		state.Groups[id] = members
	}
	e = rows.Err()
	rows.Close()
	return e
}

func loadSimulationSiteRows(ctx context.Context, tx pgx.Tx, state *simulationConfigState) error {
	rows, e := tx.Query(ctx, "SELECT id,name,hostnames,technologies,upstream,certificate_id,redirect_https,preserve_host,enabled,traffic_profile,stream_window_bytes,block_title,block_contact,block_reference,upstream_tls,recovery_pending FROM sites ORDER BY id")
	if e != nil {
		return e
	}
	defer rows.Close()
	for rows.Next() {
		var row simulationSiteRow
		if e = rows.Scan(&row.ID, &row.Name, &row.Hostnames, &row.Technologies, &row.Upstream, &row.CertificateID, &row.RedirectHTTPS, &row.PreserveHost, &row.Enabled, &row.TrafficProfile, &row.StreamWindowBytes, &row.BlockTitle, &row.BlockContact, &row.BlockReference, &row.UpstreamTLS, &row.RecoveryPending); e != nil {
			return e
		}
		state.Sites[row.ID] = row
	}
	return rows.Err()
}

func loadSimulationSiteSettings(ctx context.Context, tx pgx.Tx, state *simulationConfigState) error {
	queries := []struct {
		query string
		dst   *map[int64]json.RawMessage
	}{
		{"SELECT site_id,settings FROM proxy_headers ORDER BY site_id", &state.Headers},
		{"SELECT site_id,settings FROM protection_settings ORDER BY site_id", &state.Protection},
		{"SELECT site_id,settings FROM traffic_settings ORDER BY site_id", &state.Traffic},
		{"SELECT site_id,jsonb_build_object('settings',settings,'provider_id',provider_id) FROM application_access ORDER BY site_id", &state.Access},
		{"SELECT site_id,declarations FROM application_declarations ORDER BY site_id", &state.Declarations},
		{"SELECT DISTINCT ON (site_id) site_id,document FROM api_contracts ORDER BY site_id,id DESC", &state.Contracts},
		{"SELECT site_id,jsonb_build_object('schema_violations',schema_violations,'undeclared_endpoints',undeclared_endpoints,'exceptions',exceptions) FROM api_contract_enforcement ORDER BY site_id", &state.ContractEnforcement},
	}
	for _, item := range queries {
		rows, e := tx.Query(ctx, item.query)
		if e != nil {
			return e
		}
		for rows.Next() {
			var site int64
			var data []byte
			if e = rows.Scan(&site, &data); e != nil {
				rows.Close()
				return e
			}
			(*item.dst)[site] = data
		}
		e = rows.Err()
		rows.Close()
		if e != nil {
			return e
		}
	}
	return nil
}

func loadSimulationPolicies(ctx context.Context, tx pgx.Tx, state *simulationConfigState) error {
	rows, e := tx.Query(ctx, "SELECT id,spec FROM policies ORDER BY id")
	if e != nil {
		return e
	}
	for rows.Next() {
		var id int64
		var spec []byte
		if e = rows.Scan(&id, &spec); e != nil {
			rows.Close()
			return e
		}
		state.Policies[id] = spec
	}
	e = rows.Err()
	rows.Close()
	if e != nil {
		return e
	}
	rows, e = tx.Query(ctx, "SELECT policy_id,site_id,source_cidrs,priority FROM policy_assignments ORDER BY policy_id,site_id,priority,source_cidrs")
	if e != nil {
		return e
	}
	for rows.Next() {
		var row simulationAssignmentRow
		if e = rows.Scan(&row.PolicyID, &row.SiteID, &row.SourceCIDRs, &row.Priority); e != nil {
			rows.Close()
			return e
		}
		state.Assignments = append(state.Assignments, row)
	}
	e = rows.Err()
	rows.Close()
	return e
}

// simulationSiteDocumentFor projects the stored configuration rows for one
// application. Absent rows stay nil or empty in a fixed shape so two states
// with the same configuration always render the same bytes.
func simulationSiteDocumentFor(state simulationConfigState, site int64) simulationSiteDocument {
	doc := simulationSiteDocument{SiteID: site, Headers: state.Headers[site], Protection: state.Protection[site], Traffic: state.Traffic[site], Access: state.Access[site], Declarations: state.Declarations[site], Contract: state.Contracts[site], ContractEnforcement: state.ContractEnforcement[site], Policies: []simulationSitePolicy{}, EmergencyRules: []simulationEmergencyRuleRow{}, TemporaryBlocks: []simulationTemporaryBlockRow{}, GroupActions: []simulationAttackerGroupRow{}}
	for _, entry := range state.EmergencyRules {
		if entry.SiteID == site {
			doc.EmergencyRules = append(doc.EmergencyRules, entry)
		}
	}
	for _, entry := range state.TemporaryBlocks {
		if entry.SiteID == site {
			doc.TemporaryBlocks = append(doc.TemporaryBlocks, entry)
		}
	}
	for _, entry := range state.GroupActions {
		for _, target := range entry.Sites {
			if target == site {
				doc.GroupActions = append(doc.GroupActions, entry)
				break
			}
		}
	}
	if row, ok := state.Sites[site]; ok {
		value := row
		doc.Site = &value
	}
	policyIDs := []int64{}
	seen := map[int64]bool{}
	for _, assignment := range state.Assignments {
		if assignment.SiteID == site && !seen[assignment.PolicyID] {
			seen[assignment.PolicyID] = true
			policyIDs = append(policyIDs, assignment.PolicyID)
		}
	}
	sort.Slice(policyIDs, func(i, j int) bool { return policyIDs[i] < policyIDs[j] })
	for _, id := range policyIDs {
		entry := simulationSitePolicy{PolicyID: id, Spec: state.Policies[id], Applications: []simulationSiteAssignment{}}
		for _, assignment := range state.Assignments {
			if assignment.PolicyID == id && assignment.SiteID == site {
				entry.Applications = append(entry.Applications, simulationSiteAssignment{SourceCIDRs: assignment.SourceCIDRs, Priority: assignment.Priority})
			}
		}
		doc.Policies = append(doc.Policies, entry)
	}
	return doc
}

// simulationStateSiteIDs lists every application with stored configuration
// rows in a state.
func simulationStateSiteIDs(state simulationConfigState) []int64 {
	seen := map[int64]bool{}
	for site := range state.Sites {
		seen[site] = true
	}
	for site := range state.Headers {
		seen[site] = true
	}
	for site := range state.Protection {
		seen[site] = true
	}
	for site := range state.Traffic {
		seen[site] = true
	}
	for site := range state.Access {
		seen[site] = true
	}
	for site := range state.Declarations {
		seen[site] = true
	}
	for site := range state.Contracts {
		seen[site] = true
	}
	for site := range state.ContractEnforcement {
		seen[site] = true
	}
	for _, assignment := range state.Assignments {
		seen[assignment.SiteID] = true
	}
	for _, rule := range state.Rules {
		seen[rule.SiteID] = true
	}
	for _, entry := range state.EmergencyRules {
		seen[entry.SiteID] = true
	}
	for _, entry := range state.TemporaryBlocks {
		seen[entry.SiteID] = true
	}
	for _, entry := range state.GroupActions {
		for _, site := range entry.Sites {
			seen[site] = true
		}
	}
	return sortedSiteIDs(seen)
}

// simulationSiteFingerprint covers one application's stored configuration,
// its rule-library rows and the address catalog rows it resolves, so a
// candidate that changes any of those marks the application as affected.
func simulationSiteFingerprint(state simulationConfigState, site int64) (string, error) {
	doc := simulationSiteDocumentFor(state, site)
	rules, objects, groups := map[int64]bool{}, map[int64]bool{}, map[int64]bool{}
	if e := simulationDocumentReferences(doc, rules, objects, groups); e != nil {
		return "", e
	}
	for _, row := range state.Rules {
		if row.SiteID == site {
			rules[row.ID] = true
		}
	}
	catalogObjects, catalogGroups := simulationCatalogDocuments(state, sortedSiteIDs(objects), sortedSiteIDs(groups))
	payload := struct {
		Document simulationSiteDocument
		Rules    []simulationRuleRow
		Objects  map[string]string
		Groups   map[string][]int64
	}{doc, simulationReferencedRules(state.Rules, sortedSiteIDs(rules)), catalogObjects, catalogGroups}
	raw, e := json.Marshal(payload)
	if e != nil {
		return "", e
	}
	return string(raw), nil
}

// simulationChangedSites lists the applications whose stored configuration
// differs between the pre-candidate and candidate states.
func simulationChangedSites(before, after simulationConfigState) ([]int64, error) {
	seen := map[int64]bool{}
	for _, site := range simulationStateSiteIDs(before) {
		seen[site] = true
	}
	for _, site := range simulationStateSiteIDs(after) {
		seen[site] = true
	}
	changed := []int64{}
	for _, site := range sortedSiteIDs(seen) {
		first, e := simulationSiteFingerprint(before, site)
		if e != nil {
			return nil, e
		}
		second, e := simulationSiteFingerprint(after, site)
		if e != nil {
			return nil, e
		}
		if first != second {
			changed = append(changed, site)
		}
	}
	return changed, nil
}

// simulationCollectReferences walks a stored JSON document and records the
// library rule ids, address object ids and address group ids it resolves.
func simulationCollectReferences(raw json.RawMessage, rules, objects, groups map[int64]bool) error {
	if len(raw) == 0 {
		return nil
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var value any
	if e := decoder.Decode(&value); e != nil {
		return e
	}
	return simulationWalkReferences(value, rules, objects, groups, 0)
}

func simulationWalkReferences(value any, rules, objects, groups map[int64]bool, depth int) error {
	if depth > 64 {
		return errors.New("configuration nesting exceeds simulation dependency depth")
	}
	switch node := value.(type) {
	case map[string]any:
		return simulationWalkMap(node, rules, objects, groups, depth)
	case []any:
		for _, child := range node {
			if e := simulationWalkReferences(child, rules, objects, groups, depth+1); e != nil {
				return e
			}
		}
	}
	return nil
}

func simulationWalkMap(node map[string]any, rules, objects, groups map[int64]bool, depth int) error {
	for key, child := range node {
		simulationRecordReference(key, child, rules, objects, groups)
		if e := simulationWalkReferences(child, rules, objects, groups, depth+1); e != nil {
			return e
		}
	}
	return nil
}

func simulationRecordReference(key string, value any, rules, objects, groups map[int64]bool) {
	switch key {
	case "object_ids":
		simulationCollectIDs(value, objects)
	case "group_ids":
		simulationCollectIDs(value, groups)
	case "rule_id":
		if id, ok := simulationID(value); ok {
			rules[id] = true
		}
	}
}

func simulationCollectIDs(value any, out map[int64]bool) {
	items, ok := value.([]any)
	if !ok {
		return
	}
	for _, item := range items {
		if id, ok := simulationID(item); ok {
			out[id] = true
		}
	}
}

func simulationID(value any) (int64, bool) {
	number, ok := value.(json.Number)
	if !ok {
		return 0, false
	}
	id, e := number.Int64()
	return id, e == nil && id > 0
}

// simulationDocumentReferences collects references from the configuration
// rows an application's document carries: its protection settings and its
// assigned policies.
func simulationDocumentReferences(doc simulationSiteDocument, rules, objects, groups map[int64]bool) error {
	if e := simulationCollectReferences(doc.Protection, rules, objects, groups); e != nil {
		return e
	}
	for _, policy := range doc.Policies {
		if e := simulationCollectReferences(policy.Spec, rules, objects, groups); e != nil {
			return e
		}
	}
	for _, entry := range doc.EmergencyRules {
		rules[entry.RuleID] = true
	}
	return nil
}

// simulationReceiptReferences builds the stored pointer list for the given
// applications from both the pre-candidate and candidate states, so inputs
// the candidate newly resolves are part of the dependency too.
func simulationReceiptReferences(before, after simulationConfigState, sites []int64) (simulationReceiptDependency, error) {
	refs := simulationReceiptDependency{Sites: append([]int64{}, sites...)}
	rules, objects, groups := map[int64]bool{}, map[int64]bool{}, map[int64]bool{}
	relevant := simulationSiteSet(sites)
	for _, rule := range before.Rules {
		if relevant[rule.SiteID] {
			rules[rule.ID] = true
		}
	}
	for _, rule := range after.Rules {
		if relevant[rule.SiteID] {
			rules[rule.ID] = true
		}
	}
	for _, site := range sites {
		if e := simulationDocumentReferences(simulationSiteDocumentFor(before, site), rules, objects, groups); e != nil {
			return refs, e
		}
		if e := simulationDocumentReferences(simulationSiteDocumentFor(after, site), rules, objects, groups); e != nil {
			return refs, e
		}
	}
	refs.Rules, refs.Objects, refs.Groups = sortedSiteIDs(rules), sortedSiteIDs(objects), sortedSiteIDs(groups)
	return refs, nil
}

func simulationReferencedRules(rows []simulationRuleRow, referenced []int64) []simulationRuleRow {
	wanted := simulationSiteSet(referenced)
	out := []simulationRuleRow{}
	for _, row := range rows {
		if wanted[row.ID] {
			out = append(out, row)
		}
	}
	return out
}

func simulationFeedDocuments(state simulationConfigState, sites []int64) ([]simulationFeedRow, []simulationFeedItemRow) {
	relevant := simulationSiteSet(sites)
	feedIDs := map[int]bool{}
	feeds := []simulationFeedRow{}
	for _, feed := range state.Feeds {
		if feed.SiteID != nil && !relevant[*feed.SiteID] {
			continue
		}
		feedIDs[feed.ID] = true
		feeds = append(feeds, feed)
	}
	items := []simulationFeedItemRow{}
	for _, item := range state.FeedItems {
		if feedIDs[item.FeedID] {
			items = append(items, item)
		}
	}
	return feeds, items
}

func simulationCatalogDocuments(state simulationConfigState, objects, groups []int64) (map[string]string, map[string][]int64) {
	objectIDs := simulationSiteSet(objects)
	groupRows := map[string][]int64{}
	for _, id := range groups {
		members := state.Groups[id]
		groupRows[strconv.FormatInt(id, 10)] = members
		for _, member := range members {
			objectIDs[member] = true
		}
	}
	objectRows := map[string]string{}
	for id := range objectIDs {
		objectRows[strconv.FormatInt(id, 10)] = state.Objects[id]
	}
	return objectRows, groupRows
}

// simulationDependencyDigest hashes the dependency document for a receipt's
// stored pointer list against a configuration state.
func simulationDependencyDigest(state simulationConfigState, dep simulationReceiptDependency, hostSites map[string]int64) (string, error) {
	doc := simulationDependencyDocument{Geo: state.Geo, RateState: state.RateState, SiteHosts: hostSites, Global: state.Global, Applications: make([]simulationSiteDocument, 0, len(dep.Sites)), SiteRules: simulationReferencedRules(state.Rules, dep.Rules), Objects: map[string]string{}, Groups: map[string][]int64{}}
	for _, site := range sortedSiteIDs(simulationSiteSet(dep.Sites)) {
		doc.Applications = append(doc.Applications, simulationSiteDocumentFor(state, site))
	}
	doc.Feeds, doc.FeedItems = simulationFeedDocuments(state, dep.Sites)
	doc.Objects, doc.Groups = simulationCatalogDocuments(state, dep.Objects, dep.Groups)
	raw, e := json.Marshal(doc)
	if e != nil {
		return "", e
	}
	return hash(string(raw)), nil
}

func simulationSiteSet(sites []int64) map[int64]bool {
	out := make(map[int64]bool, len(sites))
	for _, site := range sites {
		out[site] = true
	}
	return out
}

func sortedSiteIDs(sites map[int64]bool) []int64 {
	out := make([]int64, 0, len(sites))
	for site := range sites {
		out = append(out, site)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}
