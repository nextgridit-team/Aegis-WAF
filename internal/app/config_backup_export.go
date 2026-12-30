package app

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5"
)

// buildConfigBundle reads every user-configured object in one repeatable-read
// snapshot and returns the export bundle.
func (a *App) buildConfigBundle(ctx context.Context) (*configBundle, error) {
	tx, e := a.db.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if e != nil {
		return nil, e
	}
	defer rollbackConfigExport(ctx, tx)
	bundle := &configBundle{
		BundleVersion: configBundleVersion,
		Secrets:       configBundleSecrets,
		GeneratedAt:   time.Now().UTC().Format(time.RFC3339),
	}
	if e = tx.QueryRow(ctx, "SELECT max(version) FROM schema_version").Scan(&bundle.SchemaVersion); e != nil {
		return nil, e
	}
	siteNames, certNames, e := exportNames(ctx, tx)
	if e != nil {
		return nil, e
	}
	if e = exportInventorySections(ctx, tx, bundle, certNames); e != nil {
		return nil, e
	}
	if e = exportEntitySections(ctx, tx, bundle, siteNames); e != nil {
		return nil, e
	}
	if bundle.Settings, e = exportSettingsSection(ctx, tx); e != nil {
		return nil, e
	}
	if e = tx.Commit(ctx); e != nil {
		return nil, e
	}
	return bundle, nil
}

// rollbackConfigExport aborts an unfinished config export transaction.
// Rolling back after a commit fails with ErrTxClosed, which is expected and
// not logged.
func rollbackConfigExport(ctx context.Context, tx pgx.Tx) {
	if e := tx.Rollback(ctx); e != nil && !errors.Is(e, pgx.ErrTxClosed) {
		slog.Error("config export rollback failed", "error", e)
	}
}

// exportInventorySections loads the catalog sections: address objects and
// groups, certificates, signature sets, and the sites that reference the
// certificates by name.
func exportInventorySections(ctx context.Context, tx pgx.Tx, bundle *configBundle, certNames map[int64]string) error {
	var e error
	if bundle.AddressObjects, e = exportAddressObjects(ctx, tx); e != nil {
		return e
	}
	if bundle.AddressGroups, e = exportAddressGroups(ctx, tx); e != nil {
		return e
	}
	if bundle.Certificates, e = exportCertificates(ctx, tx); e != nil {
		return e
	}
	if bundle.SignatureSets, e = exportSignatureSets(ctx, tx); e != nil {
		return e
	}
	if bundle.Sites, e = exportSites(ctx, tx, certNames); e != nil {
		return e
	}
	return nil
}

// exportEntitySections loads the per-site behavioural sections: rules,
// policies, rule feeds, and alert rules, all resolving sites by name.
func exportEntitySections(ctx context.Context, tx pgx.Tx, bundle *configBundle, siteNames map[int64]string) error {
	var e error
	if bundle.Rules, e = exportRules(ctx, tx, siteNames); e != nil {
		return e
	}
	if bundle.Policies, e = exportPolicies(ctx, tx, siteNames); e != nil {
		return e
	}
	if bundle.RuleFeeds, e = exportRuleFeeds(ctx, tx, siteNames); e != nil {
		return e
	}
	if bundle.AlertRules, e = exportAlertRules(ctx, tx, siteNames); e != nil {
		return e
	}
	return nil
}

func exportNames(ctx context.Context, tx pgx.Tx) (map[int64]string, map[int64]string, error) {
	sites, certs := map[int64]string{}, map[int64]string{}
	for _, pair := range []struct {
		sql  string
		into map[int64]string
	}{{"SELECT id,name FROM sites", sites}, {"SELECT id,name FROM certificates", certs}} {
		rows, e := tx.Query(ctx, pair.sql)
		if e != nil {
			return nil, nil, e
		}
		for rows.Next() {
			var id int64
			var name string
			if e = rows.Scan(&id, &name); e != nil {
				rows.Close()
				return nil, nil, e
			}
			pair.into[id] = name
		}
		rows.Close()
		if e = rows.Err(); e != nil {
			return nil, nil, e
		}
	}
	return sites, certs, nil
}

func exportAddressObjects(ctx context.Context, tx pgx.Tx) ([]exportAddressObject, error) {
	rows, e := tx.Query(ctx, "SELECT id,name,description,value,is_local FROM address_objects ORDER BY id")
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := []exportAddressObject{}
	for rows.Next() {
		var item exportAddressObject
		if e = rows.Scan(&item.ID, &item.Name, &item.Description, &item.Value, &item.IsLocal); e != nil {
			return nil, e
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

func exportAddressGroups(ctx context.Context, tx pgx.Tx) ([]exportAddressGroup, error) {
	rows, e := tx.Query(ctx, "SELECT g.id,g.name,g.description,coalesce(array_agg(o.name ORDER BY o.name) FILTER(WHERE o.id IS NOT NULL),'{}') FROM address_groups g LEFT JOIN address_objects o ON o.id=ANY(g.object_ids) GROUP BY g.id,g.name,g.description ORDER BY g.id")
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := []exportAddressGroup{}
	for rows.Next() {
		var item exportAddressGroup
		if e = rows.Scan(&item.ID, &item.Name, &item.Description, &item.Objects); e != nil {
			return nil, e
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

func exportCertificates(ctx context.Context, tx pgx.Tx) ([]exportCertificate, error) {
	rows, e := tx.Query(ctx, "SELECT name,origin,domains,chain_pem,issuer,not_before,not_after,challenge_type,renew_before_days FROM certificates ORDER BY id")
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := []exportCertificate{}
	for rows.Next() {
		var item exportCertificate
		if e = rows.Scan(&item.Name, &item.Origin, &item.Domains, &item.ChainPEM, &item.Issuer, &item.NotBefore, &item.NotAfter, &item.ChallengeType, &item.RenewBeforeDays); e != nil {
			return nil, e
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

func exportSignatureSets(ctx context.Context, tx pgx.Tx) ([]exportSignatureSet, error) {
	rows, e := tx.Query(ctx, "SELECT id,name,version,digest,rule_count FROM signature_sets ORDER BY id")
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := []exportSignatureSet{}
	for rows.Next() {
		var item exportSignatureSet
		if e = rows.Scan(&item.ID, &item.Name, &item.Version, &item.Digest, &item.RuleCount); e != nil {
			return nil, e
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

func exportSites(ctx context.Context, tx pgx.Tx, certNames map[int64]string) ([]exportSite, error) {
	rows, e := tx.Query(ctx, "SELECT s.id,s.name,s.hostnames,s.technologies,s.upstream,s.certificate_id,s.redirect_https,s.preserve_host,s.enabled,s.traffic_profile,s.stream_window_bytes,s.upstream_tls,s.block_title,s.block_contact,s.block_reference,p.settings,h.settings,t.settings,d.declarations,coalesce((SELECT (aa.settings->>'enabled')::bool FROM application_access aa WHERE aa.site_id=s.id),false),coalesce((SELECT aa.settings->'exceptions' FROM application_access aa WHERE aa.site_id=s.id),'[]'::jsonb) FROM sites s LEFT JOIN protection_settings p ON p.site_id=s.id LEFT JOIN proxy_headers h ON h.site_id=s.id LEFT JOIN traffic_settings t ON t.site_id=s.id LEFT JOIN application_declarations d ON d.site_id=s.id ORDER BY s.id")
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := []exportSite{}
	for rows.Next() {
		var item exportSite
		var id, certID *int64
		var upstreamTLS, exceptions []byte
		if e = rows.Scan(&id, &item.Name, &item.Hostnames, &item.Technologies, &item.Upstream, &certID, &item.RedirectHTTPS, &item.PreserveHost, &item.Enabled, &item.TrafficProfile, &item.StreamWindow, &upstreamTLS, &item.BlockTitle, &item.BlockContact, &item.BlockReference, &item.Protection, &item.Headers, &item.Traffic, &item.Declarations, &item.AccessRequired, &exceptions); e != nil {
			return nil, e
		}
		if len(upstreamTLS) > 0 {
			item.UpstreamTLS = append(json.RawMessage{}, upstreamTLS...)
		}
		if len(exceptions) > 0 {
			if e = json.Unmarshal(exceptions, &item.AccessExceptions); e != nil {
				return nil, e
			}
		}
		if item.AccessExceptions == nil {
			item.AccessExceptions = []applicationAccessException{}
		}
		if certID != nil {
			item.Certificate = certNames[*certID]
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

func exportRules(ctx context.Context, tx pgx.Tx, siteNames map[int64]string) ([]exportRule, error) {
	rows, e := tx.Query(ctx, "SELECT id,site_id,spec,enabled,expires_at FROM rules ORDER BY id")
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := []exportRule{}
	for rows.Next() {
		var item exportRule
		var site int64
		if e = rows.Scan(&item.ID, &site, &item.Spec, &item.Enabled, &item.ExpiresAt); e != nil {
			return nil, e
		}
		item.Site = siteNames[site]
		item.Spec = append(json.RawMessage{}, item.Spec...)
		out = append(out, item)
	}
	return out, rows.Err()
}

// policyRow buffers one policies row for the export: the id links the
// per-policy assignment and revision queries, the item carries the spec.
type policyRow struct {
	id   int64
	item exportPolicy
}

// loadPolicyRows buffers the policy table. Rows are buffered before issuing
// the per-policy history queries: pgx streams result sets, so a second query
// on the same transaction while the first is open fails with "conn busy".
func loadPolicyRows(ctx context.Context, tx pgx.Tx) ([]policyRow, error) {
	buffer := []policyRow{}
	rows, e := tx.Query(ctx, "SELECT id,spec,revision,coalesce((SELECT key FROM built_in_policies WHERE policy_id=p.id),'') FROM policies p ORDER BY id")
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	for rows.Next() {
		var row policyRow
		if e = rows.Scan(&row.id, &row.item.Spec, &row.item.Revision, &row.item.BuiltIn); e != nil {
			return nil, e
		}
		row.item.Spec = append(json.RawMessage{}, row.item.Spec...)
		buffer = append(buffer, row)
	}
	return buffer, rows.Err()
}

// exportPolicyAssignments reads one policy's site assignments, resolved to
// site names.
func exportPolicyAssignments(ctx context.Context, tx pgx.Tx, policyID int64, siteNames map[int64]string) ([]exportPolicyAssignment, error) {
	out := []exportPolicyAssignment{}
	assign, e := tx.Query(ctx, "SELECT site_id,source_cidrs,priority FROM policy_assignments WHERE policy_id=$1 ORDER BY priority,site_id", policyID)
	if e != nil {
		return nil, e
	}
	defer assign.Close()
	for assign.Next() {
		var site int64
		var entry exportPolicyAssignment
		if e = assign.Scan(&site, &entry.SourceCIDRs, &entry.Priority); e != nil {
			return nil, e
		}
		entry.Site = siteNames[site]
		out = append(out, entry)
	}
	return out, assign.Err()
}

// exportPolicyRevisions reads one policy's revision history.
func exportPolicyRevisions(ctx context.Context, tx pgx.Tx, policyID int64) ([]exportPolicyRevision, error) {
	out := []exportPolicyRevision{}
	history, e := tx.Query(ctx, "SELECT revision,spec,actor,at FROM policy_revisions WHERE policy_id=$1 ORDER BY revision", policyID)
	if e != nil {
		return nil, e
	}
	defer history.Close()
	for history.Next() {
		var entry exportPolicyRevision
		if e = history.Scan(&entry.Revision, &entry.Spec, &entry.Actor, &entry.At); e != nil {
			return nil, e
		}
		entry.Spec = append(json.RawMessage{}, entry.Spec...)
		out = append(out, entry)
	}
	return out, history.Err()
}

func exportPolicies(ctx context.Context, tx pgx.Tx, siteNames map[int64]string) ([]exportPolicy, error) {
	buffer, e := loadPolicyRows(ctx, tx)
	if e != nil {
		return nil, e
	}
	out := []exportPolicy{}
	for _, row := range buffer {
		item := row.item
		if item.Assignments, e = exportPolicyAssignments(ctx, tx, row.id, siteNames); e != nil {
			return nil, e
		}
		if item.Revisions, e = exportPolicyRevisions(ctx, tx, row.id); e != nil {
			return nil, e
		}
		out = append(out, item)
	}
	return out, nil
}

func exportRuleFeeds(ctx context.Context, tx pgx.Tx, siteNames map[int64]string) ([]exportRuleFeed, error) {
	rows, e := tx.Query(ctx, "SELECT f.id,f.name,f.url,coalesce(f.site_id,0),coalesce((SELECT key FROM built_in_rule_feeds WHERE feed_id=f.id),'') FROM rule_feeds f ORDER BY f.id")
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := []exportRuleFeed{}
	for rows.Next() {
		var id, site int64
		var item exportRuleFeed
		if e = rows.Scan(&id, &item.Name, &item.URL, &site, &item.BuiltIn); e != nil {
			return nil, e
		}
		if site != 0 {
			item.Site = siteNames[site]
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

func exportAlertRules(ctx context.Context, tx pgx.Tx, siteNames map[int64]string) ([]exportAlertRule, error) {
	rows, e := tx.Query(ctx, "SELECT r.spec->>'name',(r.spec->>'enabled')::bool,r.spec->>'kind',coalesce((r.spec->>'site_id')::bigint,0),coalesce((r.spec->>'threshold')::int,0),coalesce((r.spec->>'critical_threshold')::int,0),coalesce((r.spec->>'window_minutes')::int,0),coalesce((r.spec->>'cooldown_minutes')::int,0),coalesce((r.spec->>'follows_renewal')::bool,false),coalesce(array_agg(c.name ORDER BY c.name) FILTER(WHERE c.id IS NOT NULL),'{}') FROM alert_rules r LEFT JOIN notification_channels c ON c.id=ANY(r.channel_ids) GROUP BY r.id,r.spec ORDER BY r.id")
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := []exportAlertRule{}
	for rows.Next() {
		var item exportAlertRule
		var site int64
		if e = rows.Scan(&item.Name, &item.Enabled, &item.Kind, &site, &item.Threshold, &item.CriticalThreshold, &item.WindowMinutes, &item.CooldownMinutes, &item.FollowsRenewal, &item.Channels); e != nil {
			return nil, e
		}
		if site != 0 {
			item.Site = siteNames[site]
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

func exportSettingsSection(ctx context.Context, tx pgx.Tx) (*exportSettings, error) {
	out := &exportSettings{}
	retention, audit := 0, 0
	if e := tx.QueryRow(ctx, "SELECT retention_hours,audit_retention_hours FROM log_settings WHERE id").Scan(&retention, &audit); e != nil {
		return nil, e
	}
	out.LogRetentionHours = &retention
	out.AuditRetentionHours = &audit
	var raw []byte
	if e := tx.QueryRow(ctx, "SELECT settings FROM rate_state WHERE id").Scan(&raw); e != nil {
		return nil, e
	}
	if len(raw) > 0 {
		out.RateState = append(json.RawMessage{}, raw...)
	}
	provider, e := exportAIProviderSection(ctx, tx)
	if e != nil {
		return nil, e
	}
	out.AIProvider = provider
	agentEnabled := false
	if e := tx.QueryRow(ctx, "SELECT enabled FROM agent_access WHERE id").Scan(&agentEnabled); e != nil {
		return nil, e
	}
	out.AgentAccessEnabled = &agentEnabled
	if e := tx.QueryRow(ctx, "SELECT public_ip FROM local_location WHERE id").Scan(&out.LocalPublicIP); e != nil {
		return nil, e
	}
	if out.GeoSources, e = exportGeoSources(ctx, tx); e != nil {
		return nil, e
	}
	return out, nil
}

// exportAIProviderSection reads the optional AI provider row. A deployment
// without one exports no provider section.
func exportAIProviderSection(ctx context.Context, tx pgx.Tx) (*exportAIProvider, error) {
	var exists bool
	if e := tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM ai_provider WHERE id)").Scan(&exists); e != nil {
		return nil, e
	}
	if !exists {
		return nil, nil
	}
	provider := exportAIProvider{}
	var models []byte
	if e := tx.QueryRow(ctx, "SELECT base_url,model,models FROM ai_provider WHERE id").Scan(&provider.BaseURL, &provider.Model, &models); e != nil {
		return nil, e
	}
	if len(models) > 0 {
		if e := json.Unmarshal(models, &provider.Models); e != nil {
			return nil, e
		}
	}
	return &provider, nil
}

// exportGeoSources reads the geolocation source rows.
func exportGeoSources(ctx context.Context, tx pgx.Tx) ([]exportGeoSource, error) {
	rows, e := tx.Query(ctx, "SELECT kind,enabled,auto_sync FROM geo_sources ORDER BY kind")
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := []exportGeoSource{}
	for rows.Next() {
		var item exportGeoSource
		if e = rows.Scan(&item.Kind, &item.Enabled, &item.AutoSync); e != nil {
			return nil, e
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

func (a *App) exportConfig(w http.ResponseWriter, r *http.Request, _ identity) error {
	bundle, e := a.buildConfigBundle(r.Context())
	if e != nil {
		return e
	}
	w.Header().Set("Content-Disposition", "attachment; filename=aegis-config-bundle.json")
	respond(w, 200, bundle)
	return nil
}
