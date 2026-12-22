package app

import (
	"encoding/json"
	"net/netip"
	"strings"
)

// importSettings imports the non-secret global settings, family by family,
// through the same validators the dashboard APIs apply.
func (s *importScope) importSettings() error {
	settings := s.bundle.Settings
	if settings == nil {
		return nil
	}
	if e := s.importLogSettings(settings); e != nil {
		return e
	}
	if e := s.importRateStateSettings(settings); e != nil {
		return e
	}
	if e := s.importAIProviderSettings(settings); e != nil {
		return e
	}
	if e := s.importAgentAccessSettings(settings); e != nil {
		return e
	}
	if e := s.importLocalLocation(settings); e != nil {
		return e
	}
	return s.importGeoSources(settings)
}

// importLogSettings restores the traffic-log and audit retention windows.
// The audit window is a forensic floor and may never fall below the
// traffic-log window — the same rule PUT /api/log-settings enforces.
func (s *importScope) importLogSettings(settings *exportSettings) error {
	if settings.LogRetentionHours == nil {
		return nil
	}
	retention := *settings.LogRetentionHours
	auditHours := 0
	if settings.AuditRetentionHours != nil {
		auditHours = *settings.AuditRetentionHours
	}
	if e := validateRetentionBounds(retention, auditHours); e != nil {
		return e
	}
	if auditHours == 0 {
		if e := s.tx.QueryRow(s.ctx, "SELECT audit_retention_hours FROM log_settings WHERE id FOR SHARE").Scan(&auditHours); e != nil {
			return e
		}
	}
	if auditHours < retention {
		return invalid("audit_retention_hours must be at least the traffic-log retention window")
	}
	if _, e := s.tx.Exec(s.ctx, "UPDATE log_settings SET retention_hours=$1,audit_retention_hours=$2,revision=revision+1 WHERE id", retention, auditHours); e != nil {
		return e
	}
	s.report.record("settings", "update", "log_settings", "")
	return nil
}

// validateRetentionBounds checks both retention windows against the ranges
// PUT /api/log-settings allows.
func validateRetentionBounds(retention, auditHours int) error {
	if retention < 1 || retention > 8760 {
		return invalid("retention_hours must be 1–8760")
	}
	if auditHours < 0 || auditHours > 8760 {
		return invalid("audit_retention_hours must be 0–8760")
	}
	return nil
}

// importRateStateSettings restores the rate-state settings shape.
// Credentials are sealed under this deployment's key and never exported.
func (s *importScope) importRateStateSettings(settings *exportSettings) error {
	if !present(settings.RateState) {
		return nil
	}
	var rate rateStateSettings
	if e := json.Unmarshal(settings.RateState, &rate); e != nil {
		return invalid("rate-state settings are not valid")
	}
	normalized, e := normalizeRateState(rate)
	if e != nil {
		return e
	}
	raw, e := json.Marshal(normalized)
	if e != nil {
		return e
	}
	if _, e = s.tx.Exec(s.ctx, "UPDATE rate_state SET settings=$1,revision=revision+1 WHERE id", raw); e != nil {
		return e
	}
	s.report.record("settings", "update", "rate_state", "backend settings only; credentials stay on this deployment")
	return nil
}

// importAIProviderSettings restores the AI provider endpoint and model.
// The key never travels in the bundle; the restored row is Configured
// without an API key until re-entered.
func (s *importScope) importAIProviderSettings(settings *exportSettings) error {
	if settings.AIProvider == nil {
		return nil
	}
	provider := settings.AIProvider
	if provider.BaseURL != "" && !strings.HasPrefix(provider.BaseURL, "https://") && !strings.HasPrefix(provider.BaseURL, "http://") {
		return invalid("AI provider base URL must be http(s)")
	}
	if len(provider.Model) < 1 || len(provider.Model) > 200 {
		return invalid("AI provider model must be 1–200 bytes")
	}
	models, e := json.Marshal(provider.Models)
	if e != nil {
		return e
	}
	// Mirror saveAIProvider's upsert: a fresh deployment has no seeded
	// ai_provider row, and a bare UPDATE would silently affect 0 rows while
	// the report claims success.
	if _, e = s.tx.Exec(s.ctx, "INSERT INTO ai_provider(id,base_url,key_cipher,key_id,model,models,checked_at,revision) VALUES(true,$1,NULL,'',$2,$3,NULL,1) ON CONFLICT(id) DO UPDATE SET base_url=excluded.base_url,model=excluded.model,models=excluded.models,revision=ai_provider.revision+1", provider.BaseURL, provider.Model, models); e != nil {
		return e
	}
	s.report.record("settings", "update", "ai_provider", "API key is never exported; re-enter it after restore")
	return nil
}

// importAgentAccessSettings restores whether the agent API is enabled.
func (s *importScope) importAgentAccessSettings(settings *exportSettings) error {
	if settings.AgentAccessEnabled == nil {
		return nil
	}
	if _, e := s.tx.Exec(s.ctx, "UPDATE agent_access SET enabled=$1 WHERE id", *settings.AgentAccessEnabled); e != nil {
		return e
	}
	s.report.record("settings", "update", "agent_access", "")
	return nil
}

// importLocalLocation restores the deployment's public IP.
func (s *importScope) importLocalLocation(settings *exportSettings) error {
	if settings.LocalPublicIP == "" {
		return nil
	}
	if _, e := netip.ParseAddr(settings.LocalPublicIP); e != nil {
		return invalid("local network public IP must be a valid address")
	}
	if _, e := s.tx.Exec(s.ctx, "UPDATE local_location SET public_ip=$1 WHERE id", settings.LocalPublicIP); e != nil {
		return e
	}
	s.report.record("settings", "update", "local_location", "")
	return nil
}

// importGeoSources upserts the geo source configuration by kind, queueing a
// sync for a kind this deployment does not know yet.
func (s *importScope) importGeoSources(settings *exportSettings) error {
	for _, source := range settings.GeoSources {
		if source.Kind != "country" && source.Kind != "city" {
			return invalid("geo source kind must be country or city")
		}
		tag, e := s.tx.Exec(s.ctx, "UPDATE geo_sources SET enabled=$2,auto_sync=$3 WHERE kind=$1", source.Kind, source.Enabled, source.AutoSync)
		if e != nil {
			return e
		}
		if tag.RowsAffected() == 0 {
			if _, e = s.tx.Exec(s.ctx, "INSERT INTO geo_sources(kind,enabled,auto_sync,status,next_sync) VALUES($1,$2,$3,'queued',now())", source.Kind, source.Enabled, source.AutoSync); e != nil {
				return e
			}
		}
	}
	if len(settings.GeoSources) > 0 {
		s.report.record("settings", "update", "geo_sources", "")
	}
	return nil
}
