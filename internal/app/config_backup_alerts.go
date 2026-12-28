package app

import (
	"encoding/json"
	"errors"

	"github.com/jackc/pgx/v5"
)

// importAlertRules imports alert rules after sites. Dashboard alert writes
// serialize on the same advisory lock the alertChange path takes; an
// import must not interleave with a concurrent dashboard save (cap races,
// last-writer-wins overwrites).
func (s *importScope) importAlertRules() error {
	if _, e := s.tx.Exec(s.ctx, "SELECT pg_advisory_xact_lock($1)", int64(0x4145474953414c52)); e != nil {
		return e
	}
	for _, item := range s.bundle.AlertRules {
		if e := s.importAlertRule(item); e != nil {
			return e
		}
	}
	if len(s.bundle.AlertRules) > 0 {
		if e := recordAlertRuleOfferDecision(s.ctx, s.tx, alertRuleOfferCreated, "config-import"); e != nil {
			return e
		}
		if e := recordCertificateRuleOfferDecision(s.ctx, s.tx, alertRuleOfferCreated, "config-import"); e != nil {
			return e
		}
	}
	return nil
}

// importAlertRule imports one alert rule: resolve its site and channels,
// normalize it through the dashboard's own checks, then upsert the row.
func (s *importScope) importAlertRule(item exportAlertRule) error {
	rule := alertRule{
		Name: item.Name, Enabled: item.Enabled, Kind: item.Kind,
		Threshold: item.Threshold, CriticalThreshold: item.CriticalThreshold, WindowMinutes: item.WindowMinutes, CooldownMinutes: item.CooldownMinutes,
		FollowsRenewal: item.FollowsRenewal,
	}
	if item.Site != "" {
		site, ok := s.sites[item.Site]
		if !ok {
			return invalid("alert rule references application '" + item.Site + "' that the bundle does not contain")
		}
		rule.SiteID = site
	}
	channelIDs, e := s.resolveAlertChannels(item)
	if e != nil {
		return e
	}
	rule.ChannelIDs = channelIDs
	if e = normalizeAlertRule(&rule); e != nil {
		return e
	}
	raw, e := json.Marshal(rule)
	if e != nil {
		return e
	}
	return s.upsertAlertRule(item, rule, channelIDs, raw)
}

// resolveAlertChannels maps the rule's exported channel names to target IDs.
// Channel payloads are never exported; a name with no matching channel here
// is dropped with a warning to re-link it after creating the channel.
func (s *importScope) resolveAlertChannels(item exportAlertRule) ([]int64, error) {
	channelIDs := []int64{}
	for _, channel := range item.Channels {
		var id int64
		e := s.tx.QueryRow(s.ctx, "SELECT id FROM notification_channels WHERE name=$1", channel).Scan(&id)
		if errors.Is(e, pgx.ErrNoRows) {
			s.report.warn("alert rule '" + item.Name + "': destination '" + channel + "' has no matching channel here (channel payloads are never exported); re-link it after creating the channel")
			continue
		}
		if e != nil {
			return nil, e
		}
		channelIDs = append(channelIDs, id)
	}
	return channelIDs, nil
}

// upsertAlertRule matches rules on name and site and writes the spec. The
// dashboard caps alert rules at 64; a crafted bundle cannot exceed that cap
// either.
func (s *importScope) upsertAlertRule(item exportAlertRule, rule alertRule, channelIDs []int64, raw []byte) error {
	var id int64
	e := s.tx.QueryRow(s.ctx, "SELECT id FROM alert_rules WHERE spec->>'name'=$1 AND coalesce((spec->>'site_id')::bigint,0)=coalesce($2::bigint,0)", item.Name, rule.SiteID).Scan(&id)
	switch {
	case e == nil:
		if _, e = s.tx.Exec(s.ctx, "UPDATE alert_rules SET spec=$2,channel_ids=$3,revision=revision+1,created_at=now(),last_emitted=NULL,next_eval=now() WHERE id=$1", id, raw, channelIDs); e != nil {
			return e
		}
		s.report.record("alert_rules", "update", item.Name, "")
	case errors.Is(e, pgx.ErrNoRows):
		var count int
		if e = s.tx.QueryRow(s.ctx, "SELECT count(*) FROM alert_rules").Scan(&count); e != nil {
			return e
		}
		if count >= 64 {
			return invalid("alert rule limit reached (64)")
		}
		if e = s.tx.QueryRow(s.ctx, "INSERT INTO alert_rules(spec,channel_ids) VALUES($1,$2) RETURNING id", raw, channelIDs).Scan(&id); e != nil {
			return e
		}
		s.report.record("alert_rules", "create", item.Name, "")
	default:
		return e
	}
	return nil
}
