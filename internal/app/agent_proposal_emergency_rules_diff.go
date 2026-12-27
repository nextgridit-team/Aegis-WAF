package app

import (
	"context"
	"encoding/json"
	"errors"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
)

func init() {
	registerProposalDiffContributor(addEmergencyRuleProposalDiffs)
}

// addEmergencyRuleProposalDiffs registers the readable difference for each
// emergency-rule proposal route, so a person approving a proposal sees the
// application, rule and lifetime that change.
func addEmergencyRuleProposalDiffs(a *App, builders map[string]proposalDiffBuilder) {
	builders["POST /api/emergency-rules"] = proposalCreateDiff
	builders["POST /api/emergency-rules/{id}/extend"] = a.proposalEmergencyRuleExtendDiff
	builders["POST /api/emergency-rules/{id}/make-permanent"] = a.proposalEmergencyRuleMakePermanentDiff
	builders["POST /api/emergency-rules/{id}/cancel"] = a.proposalEmergencyRuleCancelDiff
}

// proposalEmergencyRuleBefore reads one emergency-rule entry's present state
// for a difference line. A missing row reads as an empty state so the proposal
// still reads after the entry was removed, and the entry's stored expiry is
// returned so an extension can name the new expiry.
func (a *App) proposalEmergencyRuleBefore(ctx context.Context, id int64) (map[string]any, *time.Time, error) {
	var site, rule int64
	var name, action string
	var cancelledAt, expires *time.Time
	e := a.db.QueryRow(ctx, "SELECT e.site_id,e.rule_id,coalesce(r.spec->>'name',''),coalesce(r.spec->>'action',''),e.cancelled_at,e.expires_at FROM emergency_rules e LEFT JOIN rules r ON r.id=e.rule_id WHERE e.id=$1", id).
		Scan(&site, &rule, &name, &action, &cancelledAt, &expires)
	if errors.Is(e, pgx.ErrNoRows) {
		return map[string]any{}, nil, nil
	}
	if e != nil {
		return nil, nil, e
	}
	before := map[string]any{
		"site_id":    site,
		"rule":       name,
		"action":     action,
		"status":     proposalEmergencyRuleStatus(cancelledAt, expires, time.Now()),
		"expires_at": proposalEmergencyRuleExpiryText(expires),
	}
	return before, expires, nil
}

// proposalEmergencyRuleAfter applies the changed fields to the entry's present
// state, so the difference lists only what changes and the rule and
// application stay readable beside it.
func proposalEmergencyRuleAfter(before map[string]any, changes map[string]any) map[string]any {
	after := make(map[string]any, len(before)+len(changes))
	for k, v := range before {
		after[k] = v
	}
	for k, v := range changes {
		after[k] = v
	}
	return after
}

// proposalEmergencyRuleStatus derives an entry's state the way the request path
// reads it: an entry with no expiry is permanent.
func proposalEmergencyRuleStatus(cancelledAt *time.Time, expires *time.Time, now time.Time) string {
	switch {
	case cancelledAt != nil:
		return "cancelled"
	case expires == nil:
		return "permanent"
	case now.Before(*expires):
		return "active"
	default:
		return "expired"
	}
}

func proposalEmergencyRuleExpiryText(expires *time.Time) string {
	if expires == nil {
		return "never"
	}
	return expires.UTC().Format(time.RFC3339)
}

// proposalEmergencyRuleCancelDiff shows the emergency rule being stopped, with
// the application and native rule it protects.
func (a *App) proposalEmergencyRuleCancelDiff(ctx context.Context, pattern, path string, _ json.RawMessage) (map[string]any, map[string]any, error) {
	id, e := proposalPathID(ctx, pattern, path)
	if e != nil {
		return nil, nil, e
	}
	before, _, e := a.proposalEmergencyRuleBefore(ctx, id)
	if e != nil {
		return nil, nil, e
	}
	return before, proposalEmergencyRuleAfter(before, map[string]any{"status": "cancelled", "expires_at": "ended"}), nil
}

// proposalEmergencyRuleMakePermanentDiff shows the entry moving from a timed
// attachment to one without expiry.
func (a *App) proposalEmergencyRuleMakePermanentDiff(ctx context.Context, pattern, path string, _ json.RawMessage) (map[string]any, map[string]any, error) {
	id, e := proposalPathID(ctx, pattern, path)
	if e != nil {
		return nil, nil, e
	}
	before, _, e := a.proposalEmergencyRuleBefore(ctx, id)
	if e != nil {
		return nil, nil, e
	}
	return before, proposalEmergencyRuleAfter(before, map[string]any{"status": "permanent", "expires_at": "never"}), nil
}

// proposalEmergencyRuleExtendDiff shows the extended expiry, computed from the
// stored expiry and the requested lifetime the same way the handler adds it.
func (a *App) proposalEmergencyRuleExtendDiff(ctx context.Context, pattern, path string, input json.RawMessage) (map[string]any, map[string]any, error) {
	id, e := proposalPathID(ctx, pattern, path)
	if e != nil {
		return nil, nil, e
	}
	before, expires, e := a.proposalEmergencyRuleBefore(ctx, id)
	if e != nil {
		return nil, nil, e
	}
	seconds, e := proposalEmergencyRuleTTL(input)
	if e != nil {
		return nil, nil, e
	}
	changes := map[string]any{"status": "extended", "expires_at": "never"}
	if expires != nil {
		changes["expires_at"] = expires.Add(time.Duration(seconds) * time.Second).UTC().Format(time.RFC3339)
	}
	return before, proposalEmergencyRuleAfter(before, changes), nil
}

// proposalEmergencyRuleTTL reads the requested extension lifetime.
func proposalEmergencyRuleTTL(input json.RawMessage) (int, error) {
	body, e := proposalJSONObject(input)
	if e != nil {
		return 0, e
	}
	seconds, e := strconv.Atoi(proposalValueText(body["ttl_seconds"]))
	if e != nil || seconds <= 0 {
		return 0, invalid("ttl_seconds must be a positive number")
	}
	return seconds, nil
}
