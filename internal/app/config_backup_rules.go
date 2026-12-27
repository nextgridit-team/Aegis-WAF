package app

import (
	"encoding/json"
	"time"
)

// importRules imports custom rules, mapping each bundle rule ID to the
// target ID the policy section remaps its specs against. Runtime evidence
// references never travel: they are stripped with a warning.
func (s *importScope) importRules() error {
	for index := range s.bundle.Rules {
		if e := s.importRule(&s.bundle.Rules[index]); e != nil {
			return e
		}
	}
	return nil
}

// importRule upserts one rule: prepare and validate the spec, look for a
// stored rule the import already created (or a previous export left), then
// update it or create a new row.
func (s *importScope) importRule(item *exportRule) error {
	site, ok := s.sites[item.Site]
	if !ok {
		return invalid("rule references application '" + item.Site + "' that the bundle does not contain")
	}
	spec, data, e := s.prepareImportedRule(item, site)
	if e != nil {
		return e
	}
	matchID, matchAction, e := s.findMatchingRule(site, data, item)
	if e != nil {
		return e
	}
	if matchID != 0 {
		s.rules[item.ID] = matchID
		if matchAction == "skip" {
			s.report.record("rules", "skip", spec.Name, "")
			return nil
		}
		if _, e = s.tx.Exec(s.ctx, "UPDATE rules SET spec=$2,enabled=$3,expires_at=$4,revision=revision+1,updated_at=now(),updated_by=$5 WHERE id=$1", matchID, data, item.Enabled, item.ExpiresAt, s.actor); e != nil {
			return e
		}
		s.report.record("rules", "update", spec.Name, "")
		return nil
	}
	if e = checkRuleSite(s.ctx, s.tx, site, 0); e != nil {
		return e
	}
	var newID int64
	if e = s.tx.QueryRow(s.ctx, "INSERT INTO rules(site_id,spec,enabled,expires_at,created_by,updated_by) VALUES($1,$2,$3,$4,$5,$5) RETURNING id", site, data, item.Enabled, item.ExpiresAt, s.actor).Scan(&newID); e != nil {
		return e
	}
	s.rules[item.ID] = newID
	s.report.record("rules", "create", spec.Name, "")
	return nil
}

// prepareImportedRule validates one exported rule against the same compiler
// the dashboard uses and re-marshals the spec with the target site ID and
// runtime evidence stripped.
func (s *importScope) prepareImportedRule(item *exportRule, site int64) (RuleSpec, []byte, error) {
	var spec RuleSpec
	if e := json.Unmarshal(item.Spec, &spec); e != nil {
		return spec, nil, invalid("rule for '" + item.Site + "': invalid rule spec")
	}
	if len(spec.EvidenceIDs) > 0 {
		s.report.warn("rule '" + spec.Name + "': evidence references are runtime state and were not imported")
		spec.EvidenceIDs = nil
	}
	spec.Scope.SiteID = site
	if _, e := compileRule(spec); e != nil {
		return spec, nil, invalid(e.Error())
	}
	data, e := json.Marshal(spec)
	if e != nil {
		return spec, nil, e
	}
	return spec, data, nil
}

// findMatchingRule looks for a stored rule on the target site whose
// canonicalized spec equals the imported one. A match that also agrees on
// enabled state and expiry is a skip; a match that differs is an update.
func (s *importScope) findMatchingRule(site int64, data []byte, item *exportRule) (int64, string, error) {
	current, e := s.tx.Query(s.ctx, "SELECT id,spec,enabled,expires_at FROM rules WHERE site_id=$1", site)
	if e != nil {
		return 0, "", e
	}
	matchID, matchAction := int64(0), ""
	for current.Next() {
		var rowID int64
		var raw []byte
		var enabled bool
		var expires *time.Time
		if e = current.Scan(&rowID, &raw, &enabled, &expires); e != nil {
			current.Close()
			return 0, "", e
		}
		if canonicalRuleSpec(raw) != canonicalRuleSpec(data) {
			continue
		}
		matchID = rowID
		if enabled == item.Enabled && sameExpiry(expires, item.ExpiresAt) {
			matchAction = "skip"
		} else {
			matchAction = "update"
		}
		break
	}
	current.Close()
	if e = current.Err(); e != nil {
		return 0, "", e
	}
	return matchID, matchAction, nil
}

// canonicalRuleSpec renders a rule spec with the site ID and runtime
// evidence stripped so two exports of the same rule compare equal. A row
// that cannot be decoded compares as its raw bytes: a mismatch only creates
// a duplicate, a false match would silently overwrite another rule.
func canonicalRuleSpec(raw []byte) string {
	var other RuleSpec
	if json.Unmarshal(raw, &other) != nil {
		return string(raw)
	}
	other.Scope.SiteID = 0
	other.EvidenceIDs = nil
	out, e := json.Marshal(other)
	if e != nil {
		return string(raw)
	}
	return string(out)
}

// sameExpiry compares two optional rule expiries, treating absent and
// present as different.
func sameExpiry(a, b *time.Time) bool {
	if a == nil || b == nil {
		return a == b
	}
	return a.Equal(*b)
}
