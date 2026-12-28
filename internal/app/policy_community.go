package app

import (
	"context"
	"fmt"
	"sort"

	"github.com/jackc/pgx/v5"
	community "github.com/nextgridit-team/Aegis-WAF/rules/community"
)

type policyCommunity struct {
	Enabled      bool         `json:"enabled"`
	Mode         string       `json:"mode"`
	UpdateMode   string       `json:"update_mode"`
	Technologies []string     `json:"technologies,omitempty"`
	Rules        []policyRule `json:"rules"`
	// Deselected records the official rules a follow-mode operator keeps out
	// of the policy; the next sync re-applies them as deselected.
	Deselected []int64 `json:"deselected,omitempty"`
}
type policyCommunityInput struct {
	Enabled      bool     `json:"enabled"`
	Mode         string   `json:"mode"`
	UpdateMode   string   `json:"update_mode,omitempty"`
	RuleIDs      []int64  `json:"rule_ids"`
	Technologies []string `json:"technologies,omitempty"`
	// Rules accepts the read view's expanded `rules` array verbatim so a
	// GET spec round-trips: rule_ids are derived from its rule_id entries
	// when rule_ids itself is not supplied. Entry contents beyond rule_id
	// are read-only echo; snapshots are re-resolved from the catalogue.
	Rules []policyRule `json:"rules,omitempty"`
}

func normalizeCommunityMode(mode string) (string, error) {
	if mode == "" {
		mode = "inherit" // Older policy revisions and API clients follow policy mode.
	}
	if mode != "inherit" && mode != "observe" && mode != "block" {
		return "", refused("community mode must be inherit, observe or block", refusalProblem{Code: codeInvalidValue, Field: "spec.community_mitigations.mode", Received: mode, Allowed: []string{"inherit", "observe", "block"}, Hint: "set mode to inherit, observe or block"})
	}
	return mode, nil
}

// Technologies name the protected application's stack. Guards scoped to a
// technology enforce only on policies that select it; omitted on update, the
// stored selection is preserved. An application's own labels take precedence.
func normalizeCommunityTechnologies(values []string) ([]string, error) {
	return normalizeTechnologyLabels(values)
}

// Catalogue actions describe safe import defaults. Their policy-owned mode is
// explicit; native rules retain their saved action. Policy mode caps both.
func effectivePolicyRuleAction(s policySpec, rule policyRule) string {
	return effectivePolicyRuleActionForSite(s, rule, nil)
}

// A technology-scoped guard enforces only when the effective selection names
// a matching technology; catalogue rules without a scoped technology enforce
// as before.
func communityTechnologySelected(c *policyCommunity, feed *policyFeedRule) bool {
	return communityTechnologySelectedFor(c, feed, nil)
}

// Stored groups retain snapshots even when disabled. Effective groups gate all
// feed-derived rules, including legacy catalogue selections with path scopes.
func storedPolicyGroups(s policySpec) []policyGroup {
	groups := append([]policyGroup{}, s.Groups...)
	if s.Community != nil {
		groups = append(groups, policyGroup{Name: "Community mitigations", Rules: s.Community.Rules})
	}
	return groups
}
func effectivePolicyGroups(s policySpec) []policyGroup {
	if s.Community == nil {
		return s.Groups
	}
	selected, existing := map[int64]bool{}, map[int64]bool{}
	if s.Community.Enabled {
		for _, r := range s.Community.Rules {
			selected[r.RuleID] = true
		}
	}
	groups := []policyGroup{}
	for _, group := range s.Groups {
		g := group
		g.Rules = []policyRule{}
		for _, r := range group.Rules {
			if r.Feed == nil || selected[r.RuleID] {
				g.Rules = append(g.Rules, r)
			}
			if r.Feed != nil {
				existing[r.RuleID] = true
			}
		}
		groups = append(groups, g)
	}
	extra := policyGroup{Name: "Community mitigations", Rules: []policyRule{}}
	if s.Community.Enabled {
		for _, r := range s.Community.Rules {
			if !existing[r.RuleID] {
				extra.Rules = append(extra.Rules, r)
			}
		}
	}
	return append(groups, extra)
}
func (a *App) normalizeCommunity(ctx context.Context, tx pgx.Tx, input *policyCommunityInput, frozen map[int64]policyRule) (*policyCommunity, error) {
	if input == nil {
		return nil, nil
	}
	if len(input.RuleIDs) == 0 {
		input.RuleIDs = viewRuleIDs(input.Rules)
	}
	if len(input.RuleIDs) > 100 {
		return nil, refused("at most 100 community mitigations per policy", refusalProblem{Code: codeTooMany, Field: "spec.community_mitigations.rule_ids", Received: len(input.RuleIDs), Limit: maxLimit(100, "mitigations"), Hint: "select at most 100 community mitigations"})
	}
	technologies, e := normalizeCommunityTechnologies(input.Technologies)
	if e != nil {
		return nil, e
	}
	mode, e := normalizeCommunityMode(input.Mode)
	if e != nil {
		return nil, e
	}
	updateMode, e := normalizeCommunityUpdateMode(input.UpdateMode)
	if e != nil {
		return nil, e
	}
	out := &policyCommunity{Enabled: input.Enabled, Mode: mode, UpdateMode: updateMode, Technologies: technologies, Rules: []policyRule{}}
	seen := map[int64]bool{}
	for n, id := range input.RuleIDs {
		if id < 1 || seen[id] {
			return nil, refused("select each community mitigation only once", refusalProblem{Code: codeDuplicate, Field: fmt.Sprintf("spec.community_mitigations.rule_ids[%d]", n), Received: id, Hint: "list each community mitigation id once"})
		}
		seen[id] = true
		rule, ok := frozen[id]
		if !ok {
			var e error
			rule, e = a.readPolicyLibraryRule(ctx, tx, id)
			if e != nil {
				return nil, e
			}
		}
		if rule.Feed == nil {
			return nil, refused("community selections must reference catalogue rules", refusalProblem{Code: codeInvalidValue, Field: "spec.community_mitigations.rule_ids", Received: id, Hint: "use a community rule id from the catalogue"})
		}
		out.Rules = append(out.Rules, rule)
	}
	if out.UpdateMode == "follow" {
		feedID, rules, e := officialCommunityRules(ctx, tx)
		if e != nil {
			return nil, e
		}
		if feedID != 0 {
			// A follow-mode operator may keep official rules out of the
			// policy; the deselection persists across syncs instead of being
			// silently resurrected.
			deselected := map[int64]bool{}
			for _, rule := range rules {
				deselected[rule.RuleID] = true
			}
			for _, id := range input.RuleIDs {
				delete(deselected, id)
			}
			out.Deselected = []int64{}
			for id := range deselected {
				out.Deselected = append(out.Deselected, id)
			}
			sort.Slice(out.Deselected, func(i, j int) bool { return out.Deselected[i] < out.Deselected[j] })
			out.Rules = followedCommunityRules(out.Rules, feedID, rules, deselected)
		}
	}
	if input.Enabled && len(out.Rules) == 0 {
		return nil, refused("select at least one community mitigation", refusalProblem{Code: codeMissingField, Field: "spec.community_mitigations.rule_ids", Hint: "select at least one community mitigation id, or disable community mitigations"})
	}
	return out, nil
}
func communitySelection(ctx context.Context, tx pgx.Tx) (*policyCommunity, error) {
	rows, e := tx.Query(ctx, "SELECT id FROM rule_catalog WHERE available AND feed_id=(SELECT feed_id FROM built_in_rule_feeds WHERE key='aegis-community') ORDER BY id LIMIT 101")
	if e != nil {
		return nil, e
	}
	ids := []int64{}
	for rows.Next() {
		var id int64
		if e = rows.Scan(&id); e != nil {
			rows.Close()
			return nil, e
		}
		ids = append(ids, id)
	}
	e = rows.Err()
	rows.Close()
	if e != nil {
		return nil, e
	}
	return (&App{}).normalizeCommunity(ctx, tx, &policyCommunityInput{Enabled: len(ids) > 0, RuleIDs: ids, UpdateMode: "follow"}, nil)
}

// Bundle the shipped feed so the baseline is protected before the first network
// sync. Never reset a downloaded catalogue or recreate a deleted subscription.
func seedCommunityCatalogue(ctx context.Context, tx pgx.Tx) error {
	var id *int64
	var revision int
	e := tx.QueryRow(ctx, "SELECT b.feed_id,coalesce(f.manifest_revision,0) FROM built_in_rule_feeds b LEFT JOIN rule_feeds f ON f.id=b.feed_id WHERE b.key='aegis-community'").Scan(&id, &revision)
	if e != nil {
		return e
	}
	if id == nil || revision != 0 {
		return nil
	}
	raw, e := community.Files.ReadFile("release.json")
	if e != nil {
		return e
	}
	base, e := feedURL(communityFeedURL)
	if e != nil {
		return e
	}
	manifest, e := parseRuleManifest(raw, base)
	if e != nil {
		return e
	}
	raw, e = community.Files.ReadFile(manifest.Package.Path)
	if e != nil {
		return e
	}
	candidates, detections, e := parseCataloguePackage(ctx, manifest, raw)
	if e != nil {
		return e
	}
	if _, e = tx.Exec(ctx, "SELECT version FROM config_version WHERE id FOR UPDATE"); e != nil {
		return e
	}
	// The bundled baseline ships inside the image and is build-bounded; it is
	// the initial state, not network-driven growth, so it seeds without the
	// growth caps. Every later network sync enforces them.
	if _, e := commitCatalogue(ctx, tx, catalogueCommit{ID: *id, Manifest: manifest, Items: candidates, Detections: detections}); e != nil {
		return e
	}
	return nil
}
