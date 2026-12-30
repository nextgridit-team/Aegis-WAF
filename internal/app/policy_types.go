package app

import (
	"net/netip"
)

type policyRule struct {
	Feed   *policyFeedRule `json:"feed,omitempty"`
	RuleID int64           `json:"rule_id"`
	Spec   RuleSpec        `json:"spec"`
}
type policyGroup struct {
	Name       string       `json:"name"`
	PathPrefix string       `json:"path_prefix"`
	Methods    []string     `json:"methods"`
	Rules      []policyRule `json:"rules"`
}
type policySpec struct {
	ConnectionLimits      *connectionLimitSettings `json:"connection_limits,omitempty"`
	Websocket             *websocketSettings       `json:"websocket,omitempty"`
	Community             *policyCommunity         `json:"community_mitigations,omitempty"`
	ClientRisk            *clientRiskSettings      `json:"client_risk,omitempty"`
	FieldLearning         *fieldLearningSettings   `json:"field_learning,omitempty"`
	BotIntelligence       *botIntelligenceSettings `json:"bot_intelligence,omitempty"`
	Deception             *deceptionSettings       `json:"deception,omitempty"`
	DeceptionActions      *deceptionActionSettings `json:"deception_actions,omitempty"`
	BotChallenge          botChallengeSettings     `json:"bot_challenge"`
	NetworkAccess         networkAccessSettings    `json:"network_access"`
	ManagedSignatures     managedSignatureOptions  `json:"managed_signatures"`
	EndpointRates         []endpointRateRule       `json:"endpoint_rates,omitempty"`
	Name                  string                   `json:"name"`
	Description           string                   `json:"description"`
	Mode                  string                   `json:"mode"`
	FloodEnabled          bool                     `json:"flood_enabled"`
	BotEnabled            bool                     `json:"bot_enabled"`
	BlockEmptyUA          bool                     `json:"block_empty_user_agent"`
	RequestsPerSecond     int                      `json:"requests_per_second"`
	Burst                 int                      `json:"burst"`
	SiteRequestsPerSecond int                      `json:"site_requests_per_second"`
	SiteBurst             int                      `json:"site_burst"`
	Groups                []policyGroup            `json:"groups"`
}
type policyGroupInput struct {
	Name       string   `json:"name"`
	PathPrefix string   `json:"path_prefix"`
	Methods    []string `json:"methods"`
	RuleIDs    []int64  `json:"rule_ids"`
	// Rules accepts the read view's expanded `rules` array verbatim so a
	// GET spec round-trips: rule_ids are derived from its rule_id entries
	// when rule_ids itself is not supplied. Entry contents beyond rule_id
	// are read-only echo; snapshots are re-resolved from the library.
	Rules []policyRule `json:"rules,omitempty"`
}
type policySpecInput struct {
	ConnectionLimits      *connectionLimitSettings `json:"connection_limits,omitempty"`
	Websocket             *websocketSettings       `json:"websocket,omitempty"`
	Community             *policyCommunityInput    `json:"community_mitigations,omitempty"`
	ClientRisk            *clientRiskSettings      `json:"client_risk,omitempty"`
	FieldLearning         *fieldLearningSettings   `json:"field_learning,omitempty"`
	BotIntelligence       *botIntelligenceSettings `json:"bot_intelligence,omitempty"`
	Deception             *deceptionSettingsInput  `json:"deception,omitempty"`
	DeceptionActions      *deceptionActionSettings `json:"deception_actions,omitempty"`
	BotChallenge          botChallengeSettings     `json:"bot_challenge"`
	NetworkAccess         networkAccessSettings    `json:"network_access"`
	ManagedSignatures     managedSignatureOptions  `json:"managed_signatures"`
	EndpointRates         []endpointRateRuleInput  `json:"endpoint_rates,omitempty"`
	Name                  string                   `json:"name"`
	Description           string                   `json:"description"`
	Mode                  string                   `json:"mode"`
	FloodEnabled          bool                     `json:"flood_enabled"`
	BotEnabled            bool                     `json:"bot_enabled"`
	BlockEmptyUA          bool                     `json:"block_empty_user_agent"`
	RequestsPerSecond     int                      `json:"requests_per_second"`
	Burst                 int                      `json:"burst"`
	SiteRequestsPerSecond int                      `json:"site_requests_per_second"`
	SiteBurst             int                      `json:"site_burst"`
	Groups                []policyGroupInput       `json:"groups"`
}
type policyAssignment struct {
	SiteID      int64    `json:"site_id"`
	SourceCIDRs []string `json:"source_cidrs"`
	Priority    int      `json:"priority"`
}
type policyInput struct {
	Spec           policySpecInput    `json:"spec"`
	Applications   []policyAssignment `json:"applications"`
	Revision       int64              `json:"revision"`
	RefreshRules   bool               `json:"refresh_rules"`
	RefreshRuleIDs []int64            `json:"refresh_rule_ids,omitempty"`
	RuleUpdates    []policyRuleUpdate `json:"rule_updates,omitempty"`
}

// policyRuleUpdate is one rule-library change carried inline in a policy save
// (#555). The save stores the new rule specification and refreshes the
// policy's snapshot of that rule in the same transaction, so editing a rule
// and publishing it into a policy is one candidate, one transaction and one
// simulation receipt. The save must also refresh the rule (refresh_rule_ids
// naming it or refresh_rules:true) and select it in a rule group.
type policyRuleUpdate struct {
	RuleID int64    `json:"rule_id"`
	Spec   RuleSpec `json:"spec"`
}
type policyView struct {
	ID           int64              `json:"id"`
	Revision     int64              `json:"revision"`
	Spec         policySpec         `json:"spec"`
	Applications []policyAssignment `json:"applications"`
}
type compiledPolicyBinding struct {
	ManagedOptions managedSignatureOptions
	// ManagedKey/ManagedSet name the shared engine this binding resolves at
	// request time (issue #236): the engine compiles on first use through the
	// replica's engine cache and is shared by every policy whose options
	// carry the same key. ManagedSet points into the snapshot's set map.
	ManagedKey string
	ManagedSet *signatureSet
	// DeceptionActions carries the policy's validated deception action
	// settings and, once wireDeceptionActions has run, the divert proxy
	// built from the site's forwarding machinery. Nil when the policy
	// configures no deception actions.
	DeceptionActions *compiledDeceptionActions
	// canaries is the binding's canary hash set: SHA-256 of each minted
	// canonical value to the credential it names. Nil when the scope's
	// policies carry none, which skips the stage entirely.
	canaries map[[32]byte]canaryRef
	// Contributors lists every policy stacked in this binding's scope, in
	// composition order; ID, Revision and Name mirror the lead (first)
	// contributor. Single-policy scopes carry one contributor.
	Contributors []composedPolicyRef
	ID, Revision int64
	Name         string
	Priority     int
	CIDRs        []netip.Prefix
	Rules        []compiledRule
	Protection   *protectionPolicy
}

// policySaveResult is one policy write's outcome: the stored policy id, the
// revision this write produced, the prior revision a rollback can return to
// (nil on create), the assignments it stored, the resulting protection status
// of the covered applications, and the top-level spec fields that differed
// from the previous revision (nil on create).
type policySaveResult struct {
	ID               int64
	Revision         int64
	PriorRevision    *int64
	Changed          []string
	Applications     []policyAssignment
	ProtectionStatus []protectionApplication
	Warnings         []string
}

// policySavePrior carries the stored state one policy save builds on: the
// prior spec and raw JSON, the stored frozen rule snapshots, and the snapshot
// map the incoming spec resolves through (which refresh input may narrow).
type policySavePrior struct {
	id                  int64
	spec                policySpec
	raw                 []byte
	frozen, priorFrozen map[int64]policyRule
	hasPrior            bool
}

// policySaveRecord carries the values recordPolicySave persists after a
// policy row and its assignments are stored.
type policySaveRecord struct {
	id    int64
	spec  policySpec
	prior policySavePrior
	actor string
}
