package app

// Configuration export/import with a tested restore path. The bundle is a
// portable, secret-free projection of deployment configuration: sites, public
// certificate chains, policies with revisions and assignments, custom rules,
// curated set references, rule feed selections, address objects and groups,
// per-site headers/protection/traffic settings, alert rules and the non-secret
// global settings. Private keys, ACME account keys, DNS credentials, provider
// credentials, notification channel payloads, rate-state passwords, agent key
// material, administrator rows and runtime state are never part of a bundle;
// the format states this in `secrets`.
//
// Import reuses the same validators the dashboard API applies (the normalize*
// and validate* helpers named per section below) so a crafted bundle cannot
// bypass validation, and it applies inside a single transaction guarded by
// config_version's write lock: a failure anywhere rolls the whole import back.
// The dry run executes the identical code path and rolls back instead of
// committing, so the reported diff is exactly the diff an apply would run.
//
// The bundle routes are deliberately absent from the MCP operation catalog:
// a bundle carries hostnames, policy shapes and address objects, so it is
// restricted to administrator sessions (issue #53's ownership note).

import (
	"encoding/json"
	"strings"
	"time"
)

const (
	// configBundleVersion is the version this deployment exports. Version 2
	// adds the per-site access_required marker so a restore can tell that an
	// application relied on its login gate (#410). Version 3 adds the
	// per-site sign-in exceptions, so a restore knows which open paths the
	// source application had. Version 1 and 2 bundles still import: version 2
	// carries the marker only, and version 1 carries neither.
	configBundleVersion    = 3
	configBundleMinVersion = 1
	configBundleSecrets    = "excluded"
	configImportBodyLimit  = 32 << 20
)

type configBundle struct {
	BundleVersion int    `json:"bundle_version"`
	SchemaVersion int    `json:"schema_version"`
	GeneratedAt   string `json:"generated_at"`
	Secrets       string `json:"secrets"`

	AddressObjects []exportAddressObject `json:"address_objects"`
	AddressGroups  []exportAddressGroup  `json:"address_groups"`
	Certificates   []exportCertificate   `json:"certificates"`
	SignatureSets  []exportSignatureSet  `json:"signature_sets"`
	Sites          []exportSite          `json:"sites"`
	Rules          []exportRule          `json:"rules"`
	Policies       []exportPolicy        `json:"policies"`
	RuleFeeds      []exportRuleFeed      `json:"rule_feeds"`
	AlertRules     []exportAlertRule     `json:"alert_rules"`
	Settings       *exportSettings       `json:"settings"`
}

type exportAddressObject struct {
	ID          int64  `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description"`
	Value       string `json:"value"`
	IsLocal     bool   `json:"is_local"`
}

type exportAddressGroup struct {
	ID          int64    `json:"id"`
	Name        string   `json:"name"`
	Description string   `json:"description"`
	Objects     []string `json:"objects"`
}

type exportCertificate struct {
	Name            string     `json:"name"`
	Origin          string     `json:"origin"`
	Domains         []string   `json:"domains"`
	ChainPEM        string     `json:"chain_pem"`
	Issuer          string     `json:"issuer"`
	NotBefore       *time.Time `json:"not_before"`
	NotAfter        *time.Time `json:"not_after"`
	ChallengeType   string     `json:"challenge_type"`
	RenewBeforeDays *int       `json:"renew_before_days"`
}

type exportSignatureSet struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Version   string `json:"version"`
	Digest    string `json:"digest"`
	RuleCount int    `json:"rule_count"`
}

type exportSite struct {
	Name             string                       `json:"name"`
	Hostnames        []string                     `json:"hostnames"`
	Technologies     []string                     `json:"technologies,omitempty"`
	Upstream         string                       `json:"upstream"`
	Certificate      string                       `json:"certificate"`
	AccessRequired   bool                         `json:"access_required,omitempty"`
	AccessExceptions []applicationAccessException `json:"access_exceptions"`
	RedirectHTTPS    bool                         `json:"redirect_https"`
	PreserveHost     bool                         `json:"preserve_host"`
	Enabled          bool                         `json:"enabled"`
	TrafficProfile   string                       `json:"traffic_profile"`
	StreamWindow     int                          `json:"stream_window_bytes"`
	UpstreamTLS      json.RawMessage              `json:"upstream_tls"`
	BlockTitle       string                       `json:"block_title"`
	BlockContact     string                       `json:"block_contact"`
	BlockReference   string                       `json:"block_reference"`
	Headers          json.RawMessage              `json:"headers"`
	Protection       json.RawMessage              `json:"protection"`
	Traffic          json.RawMessage              `json:"traffic"`
	Declarations     json.RawMessage              `json:"declarations,omitempty"`
}

// exportRule carries the source rule ID so policy specs (which reference rules
// by ID) can be remapped onto the IDs the import creates.
type exportRule struct {
	ID        int64           `json:"id"`
	Site      string          `json:"site"`
	Spec      json.RawMessage `json:"spec"`
	Enabled   bool            `json:"enabled"`
	ExpiresAt *time.Time      `json:"expires_at"`
}

type exportPolicyAssignment struct {
	Site        string   `json:"site"`
	SourceCIDRs []string `json:"source_cidrs"`
	Priority    int      `json:"priority"`
}

type exportPolicyRevision struct {
	Revision int64           `json:"revision"`
	Spec     json.RawMessage `json:"spec"`
	Actor    string          `json:"actor"`
	At       time.Time       `json:"at"`
}

type exportPolicy struct {
	Spec        json.RawMessage          `json:"spec"`
	Revision    int64                    `json:"revision"`
	BuiltIn     string                   `json:"built_in"`
	Assignments []exportPolicyAssignment `json:"assignments"`
	Revisions   []exportPolicyRevision   `json:"revisions"`
}

type exportRuleFeed struct {
	Name    string `json:"name"`
	URL     string `json:"url"`
	Site    string `json:"site"`
	BuiltIn string `json:"built_in"`
}

type exportAlertRule struct {
	Name              string   `json:"name"`
	Enabled           bool     `json:"enabled"`
	Kind              string   `json:"kind"`
	Site              string   `json:"site"`
	Threshold         int      `json:"threshold"`
	CriticalThreshold int      `json:"critical_threshold,omitempty"`
	WindowMinutes     int      `json:"window_minutes"`
	CooldownMinutes   int      `json:"cooldown_minutes"`
	FollowsRenewal    bool     `json:"follows_renewal,omitempty"`
	Channels          []string `json:"channels"`
}

type exportSettings struct {
	LogRetentionHours   *int              `json:"log_retention_hours"`
	AuditRetentionHours *int              `json:"audit_retention_hours"`
	RateState           json.RawMessage   `json:"rate_state"`
	AIProvider          *exportAIProvider `json:"ai_provider"`
	AgentAccessEnabled  *bool             `json:"agent_access_enabled"`
	LocalPublicIP       string            `json:"local_public_ip"`
	GeoSources          []exportGeoSource `json:"geo_sources"`
}

type exportAIProvider struct {
	BaseURL string   `json:"base_url"`
	Model   string   `json:"model"`
	Models  []string `json:"models"`
}

type exportGeoSource struct {
	Kind     string `json:"kind"`
	Enabled  bool   `json:"enabled"`
	AutoSync bool   `json:"auto_sync"`
}

type importChange struct {
	Section string `json:"section"`
	Action  string `json:"action"` // create, update or skip
	Name    string `json:"name"`
	Detail  string `json:"detail,omitempty"`
}

type importReport struct {
	DryRun   bool              `json:"dry_run"`
	Changes  []importChange    `json:"changes"`
	Summary  map[string][3]int `json:"summary"`
	Warnings []string          `json:"warnings,omitempty"`
	// Recovery lists every restored application left disabled with missing
	// security dependencies and how to restore each one (#410).
	Recovery []importRecovery `json:"recovery,omitempty"`
}

// importRecovery is one application's recovery checklist in an import result.
type importRecovery struct {
	Site    string               `json:"site"`
	Missing []recoveryDependency `json:"missing"`
}

func (rep *importReport) record(section, action, name, detail string) {
	rep.Changes = append(rep.Changes, importChange{Section: section, Action: action, Name: name, Detail: detail})
	counts := rep.Summary[section]
	switch action {
	case "create":
		counts[0]++
	case "update":
		counts[1]++
	case "skip":
		counts[2]++
	}
	rep.Summary[section] = counts
}

func (rep *importReport) warn(message string) {
	rep.Warnings = append(rep.Warnings, message)
}

// recordRecovery adds one application's missing-dependency checklist to the
// import result.
func (rep *importReport) recordRecovery(site string, missing []recoveryDependency) {
	rep.Recovery = append(rep.Recovery, importRecovery{Site: site, Missing: missing})
}

// present reports whether an exported optional JSON section carries data:
// absent sections marshal to a literal "null" that must be treated as absent.
func present(raw json.RawMessage) bool {
	trimmed := strings.TrimSpace(string(raw))
	return len(trimmed) > 0 && trimmed != "null"
}

// buildConfigBundle reads deployment configuration into a secret-free bundle
// under a repeatable-read snapshot so cross-section references stay coherent.
