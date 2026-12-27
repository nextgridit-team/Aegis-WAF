package app

import (
	"context"
	"encoding/json"
	"errors"
	"strconv"

	"github.com/jackc/pgx/v5"
)

const (
	baselinePolicyKey        = "baseline-protection"
	baselineObservePolicyKey = "baseline-protection-observe"
)

type baselineVariant struct {
	key         string
	name        string
	mode        string
	description string
}

var baselineVariants = []baselineVariant{
	{key: baselinePolicyKey, name: "Baseline protection", mode: "block", description: "Included OWASP CRS request protection with the Aegis detection pack (NoSQL operators, LDAP filters, mail header and command injection, template/SSI injection, modern XSS variants): Block, paranoia level 1, anomaly threshold 5, 1 MiB request-body limit. Bot and flood controls are off until tuned for the application. Assign explicitly; existing applications are not changed."},
	{key: baselineObservePolicyKey, name: "Baseline protection (Observe)", mode: "observe", description: "Included OWASP CRS request protection with the Aegis detection pack (NoSQL operators, LDAP filters, mail header and command injection, template/SSI injection, modern XSS variants): Observe, paranoia level 1, anomaly threshold 5, 1 MiB request-body limit. Matches are recorded without blocking; bot and flood controls are off until tuned for the application. Assigned by default to new applications; existing applications are not changed."},
}

// Initialization is serialized by the schema advisory lock. The marker survives
// deletion, so an administrator's edits/deletion are never undone on restart.
func seedBaselinePolicy(ctx context.Context, tx pgx.Tx) error {
	// Keep the bundled set row available after every upgrade, so existing
	// policies can show the older-set notice and switch to it without a
	// separate load step. Loading a set changes no policy.
	if _, e := ensureBundledSignatureSetRow(ctx, tx); e != nil {
		return e
	}
	for _, variant := range baselineVariants {
		if e := provisionBaselineVariant(ctx, tx, variant); e != nil {
			return e
		}
	}
	if e := upgradeBaselineCommunity(ctx, tx); e != nil {
		return e
	}
	return upgradeBaselineDetectionPack(ctx, tx)
}

func provisionBaselineVariant(ctx context.Context, tx pgx.Tx, variant baselineVariant) error {
	var seeded bool
	if e := tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM built_in_policies WHERE key=$1)", variant.key).Scan(&seeded); e != nil {
		return e
	}
	if seeded {
		return nil
	}
	return seedBaselineVariant(ctx, tx, variant)
}

func seedBaselineVariant(ctx context.Context, tx pgx.Tx, variant baselineVariant) error {
	if _, e := tx.Exec(ctx, "SELECT version FROM config_version WHERE id FOR UPDATE"); e != nil {
		return e
	}
	set, e := ensureBundledSignatureSetRow(ctx, tx)
	if e != nil {
		return e
	}
	spec, e := baselinePolicySpec(ctx, tx, variant, set)
	if e != nil {
		return e
	}
	raw, e := json.Marshal(spec)
	if e != nil {
		return e
	}
	id, e := insertBuiltInPolicy(ctx, tx, variant.key, raw)
	if e != nil {
		return e
	}
	if e = audit(ctx, tx, "system", "policy.baseline_created", strconv.FormatInt(id, 10)); e != nil {
		return e
	}
	_, e = tx.Exec(ctx, "UPDATE config_version SET version=version+1 WHERE id")
	return e
}

func ensureBundledSignatureSetRow(ctx context.Context, tx pgx.Tx) (signatureSet, error) {
	set, e := bundledSignatureSet()
	if e != nil {
		return set, e
	}
	files, e := json.Marshal(set.Files)
	if e != nil {
		return set, e
	}
	_, e = tx.Exec(ctx, "INSERT INTO signature_sets(id,name,version,digest,rule_count,files) VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT(id) DO NOTHING", set.ID, set.Name, set.Version, set.Digest, set.RuleCount, files)
	return set, e
}

func insertBuiltInPolicy(ctx context.Context, tx pgx.Tx, key string, raw []byte) (int64, error) {
	var id int64
	if e := tx.QueryRow(ctx, "INSERT INTO policies(spec) VALUES($1) RETURNING id", raw).Scan(&id); e != nil {
		return 0, e
	}
	if _, e := tx.Exec(ctx, "INSERT INTO policy_revisions(policy_id,revision,spec,actor) VALUES($1,1,$2,'system')", id, raw); e != nil {
		return 0, e
	}
	if _, e := tx.Exec(ctx, "INSERT INTO built_in_policies(key,policy_id) VALUES($1,$2)", key, id); e != nil {
		return 0, e
	}
	return id, nil
}

func baselinePolicySpec(ctx context.Context, tx pgx.Tx, variant baselineVariant, set signatureSet) (policySpec, error) {
	spec := policySpec{Name: variant.name, Description: variant.description, Mode: variant.mode, ManagedSignatures: managedSignatureOptions{SetID: set.ID, Mode: variant.mode, DetectionPack: true, Paranoia: 1, Threshold: 5, BodyLimit: 1 << 20, Exclusions: []int{}}, RequestsPerSecond: 20, Burst: 60, SiteRequestsPerSecond: 1000, SiteBurst: 2000, Groups: []policyGroup{}}
	var e error
	if spec.Community, e = communitySelection(ctx, tx); e != nil {
		return spec, e
	}
	spec.Description += " Recommended community mitigations are enabled; review compatibility and select All available for the full catalogue."
	if spec.BotChallenge, e = normalizeBotChallenge(spec.BotChallenge); e != nil {
		return spec, e
	}
	if spec.ManagedSignatures, e = normalizeManagedSignatures(spec.ManagedSignatures); e != nil {
		return spec, e
	}
	return spec, nil
}

type baselinePolicyRow struct {
	id       int64
	revision int64
	raw      []byte
}

// baselineFieldRows returns the baseline policy rows of both variants that
// do not yet carry the named JSON field, ordered by id.
func baselineFieldRows(ctx context.Context, tx pgx.Tx, predicate string) ([]baselinePolicyRow, error) {
	rows, e := tx.Query(ctx, "SELECT p.id,p.revision,p.spec FROM policies p JOIN built_in_policies b ON b.policy_id=p.id WHERE b.key IN ($1,$2) AND "+predicate+" ORDER BY p.id FOR UPDATE OF p", baselinePolicyKey, baselineObservePolicyKey)
	if e != nil {
		return nil, e
	}
	out := []baselinePolicyRow{}
	for rows.Next() {
		var row baselinePolicyRow
		if e = rows.Scan(&row.id, &row.revision, &row.raw); e != nil {
			rows.Close()
			return nil, e
		}
		out = append(out, row)
	}
	e = rows.Err()
	rows.Close()
	return out, e
}

// Upgrade only the absent feature field once; retain all other settings and
// assignments, and never re-enable a subsequently disabled selection.
func upgradeBaselineCommunity(ctx context.Context, tx pgx.Tx) error {
	if _, e := tx.Exec(ctx, "SELECT version FROM config_version WHERE id FOR UPDATE"); e != nil {
		return e
	}
	policies, e := baselineFieldRows(ctx, tx, "NOT p.spec ? 'community_mitigations'")
	if e != nil {
		return e
	}
	for _, policy := range policies {
		if e = upgradeBaselineCommunityPolicy(ctx, tx, policy); e != nil {
			return e
		}
	}
	return nil
}

func upgradeBaselineCommunityPolicy(ctx context.Context, tx pgx.Tx, policy baselinePolicyRow) error {
	var spec policySpec
	if e := json.Unmarshal(policy.raw, &spec); e != nil {
		return e
	}
	action, e := baselineCommunityChoice(ctx, tx, policy.id, &spec)
	if e != nil {
		return e
	}
	if e = validatePolicySpec(spec); e != nil {
		return e
	}
	raw, e := json.Marshal(spec)
	if e != nil {
		return e
	}
	return writeBaselineUpgrade(ctx, tx, policy, raw, action)
}

// baselineCommunityChoice selects the shipped community rules or the empty
// disabled block when the customized baseline would exceed an execution cap.
func baselineCommunityChoice(ctx context.Context, tx pgx.Tx, policyID int64, spec *policySpec) (string, error) {
	community, e := communitySelection(ctx, tx)
	if e != nil {
		return "", e
	}
	spec.Community = community
	disabled := &policyCommunity{Enabled: false, Mode: "inherit", Rules: []policyRule{}}
	if policyRuleCount(*spec) > 100 {
		spec.Community = disabled
		return "policy.baseline_community_capacity", nil
	}
	if capacityErr := checkAssignedRuleCapacity(ctx, tx, policyID, spec); capacityErr != nil {
		var api apiError
		if !errors.As(capacityErr, &api) || api.status != 409 {
			return "", capacityErr
		}
		spec.Community = disabled
		return "policy.baseline_community_capacity", nil
	}
	return "policy.baseline_community_enabled", nil
}

func writeBaselineUpgrade(ctx context.Context, tx pgx.Tx, policy baselinePolicyRow, raw []byte, action string) error {
	if _, e := tx.Exec(ctx, "UPDATE policies SET spec=$2,revision=revision+1 WHERE id=$1", policy.id, raw); e != nil {
		return e
	}
	if _, e := tx.Exec(ctx, "INSERT INTO policy_revisions(policy_id,revision,spec,actor) VALUES($1,$2,$3,'system')", policy.id, policy.revision+1, raw); e != nil {
		return e
	}
	if e := audit(ctx, tx, "system", action, strconv.FormatInt(policy.id, 10)); e != nil {
		return e
	}
	_, e := tx.Exec(ctx, "UPDATE config_version SET version=version+1 WHERE id")
	return e
}

// Enable the shipped detection pack for pre-existing baselines exactly once:
// the spec gains the detection_pack field the first boot after the upgrade, and
// an operator who turns it off afterwards keeps that choice (the marker is the
// field's presence, mirroring upgradeBaselineCommunity).
func upgradeBaselineDetectionPack(ctx context.Context, tx pgx.Tx) error {
	if _, e := tx.Exec(ctx, "SELECT version FROM config_version WHERE id FOR UPDATE"); e != nil {
		return e
	}
	policies, e := baselineFieldRows(ctx, tx, "NOT p.spec->'managed_signatures' ? 'detection_pack'")
	if e != nil {
		return e
	}
	for _, policy := range policies {
		if e = upgradeBaselineDetectionPackPolicy(ctx, tx, policy); e != nil {
			return e
		}
	}
	return nil
}

func upgradeBaselineDetectionPackPolicy(ctx context.Context, tx pgx.Tx, policy baselinePolicyRow) error {
	var spec policySpec
	if e := json.Unmarshal(policy.raw, &spec); e != nil {
		return e
	}
	spec.ManagedSignatures.DetectionPack = true
	if e := validatePolicySpec(spec); e != nil {
		return e
	}
	raw, e := json.Marshal(spec)
	if e != nil {
		return e
	}
	if _, e = tx.Exec(ctx, "UPDATE policies SET spec=$2,revision=revision+1 WHERE id=$1", policy.id, raw); e != nil {
		return e
	}
	if _, e = tx.Exec(ctx, "INSERT INTO policy_revisions(policy_id,revision,spec,actor) VALUES($1,$2,$3,'system')", policy.id, policy.revision+1, raw); e != nil {
		return e
	}
	if e = audit(ctx, tx, "system", "policy.baseline_detection_pack_enabled", strconv.FormatInt(policy.id, 10)); e != nil {
		return e
	}
	_, e = tx.Exec(ctx, "UPDATE config_version SET version=version+1 WHERE id")
	return e
}
