package app

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5"
)

// The canary snapshot section (issue #225, stage 1). The shadow carries the
// pending revision's managed-signature configuration: the dual evaluation
// compares the managed decision (blocked or not, and the rule IDs) of the
// active and the pending revision on the same request. Flood, bot and network
// decisions are NOT re-evaluated — they consume shared state (rate budgets)
// and would skew live traffic; that boundary is documented in the management
// API reference and the canary state endpoint names it.

// canaryShadow is one open canary as the snapshot serves it.
type canaryShadow struct {
	PolicyID        int64
	PriorRevision   int64
	PendingRevision int64
	WindowEnd       time.Time
	AutoPromote     bool
	ManagedOptions  managedSignatureOptions
	// ManagedKey names the shared managed-signature engine the pending
	// revision's options compile to and ManagedSet is the signature set they
	// were validated against (the merged detection pack set when
	// DetectionPack is on). The snapshot never holds the compiled engine: the
	// replica's engine cache compiles it on first use and shares it with
	// every binding on the same key, so a canary that matches the active
	// policy's managed configuration compiles nothing. An empty key means
	// the pending revision inspects nothing and the shadow records no sample.
	ManagedKey string
	ManagedSet *signatureSet
	// Rules is the pending revision's compiled policy rule set (the
	// policy-rules dimension, #356) for an application without its own
	// technology labels, and SiteRules holds the set compiled for each
	// application that carries its own; RulesReady says whether they
	// compiled: a revision whose rules cannot compile keeps the canary open
	// with no rule sampling instead of failing the snapshot.
	Rules      []compiledRule
	SiteRules  map[int64][]compiledRule
	RulesReady bool
	// dropped counts comparisons the recorder could not persist because its
	// buffer was full; the state endpoint reports it beside the samples.
	dropped atomic.Uint64
}

// loadCanaries reads every open canary and resolves its pending revision's
// managed-signature options. The set and the shared-engine key are resolved
// afterwards by attachCanaryEngines, which shares keys by options hash: a
// canary whose managed configuration matches the active policy's evaluates on
// the active policy's engine.
func (a *App) loadCanaries(ctx context.Context, tx pgx.Tx, next *snapshot) error {
	next.canaries = map[int64]*canaryShadow{}
	rows, e := tx.Query(ctx, "SELECT c.policy_id,c.prior_revision,c.pending_revision,c.window_end,c.auto_promote,r.spec FROM policy_canaries c JOIN policy_revisions r ON r.policy_id=c.policy_id AND r.revision=c.pending_revision WHERE c.status='canary'")
	if e != nil {
		return e
	}
	defer rows.Close()
	for rows.Next() {
		var shadow canaryShadow
		var raw []byte
		if e := rows.Scan(&shadow.PolicyID, &shadow.PriorRevision, &shadow.PendingRevision, &shadow.WindowEnd, &shadow.AutoPromote, &raw); e != nil {
			return e
		}
		var spec policySpec
		if e := json.Unmarshal(raw, &spec); e != nil {
			return e
		}
		options, e := normalizeManagedSignatures(spec.ManagedSignatures)
		if e != nil {
			return errors.New("canary pending revision holds an invalid managed-signature configuration")
		}
		shadow.ManagedOptions = effectiveManagedOptions(options, spec.Mode)
		shadow.Rules, shadow.RulesReady = canaryShadowRuleSet(spec, shadow.PolicyID, shadow.PendingRevision, nil, next.compilePool())
		if shadow.RulesReady {
			shadow.SiteRules, shadow.RulesReady = canaryShadowSiteRules(next, spec, shadow.PolicyID, shadow.PendingRevision)
		}
		if !shadow.RulesReady {
			slog.Warn("canary policy-rules shadow unavailable", "policy_id", shadow.PolicyID, "revision", shadow.PendingRevision)
		}
		next.canaries[shadow.PolicyID] = &shadow
	}
	return rows.Err()
}

// attachCanaryEngines validates each open canary's pending managed-signature
// options against its signature set and records the shared-engine key the same
// way loadManagedSignatures resolves a binding's: by options hash, with the
// detection pack digest joined when the pending revision asks for the pack.
// Nothing compiles here; the engine cache compiles on first use.
func (a *App) attachCanaryEngines(ctx context.Context, tx pgx.Tx, next *snapshot, pack *detectionPack) error {
	for _, shadow := range next.canaries {
		options := shadow.ManagedOptions
		if options.Mode == "off" || options.Mode == "" {
			continue
		}
		set, suffix, e := canaryResolvedSet(ctx, tx, next, pack, options)
		if e != nil {
			return e
		}
		// Validate against the resolved set exactly as a refresh resolves
		// an active binding: an unknown exclusion or scoped-exception rule
		// ID fails the refresh here, the same failure point the compile-time
		// validation owns for bindings.
		validated, e := validateManagedOptions(set, options)
		if e != nil {
			return e
		}
		shadow.ManagedOptions = validated
		shadow.ManagedKey = managedEngineKey(validated) + suffix
		shadow.ManagedSet = &set
	}
	return nil
}

// canaryResolvedSet returns the signature set the pending revision's options
// validate against, with the key suffix that keeps pack revisions apart: the
// merged detection pack set when DetectionPack is on and the pack carries
// files.
func canaryResolvedSet(ctx context.Context, tx pgx.Tx, next *snapshot, pack *detectionPack, options managedSignatureOptions) (signatureSet, string, error) {
	set, e := canarySignatureSet(ctx, tx, next, options.SetID)
	if e != nil || !options.DetectionPack {
		return set, "", e
	}
	if pack == nil {
		loaded, e := loadDetectionPack(ctx, tx)
		if e != nil {
			return set, "", e
		}
		pack = &loaded
	}
	if len(pack.Files) == 0 {
		return set, "", nil
	}
	merged, ok := next.managedSets[set.ID+"+pack:"+pack.Digest]
	if !ok {
		merged, e = mergedDetectionSet(set, *pack)
		if e != nil {
			return set, "", e
		}
		next.managedSets[merged.ID] = merged
	}
	return merged, "+" + pack.Digest, nil
}

// canarySignatureSet returns the named signature set, reading and caching it
// when the snapshot has not loaded it yet.
func canarySignatureSet(ctx context.Context, tx pgx.Tx, next *snapshot, id string) (signatureSet, error) {
	if set, ok := next.managedSets[id]; ok {
		return set, nil
	}
	set, e := readSignatureSet(ctx, tx, id)
	if e != nil {
		return set, e
	}
	next.managedSets[set.ID] = set
	return set, nil
}

func init() { registerSnapshotSection(100, "canaries", (*App).loadCanaries) }
