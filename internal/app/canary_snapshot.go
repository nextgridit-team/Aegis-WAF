package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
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
	Managed         *managedSignatureRuntime
	// dropped counts comparisons the recorder could not persist because its
	// buffer was full; the state endpoint reports it beside the samples.
	dropped atomic.Uint64
}

// loadCanaries reads every open canary and compiles its pending revision's
// managed-signature options. The managed runtime is resolved afterwards by
// attachCanaryRuntimes, which shares runtimes by options hash: a canary whose
// managed configuration matches the active policy's adds no compile cost.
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
		next.canaries[shadow.PolicyID] = &shadow
	}
	return rows.Err()
}

// attachCanaryRuntimes resolves each open canary's managed runtime the same
// way loadManagedSignatures resolves the bindings': share by options hash and
// pack digest, reuse the previous snapshot's runtime when the key matches,
// and respect the per-replica managed engine limit.
func (a *App) attachCanaryRuntimes(ctx context.Context, tx pgx.Tx, next *snapshot, pack *detectionPack) error {
	for _, shadow := range next.canaries {
		shadow.Managed = a.inheritCanaryRuntime(next, shadow)
		if shadow.Managed != nil {
			continue
		}
		runtime, e := a.resolveCanaryRuntime(ctx, tx, next, shadow, pack)
		if e != nil {
			return e
		}
		shadow.Managed = runtime
	}
	return nil
}

// inheritCanaryRuntime reuses a runtime the previous snapshot or this
// snapshot already compiled for the shadow's options.
func (a *App) inheritCanaryRuntime(next *snapshot, shadow *canaryShadow) *managedSignatureRuntime {
	key := managedRuntimeKey(shadow.ManagedOptions)
	if runtime := next.managedWAFs[key]; runtime != nil {
		return runtime
	}
	if old := a.active.Load(); old != nil {
		return old.managedWAFs[key]
	}
	return nil
}

// resolveCanaryRuntime compiles or reuses one canary's managed runtime.
func (a *App) resolveCanaryRuntime(ctx context.Context, tx pgx.Tx, next *snapshot, shadow *canaryShadow, pack *detectionPack) (*managedSignatureRuntime, error) {
	options := shadow.ManagedOptions
	if options.Mode == "off" || options.Mode == "" {
		return nil, nil
	}
	set, e := canarySignatureSet(ctx, tx, next, options.SetID)
	if e != nil {
		return nil, e
	}
	key := managedRuntimeKey(options)
	if options.DetectionPack {
		digest, e := canaryPackDigest(ctx, tx, pack)
		if e != nil {
			return nil, e
		}
		key += "+" + digest
	}
	compiled, e := a.compileCanaryRuntime(ctx, tx, next, set, options)
	if e != nil {
		return nil, e
	}
	next.managedWAFs[key] = compiled
	return compiled, nil
}

// compileCanaryRuntime compiles one new managed runtime for a canary within
// the per-replica engine limit.
func (a *App) compileCanaryRuntime(ctx context.Context, tx pgx.Tx, next *snapshot, set signatureSet, options managedSignatureOptions) (*managedSignatureRuntime, error) {
	if len(next.managedWAFs) >= a.managedEngineLimit() {
		return nil, fmt.Errorf("at most %d active managed signature configurations per replica", a.managedEngineLimit())
	}
	if options.DetectionPack {
		loaded, e := loadDetectionPack(ctx, tx)
		if e != nil {
			return nil, e
		}
		return compileManagedSignaturesWithPack(set, options, loaded)
	}
	return compileManagedSignatures(set, options)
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

// canaryPackDigest returns the detection pack digest for the runtime cache
// key, loading the pack once when the caller has not.
func canaryPackDigest(ctx context.Context, tx pgx.Tx, pack *detectionPack) (string, error) {
	if pack == nil {
		loaded, e := loadDetectionPack(ctx, tx)
		if e != nil {
			return "", e
		}
		return loaded.Digest, nil
	}
	return pack.Digest, nil
}
