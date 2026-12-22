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
	old := a.active.Load()
	for _, shadow := range next.canaries {
		options := shadow.ManagedOptions
		if options.Mode == "off" || options.Mode == "" {
			continue
		}
		set, ok := next.managedSets[options.SetID]
		if !ok {
			var e error
			set, e = readSignatureSet(ctx, tx, options.SetID)
			if e != nil {
				return e
			}
			next.managedSets[set.ID] = set
		}
		key := managedRuntimeKey(options)
		if options.DetectionPack {
			if pack == nil {
				loaded, e := loadDetectionPack(ctx, tx)
				if e != nil {
					return e
				}
				pack = &loaded
			}
			key += "+" + pack.Digest
		}
		runtime := next.managedWAFs[key]
		if runtime == nil && old != nil {
			runtime = old.managedWAFs[key]
		}
		if runtime == nil {
			if len(next.managedWAFs) >= a.managedEngineLimit() {
				return fmt.Errorf("at most %d active managed signature configurations per replica", a.managedEngineLimit())
			}
			var e error
			if options.DetectionPack && pack != nil {
				runtime, e = compileManagedSignaturesWithPack(set, options, *pack)
			} else {
				runtime, e = compileManagedSignatures(set, options)
			}
			if e != nil {
				return e
			}
		}
		next.managedWAFs[key] = runtime
		shadow.Managed = runtime
	}
	return nil
}
