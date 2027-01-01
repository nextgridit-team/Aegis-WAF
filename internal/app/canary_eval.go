package app

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"slices"
	"sync/atomic"
	"time"
)

// The canary dual evaluation (issue #225, stage 1). On a request whose
// selected policy has an open canary, after the active policy's
// managed-signature decision is made, the pending revision's decision is
// computed on the same request and the difference is recorded as a
// would_change sample. The response is never touched: the shadow runs on a
// clone of the request whose body replays the buffered prefix the primary
// inspection already read.

// canaryRecorder batches would_change samples off the request path. A full
// buffer drops the sample (the counter still counts the comparison in the
// shadow); the gateway never waits on the database to answer a request.
type canaryRecorder struct {
	ch      chan canaryRecord
	started atomic.Bool
}

// The canary comparison dimensions: the managed-signature decision stage 1
// compares, and the policy-rules decision #356 adds.
const (
	canaryDimensionManaged     = "managed_signatures"
	canaryDimensionPolicyRules = "policy_rules"
)

type canaryRecord struct {
	dimension      string
	policyID       int64
	method, path   string
	currentBlocked bool
	canaryBlocked  bool
	currentRuleIDs []int64
	canaryRuleIDs  []int64
}

const canaryRecordBuffer = 256

// record offers one sample to the recorder; false means the buffer is full
// and the sample is dropped.
func (c *canaryRecorder) record(r canaryRecord) bool {
	select {
	case c.ch <- r:
		return true
	default:
		return false
	}
}

// run drains the recorder until the context ends, writing samples in small
// batches. A policy whose canary has closed stops recording: the insert
// matches on the open canary only.
func (c *canaryRecorder) run(ctx context.Context, a *App) {
	for {
		select {
		case <-ctx.Done():
			return
		case first := <-c.ch:
			batch := []canaryRecord{first}
			timer := time.NewTimer(2 * time.Millisecond)
		collect:
			for len(batch) < 32 {
				select {
				case next := <-c.ch:
					batch = append(batch, next)
				case <-timer.C:
					break collect
				}
			}
			timer.Stop()
			c.write(ctx, a, batch)
		}
	}
}

func (c *canaryRecorder) write(ctx context.Context, a *App, batch []canaryRecord) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	tx, e := a.db.Begin(ctx)
	if e != nil {
		canaryWriteFailed(batch, "begin", e)
		return
	}
	defer rollbackConfigExport(ctx, tx)
	for _, r := range batch {
		dimension := r.dimension
		if dimension == "" {
			dimension = canaryDimensionManaged
		}
		if _, e = tx.Exec(ctx, "INSERT INTO canary_samples(canary_id,dimension,method,path,current_blocked,canary_blocked,current_rule_ids,canary_rule_ids) SELECT id,$2,$3,$4,$5,$6,$7,$8 FROM policy_canaries WHERE policy_id=$1 AND status='canary' AND (SELECT count(*) FROM canary_samples s WHERE s.canary_id=policy_canaries.id) < $9", r.policyID, dimension, r.method, r.path, r.currentBlocked, r.canaryBlocked, r.currentRuleIDs, r.canaryRuleIDs, canarySampleCap); e != nil {
			canaryWriteFailed(batch, "insert", e)
			return
		}
	}
	if e = tx.Commit(ctx); e != nil {
		canaryWriteFailed(batch, "commit", e)
	}
}

// canaryWriteFailed logs a batch the recorder could not store. A lost batch
// leaves the counters where they were, so without the warning a database
// failure reads as a clean canary: no differences found.
func canaryWriteFailed(batch []canaryRecord, stage string, e error) {
	slog.Warn("canary sample batch write failed", "stage", stage, "policy_ids", canaryBatchPolicyIDs(batch), "batch_size", len(batch), "error", e)
}

// canaryBatchPolicyIDs lists the distinct policies a batch carries, sorted, so
// the failure log names every policy whose samples were lost.
func canaryBatchPolicyIDs(batch []canaryRecord) []int64 {
	seen := map[int64]bool{}
	ids := []int64{}
	for _, r := range batch {
		if !seen[r.policyID] {
			seen[r.policyID] = true
			ids = append(ids, r.policyID)
		}
	}
	slices.Sort(ids)
	return ids
}

// startCanaryRecorder launches the drain goroutine once. The test bed calls
// it directly; the background loop calls it on startup.
func (a *App) startCanaryRecorder(ctx context.Context) {
	if a.canaryRecorder.started.CompareAndSwap(false, true) {
		go a.canaryRecorder.run(ctx, a)
	}
}

// primaryDecision carries the active policy's managed decision into the
// canary comparison, together with the request-flow inputs the shadow needs
// to evaluate the pending revision on the same terms: the application's
// field declarations and the client identity.
type primaryDecision struct {
	result       managedSignatureResult
	blocked      bool
	declarations []fieldDeclaration
	clientIP     netip.Addr
	reliable     bool
}

// evaluateCanary compares the pending revision's managed decision with the
// active one on the same request. r.Body is the primary inspection's buffered
// wrapper at this point; the shadow replays its prefix. Flood, bot and
// network decisions are not re-evaluated: they consume shared state.
func (a *App) evaluateCanary(shadow *canaryShadow, r *http.Request, primary primaryDecision) {
	managed := a.canaryShadowEngine(shadow)
	if managed == nil {
		return
	}
	shadowReq := canaryShadowRequest(r, shadow, primary)
	result, blocked, _ := a.inspectManaged(managed, shadow.ManagedOptions, shadowReq, primary.clientIP, primary.reliable)
	releaseShadowBody(shadowReq)
	if result.Inspection != "complete" {
		// A degraded shadow (busy semaphore, partial body) is not a
		// decision difference; recording it would invent traffic.
		return
	}
	if blocked == primary.blocked && sameRuleIDs(result.RuleIDs, primary.result.RuleIDs) {
		return
	}
	a.recordCanarySample(shadow, shadowReq, primary, blocked, result)
}

// canaryShadowRequest builds the compare-only request the shadow inspects: a
// clone whose body replays the buffered prefix the primary inspection read and
// whose context carries no response-inspection handoff and the pending
// revision's own rich-text waivers. The shadow must never attach its
// transaction to the live response state: that state belongs to the active
// policy's inspection, and handing it to the shadow would run the pending
// revision's transaction on the response and keep the shadow's slot and
// transaction alive past the request.
func canaryShadowRequest(r *http.Request, shadow *canaryShadow, primary primaryDecision) *http.Request {
	return shadowRequest(r, shadow.ManagedOptions, primary.declarations)
}

// shadowRequest builds the compare-only request a shadow inspection reads: a
// clone whose body replays the buffered prefix the primary inspection read and
// whose context carries no response-inspection handoff and the candidate
// options' own rich-text waivers.
func shadowRequest(r *http.Request, options managedSignatureOptions, declarations []fieldDeclaration) *http.Request {
	var prefix []byte
	if wrapper, ok := r.Body.(*bufferedSignatureBody); ok && wrapper != nil {
		wrapper.mu.Lock()
		prefix = wrapper.raw
		wrapper.mu.Unlock()
	}
	ctx := context.WithValue(r.Context(), managedResponseKey{}, (*managedResponseState)(nil))
	// The waiver switches are policy options: the shadow computes the waivers
	// the candidate revision's options produce over the same declarations and
	// path, so a candidate revision that changes one is compared faithfully.
	ctx = withDeclarationWaivers(ctx, effectiveDeclarationWaivers(options, declarations, r.URL.Path))
	shadowReq := r.Clone(ctx)
	shadowReq.Body = io.NopCloser(bytes.NewReader(prefix))
	shadowReq.ContentLength = int64(len(prefix))
	return shadowReq
}

// releaseShadowBody closes the wrapper a retained shadow inspection left on
// its own request, returning the inspection slot it reserved. Nothing
// forwards the shadow's body, so nothing else closes it.
func releaseShadowBody(request *http.Request) {
	if wrapper, ok := request.Body.(*bufferedSignatureBody); ok && wrapper != nil {
		// Best-effort: the wrapper's close error is its original's, the
		// NopCloser over the replayed prefix; the slot is the reservation.
		_ = wrapper.Close()
	}
}

// canaryShadowEngine resolves the shared engine the pending revision inspects
// with: when its managed configuration matches the active policy's this is
// the engine the primary inspection just used. A compile failure or an engine
// still compiling degrades the shadow to no sample; the response is already
// decided on the active policy and is never affected.
func (a *App) canaryShadowEngine(shadow *canaryShadow) *managedSignatureRuntime {
	if shadow == nil || shadow.ManagedKey == "" || shadow.ManagedSet == nil {
		return nil
	}
	managed, e := a.acquireManagedEngine(shadow.ManagedSet, shadow.ManagedKey, shadow.ManagedOptions)
	if e != nil {
		slog.Warn("canary shadow engine unavailable", "policy_id", shadow.PolicyID, "error", e)
	}
	return managed
}

// recordCanarySample offers one decision difference to the recorder. A full
// buffer drops the sample and counts the drop on the shadow; the gateway
// never waits on the database to answer a request.
func (a *App) recordCanarySample(shadow *canaryShadow, request *http.Request, primary primaryDecision, blocked bool, result managedSignatureResult) {
	recorded := a.canaryRecorder.record(canaryRecord{dimension: canaryDimensionManaged, policyID: shadow.PolicyID, method: request.Method, path: request.URL.Path, currentBlocked: primary.blocked, canaryBlocked: blocked, currentRuleIDs: int64s(primary.result.RuleIDs), canaryRuleIDs: int64s(result.RuleIDs)})
	if !recorded {
		shadow.dropped.Add(1)
	}
}

func sameRuleIDs(a, b []int) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func int64s(values []int) []int64 {
	out := make([]int64, len(values))
	for i, v := range values {
		out[i] = int64(v)
	}
	return out
}
