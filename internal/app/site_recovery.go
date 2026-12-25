package app

// Restore recovery state for configuration bundles (#410). A bundle is
// secret-free by design: it carries certificate public chains but not private
// keys, and it does not carry identity-provider or application-access
// settings. Restoring an application without those leaves it less protected
// than its export described, so the import restores it disabled with a list
// of the missing security dependencies. Each dependency must be restored on
// this deployment or explicitly waived before the application can serve
// traffic again.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
)

const (
	recoveryKindCertificateKey = "certificate_key"
	recoveryKindAccessGate     = "access_gate"
)

// recoveryDependency is one missing security dependency on a restored
// application. The kind is stable for API and waiver matching; detail and
// action are written for the operator's checklist.
type recoveryDependency struct {
	Kind   string `json:"kind"`
	Detail string `json:"detail"`
	Action string `json:"action"`
}

// recoveryKinds is the closed set of dependency kinds the waiver route
// accepts. A new dependency kind registers itself here so an unknown value
// cannot be waived blindly.
var recoveryKinds = map[string]bool{
	recoveryKindCertificateKey: true,
	recoveryKindAccessGate:     true,
}

// loadSiteRecovery reads the stored recovery state under a row lock and
// returns the recorded dependencies. The slice is never nil so callers can
// marshal it as [] rather than null.
func loadSiteRecovery(ctx context.Context, q rowQuerier, siteID int64) (bool, bool, []recoveryDependency, error) {
	var pending bool
	var raw []byte
	e := q.QueryRow(ctx, "SELECT recovery_pending,recovery_dependencies FROM sites WHERE id=$1 FOR UPDATE", siteID).Scan(&pending, &raw)
	if errors.Is(e, pgx.ErrNoRows) {
		return false, false, []recoveryDependency{}, nil
	}
	if e != nil {
		return false, false, nil, e
	}
	deps := []recoveryDependency{}
	if len(raw) > 0 {
		if e = json.Unmarshal(raw, &deps); e != nil {
			return false, false, nil, e
		}
	}
	if deps == nil {
		deps = []recoveryDependency{}
	}
	return true, pending, deps, nil
}

// siteRecoveryState reads a site's recovery state without an existence check
// error; a missing site reports no pending dependencies.
func siteRecoveryState(ctx context.Context, q rowQuerier, siteID int64) (bool, []recoveryDependency, error) {
	_, pending, deps, e := loadSiteRecovery(ctx, q, siteID)
	return pending, deps, e
}

// certificateState reports whether the certificate row carries sealed key
// material and its origin, which decides how the key can be restored.
// buildSnapshot skips chains without both key columns, so either missing
// means the SNI cannot handshake.
func certificateState(ctx context.Context, q rowQuerier, certID int64) (bool, string, error) {
	var hasKey bool
	var origin string
	e := q.QueryRow(ctx, "SELECT key_cipher IS NOT NULL AND key_id IS NOT NULL AND length(key_cipher)>0 AND length(key_id)>0,origin FROM certificates WHERE id=$1", certID).Scan(&hasKey, &origin)
	return hasKey, origin, e
}

// siteAccessGateSatisfied reports whether the application has an enabled
// access gate assigned to an enabled identity provider on this deployment.
func siteAccessGateSatisfied(ctx context.Context, q rowQuerier, siteID int64) (bool, error) {
	var ok bool
	e := q.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM application_access a JOIN identity_providers p ON p.id=a.provider_id WHERE a.site_id=$1 AND (a.settings->>'enabled')::bool AND (p.settings->>'enabled')::bool)`, siteID).Scan(&ok)
	return ok, e
}

// recoveryDependencySatisfied reports whether one recorded dependency has
// since been restored on this deployment. Unknown kinds stay pending: only an
// explicit waiver clears a dependency this build cannot verify.
func recoveryDependencySatisfied(ctx context.Context, q rowQuerier, siteID int64, kind string) (bool, error) {
	switch kind {
	case recoveryKindCertificateKey:
		// Only a referenced certificate that carries sealed key material
		// satisfies this dependency. Unassigning the certificate leaves the
		// join empty, which must stay pending until a keyed certificate is
		// attached or the dependency is waived.
		var ok bool
		e := q.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM sites s JOIN certificates c ON c.id=s.certificate_id WHERE s.id=$1 AND c.key_cipher IS NOT NULL AND c.key_id IS NOT NULL AND length(c.key_cipher)>0 AND length(c.key_id)>0)`, siteID).Scan(&ok)
		return ok, e
	case recoveryKindAccessGate:
		return siteAccessGateSatisfied(ctx, q, siteID)
	default:
		return false, nil
	}
}

// reconcileSiteRecovery drops dependencies that have been restored and clears
// the pending flag once none remain. It runs inside the caller's transaction
// whenever a certificate key, access gate or site save can satisfy one.
func reconcileSiteRecovery(ctx context.Context, tx pgx.Tx, siteID int64) error {
	found, pending, deps, e := loadSiteRecovery(ctx, tx, siteID)
	if e != nil || !found {
		return e
	}
	if len(deps) == 0 && !pending {
		return nil
	}
	kept, e := unsatisfiedRecoveryDependencies(ctx, tx, siteID, deps)
	if e != nil {
		return e
	}
	nextPending := len(kept) > 0
	if nextPending == pending && len(kept) == len(deps) {
		return nil
	}
	return storeRecoveryRow(ctx, tx, siteID, kept, nextPending)
}

// unsatisfiedRecoveryDependencies keeps only the dependencies this deployment
// still has to satisfy.
func unsatisfiedRecoveryDependencies(ctx context.Context, q rowQuerier, siteID int64, deps []recoveryDependency) ([]recoveryDependency, error) {
	kept := make([]recoveryDependency, 0, len(deps))
	for _, dep := range deps {
		satisfied, e := recoveryDependencySatisfied(ctx, q, siteID, dep.Kind)
		if e != nil {
			return nil, e
		}
		if !satisfied {
			kept = append(kept, dep)
		}
	}
	return kept, nil
}

// storeRecoveryRow writes a site's recovery flag and dependency list.
func storeRecoveryRow(ctx context.Context, tx pgx.Tx, siteID int64, deps []recoveryDependency, pending bool) error {
	raw, e := json.Marshal(deps)
	if e != nil {
		return e
	}
	_, e = tx.Exec(ctx, "UPDATE sites SET recovery_pending=$2,recovery_dependencies=$3 WHERE id=$1", siteID, pending, raw)
	return e
}

// reconcileSitesUsingCertificate rechecks the recovery state of pending sites
// that reference a certificate whose key material just appeared.
func reconcileSitesUsingCertificate(ctx context.Context, tx pgx.Tx, certID int64) error {
	ids, e := queryIDs(ctx, tx, "SELECT id FROM sites WHERE certificate_id=$1 AND recovery_pending ORDER BY id", certID)
	if e != nil {
		return e
	}
	return reconcileSites(ctx, tx, ids)
}

// reconcileSitesUsingProvider rechecks pending sites whose access gate points
// at the identity provider that was just saved or enabled.
func reconcileSitesUsingProvider(ctx context.Context, tx pgx.Tx, providerID int64) error {
	ids, e := queryIDs(ctx, tx, "SELECT a.site_id FROM application_access a JOIN sites s ON s.id=a.site_id WHERE a.provider_id=$1 AND s.recovery_pending ORDER BY a.site_id", providerID)
	if e != nil {
		return e
	}
	return reconcileSites(ctx, tx, ids)
}

func reconcileSites(ctx context.Context, tx pgx.Tx, ids []int64) error {
	for _, id := range ids {
		if e := reconcileSiteRecovery(ctx, tx, id); e != nil {
			return e
		}
	}
	return nil
}

// queryIDs drains a one-column id query before any later statement runs on
// the same connection: pgx refuses a second query while rows are still open.
func queryIDs(ctx context.Context, tx pgx.Tx, sql string, args ...any) ([]int64, error) {
	rows, e := tx.Query(ctx, sql, args...)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	ids := []int64{}
	for rows.Next() {
		var id int64
		if e = rows.Scan(&id); e != nil {
			return nil, e
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

// recoveryKindLabel names a dependency in one short phrase for messages.
func recoveryKindLabel(kind string) string {
	switch kind {
	case recoveryKindCertificateKey:
		return "certificate private key"
	case recoveryKindAccessGate:
		return "access gate"
	default:
		return kind
	}
}

// recoverySummary lists the missing dependency kinds for an error or report
// detail line.
func recoverySummary(deps []recoveryDependency) string {
	labels := make([]string, 0, len(deps))
	for _, dep := range deps {
		labels = append(labels, recoveryKindLabel(dep.Kind))
	}
	return strings.Join(labels, ", ")
}

type recoveryWaiverInput struct {
	Reason string   `json:"reason"`
	Kinds  []string `json:"kinds"`
}

// recoveryWaiver carries one validated waiver request through the transaction.
type recoveryWaiver struct {
	siteID int64
	actor  string
	reason string
	kinds  []string
}

func normalizeWaiverReason(raw string) (string, error) {
	reason := strings.TrimSpace(raw)
	if reason == "" || utf8.RuneCountInString(reason) > 500 || strings.ContainsFunc(reason, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
		return "", invalid("provide a one-line waiver reason of 1–500 characters")
	}
	return reason, nil
}

func normalizeWaiverKinds(raw []string) ([]string, error) {
	if len(raw) == 0 || len(raw) > len(recoveryKinds) {
		return nil, invalid("name each pending dependency to waive, from: certificate_key, access_gate")
	}
	seen := map[string]bool{}
	kinds := make([]string, 0, len(raw))
	for _, kind := range raw {
		if !recoveryKinds[kind] {
			return nil, invalid("unknown recovery dependency kind '" + kind + "'")
		}
		if seen[kind] {
			return nil, invalid("name each recovery dependency kind once")
		}
		seen[kind] = true
		kinds = append(kinds, kind)
	}
	return kinds, nil
}

// waiveSiteRecovery is the separate, explicit action that lets a
// recovery-pending application serve traffic without its missing dependency
// (plain HTTP without a keyed certificate, or without its access gate). Each
// waived dependency is audited with the administrator and the supplied reason.
func (a *App) waiveSiteRecovery(w http.ResponseWriter, r *http.Request, who identity) error {
	id, e := resourceID(r)
	if e != nil {
		return e
	}
	reason, kinds, e := readRecoveryWaiver(w, r)
	if e != nil {
		return e
	}
	var remaining []recoveryDependency
	enabled := false
	ctx := r.Context()
	e = a.change(ctx, func(tx pgx.Tx) error {
		var err error
		remaining, enabled, err = applyRecoveryWaiver(ctx, tx, recoveryWaiver{siteID: id, actor: who.Username, reason: reason, kinds: kinds})
		return err
	})
	if e != nil {
		return e
	}
	respond(w, 200, map[string]any{"site_id": id, "waived": kinds, "enabled": enabled, "recovery_pending": len(remaining) > 0, "missing": remaining})
	return nil
}

// readRecoveryWaiver decodes and validates the waiver request body.
func readRecoveryWaiver(w http.ResponseWriter, r *http.Request) (string, []string, error) {
	var input recoveryWaiverInput
	if e := decode(w, r, &input); e != nil {
		return "", nil, e
	}
	reason, e := normalizeWaiverReason(input.Reason)
	if e != nil {
		return "", nil, e
	}
	kinds, e := normalizeWaiverKinds(input.Kinds)
	if e != nil {
		return "", nil, e
	}
	return reason, kinds, nil
}

// applyRecoveryWaiver performs the waiver inside the caller's transaction and
// returns the dependencies that are still pending and whether the application
// was enabled.
func applyRecoveryWaiver(ctx context.Context, tx pgx.Tx, w recoveryWaiver) ([]recoveryDependency, bool, error) {
	if e := reconcileSiteRecovery(ctx, tx, w.siteID); e != nil {
		return nil, false, e
	}
	deps, e := pendingWaiverTargets(ctx, tx, w.siteID, w.kinds)
	if e != nil {
		return nil, false, e
	}
	remaining := excludeWaivedDependencies(deps, w.kinds)
	if containsString(w.kinds, recoveryKindCertificateKey) {
		if e := waivePlainHTTP(ctx, tx, w.siteID); e != nil {
			return nil, false, e
		}
	}
	if e := settleWaivedSite(ctx, tx, w.siteID, remaining); e != nil {
		return nil, false, e
	}
	if e := auditRecoveryWaivers(ctx, tx, w); e != nil {
		return nil, false, e
	}
	var enabled bool
	if e := tx.QueryRow(ctx, "SELECT enabled FROM sites WHERE id=$1", w.siteID).Scan(&enabled); e != nil {
		return nil, false, e
	}
	return remaining, enabled, nil
}

// settleWaivedSite stores what remains pending after a waiver and enables the
// application only when nothing remains and the bundle exported it enabled;
// an application exported disabled stays disabled. A partial waiver always
// leaves the application disabled.
func settleWaivedSite(ctx context.Context, tx pgx.Tx, siteID int64, remaining []recoveryDependency) error {
	pending := len(remaining) > 0
	if e := storeRecoveryRow(ctx, tx, siteID, remaining, pending); e != nil {
		return e
	}
	if pending {
		_, e := tx.Exec(ctx, "UPDATE sites SET enabled=false WHERE id=$1", siteID)
		return e
	}
	_, e := tx.Exec(ctx, "UPDATE sites SET enabled=enabled OR recovery_enable,recovery_enable=false WHERE id=$1", siteID)
	return e
}

// pendingWaiverTargets verifies the site exists, is recovery pending, and
// every requested kind is one of its pending dependencies.
func pendingWaiverTargets(ctx context.Context, tx pgx.Tx, siteID int64, kinds []string) ([]recoveryDependency, error) {
	found, pending, deps, e := loadSiteRecovery(ctx, tx, siteID)
	if e != nil {
		return nil, e
	}
	if !found {
		return nil, apiError{404, "site not found"}
	}
	if !pending {
		return nil, apiError{409, "application has no recovery-pending dependencies; enable it normally"}
	}
	pendingKinds := map[string]bool{}
	for _, dep := range deps {
		pendingKinds[dep.Kind] = true
	}
	for _, kind := range kinds {
		if !pendingKinds[kind] {
			return nil, invalid("application has no pending '" + kind + "' dependency")
		}
	}
	return deps, nil
}

// excludeWaivedDependencies returns the recorded dependencies whose kind is
// not being waived.
func excludeWaivedDependencies(deps []recoveryDependency, kinds []string) []recoveryDependency {
	remaining := make([]recoveryDependency, 0, len(deps))
	for _, dep := range deps {
		if !containsString(kinds, dep.Kind) {
			remaining = append(remaining, dep)
		}
	}
	return remaining
}

func containsString(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}

// auditRecoveryWaivers records one audit event per waived dependency, naming
// the administrator and the reason.
func auditRecoveryWaivers(ctx context.Context, tx pgx.Tx, w recoveryWaiver) error {
	for _, kind := range w.kinds {
		if e := audit(ctx, tx, w.actor, "site.recovery_waived", fmt.Sprintf("%d kind=%s reason=%s", w.siteID, kind, w.reason)); e != nil {
			return e
		}
	}
	return nil
}

// waivePlainHTTP stops the gateway redirecting visitors into an SNI that
// cannot complete a handshake when the certificate key is being waived.
func waivePlainHTTP(ctx context.Context, tx pgx.Tx, siteID int64) error {
	var certID *int64
	if e := tx.QueryRow(ctx, "SELECT certificate_id FROM sites WHERE id=$1", siteID).Scan(&certID); e != nil {
		return e
	}
	if certID == nil {
		return nil
	}
	hasKey, _, e := certificateState(ctx, tx, *certID)
	if e != nil || hasKey {
		return e
	}
	_, e = tx.Exec(ctx, "UPDATE sites SET redirect_https=false WHERE id=$1 AND redirect_https", siteID)
	return e
}
