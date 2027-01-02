package app

import (
	"context"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
)

// policyNameLimitBytes is the stored policy name bound enforced by
// validatePolicySpec (1–120 bytes).
const policyNameLimitBytes = 120

// limitNameBytes trims a name on a rune boundary to at most limit bytes.
func limitNameBytes(name string, limit int) string {
	if limit <= 0 || len(name) <= limit {
		return name
	}
	used, cut := 0, 0
	for index, runeValue := range name {
		width := utf8.RuneLen(runeValue)
		if used+width > limit {
			return name[:index]
		}
		used += width
		cut = index + width
	}
	return name[:cut]
}

// blockingCopyName names a blocking copy of a watching policy after the
// application it was made for, keeping the application suffix inside the
// stored name bound when the original name is long.
func blockingCopyName(baseName, siteName string, addresses []string) string {
	suffix := " for " + strings.TrimSpace(siteName)
	if len(addresses) > 0 {
		suffix += " · " + strings.Join(addresses, ",")
	}
	base := strings.TrimSpace(baseName)
	if base == "" {
		base = "Policy"
	}
	room := policyNameLimitBytes - len(suffix)
	if room >= 1 {
		if trimmed := strings.TrimRight(limitNameBytes(base, room), " "); trimmed != "" {
			return trimmed + suffix
		}
	}
	return strings.TrimSpace(limitNameBytes(base+suffix, policyNameLimitBytes))
}

// duplicatedPolicyName names a copied policy, keeping the copy suffix inside
// the stored name bound.
func duplicatedPolicyName(baseName string) string {
	base := strings.TrimSpace(baseName)
	if base == "" {
		base = "Policy"
	}
	const suffix = " (copy)"
	if len(base)+len(suffix) <= policyNameLimitBytes {
		return base + suffix
	}
	if trimmed := strings.TrimRight(limitNameBytes(base, policyNameLimitBytes-len(suffix)), " "); trimmed != "" {
		return trimmed + suffix
	}
	return strings.TrimSpace(limitNameBytes(base+suffix, policyNameLimitBytes))
}

// insertCopiedPolicy stores one copied policy spec at revision 1 with its
// history row and audit entry, shared by the policy duplicate route and the
// protection fix's blocking copy.
func insertCopiedPolicy(ctx context.Context, tx pgx.Tx, raw []byte, actor, action string) (int64, error) {
	var id int64
	if e := tx.QueryRow(ctx, "INSERT INTO policies(spec) VALUES($1) RETURNING id", raw).Scan(&id); e != nil {
		return 0, e
	}
	if _, e := tx.Exec(ctx, "INSERT INTO policy_revisions(policy_id,revision,spec,actor) VALUES($1,1,$2,$3)", id, raw, actor); e != nil {
		return 0, e
	}
	if e := audit(ctx, tx, actor, action, strconv.FormatInt(id, 10)); e != nil {
		return 0, e
	}
	return id, nil
}

// loadPolicySpecTx reads and decodes one stored policy inside the caller's
// transaction.
func loadPolicySpecTx(ctx context.Context, tx pgx.Tx, policyID int64) (policySpec, error) {
	var raw []byte
	var spec policySpec
	e := tx.QueryRow(ctx, "SELECT spec FROM policies WHERE id=$1", policyID).Scan(&raw)
	if errors.Is(e, pgx.ErrNoRows) {
		return spec, apiError{409, "The policy no longer exists; reload before applying the fix."}
	}
	if e != nil {
		return spec, e
	}
	if e = json.Unmarshal(raw, &spec); e != nil {
		return spec, e
	}
	return spec, nil
}

// createBlockingCopy creates a blocking copy of a shared watching policy named
// after this application and moves this application's assignment to it. The
// shared policy's settings and its other applications stay unchanged.
func (f *protectionFixer) createBlockingCopy(scope protectionScopeStatus, member scopeMember, spec policySpec) error {
	if e := verifyPolicyRevision(f.ctx, f.tx, member.ID, f.input.Revisions); e != nil {
		return e
	}
	copySpec := blockingSpec(spec)
	copySpec.Name = blockingCopyName(member.Name, f.site.name, scope.Addresses)
	if e := validatePolicySpec(copySpec); e != nil {
		return e
	}
	raw, e := json.Marshal(copySpec)
	if e != nil {
		return e
	}
	id, e := insertCopiedPolicy(f.ctx, f.tx, raw, f.actor, "policy.created")
	if e != nil {
		return e
	}
	return f.replaceAssignment(scope, member, id)
}
