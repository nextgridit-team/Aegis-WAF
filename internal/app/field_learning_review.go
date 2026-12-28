package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
)

// Field-declaration learning, stage 3 — Review (issue #380). An operator or an
// agent accepts, edits or rejects one stage-2 draft by its stable draft id.
// Accept and edit write the declaration into the application's declarations
// (accept as proposed, edit as the edited declaration), reject leaves the
// declarations untouched, and every decision is stored with its actor and
// optionally a reason and audited. Nothing relaxes detection until a
// declaration is written: an accepted draft is the only way learning changes
// what the engine waives.

// fieldLearningDecisionReasonRunes bounds the optional reason recorded with a
// review decision, and fieldLearningDecisionReasonBytes bounds its encoded
// size.
const (
	fieldLearningDecisionReasonRunes = 500
	fieldLearningDecisionReasonBytes = 2000
	fieldLearningDraftIDBytes        = 64
)

// fieldDeclarationDecision is one recorded review decision.
type fieldDeclarationDecision struct {
	DraftID     string            `json:"draft_id"`
	Action      string            `json:"action"`
	Proposed    fieldDeclaration  `json:"proposed"`
	Declaration *fieldDeclaration `json:"declaration,omitempty"`
	Actor       string            `json:"actor"`
	Reason      string            `json:"reason,omitempty"`
	DecidedAt   time.Time         `json:"decided_at"`
}

// fieldLearningDecisions is the read surface of GET
// /api/field-learning/decisions?site_id=.
type fieldLearningDecisions struct {
	SiteID    int64                      `json:"site_id"`
	Decisions []fieldDeclarationDecision `json:"decisions"`
}

// fieldLearningAcceptInput is the POST /api/field-learning/drafts/accept body:
// the draft's id and proposed declaration, the application's declaration
// revision the caller reviewed and an optional reason.
type fieldLearningAcceptInput struct {
	SiteID      int64            `json:"site_id"`
	DraftID     string           `json:"draft_id"`
	Declaration fieldDeclaration `json:"declaration"`
	Revision    int64            `json:"revision"`
	Reason      string           `json:"reason,omitempty"`
}

// fieldLearningEditInput is the POST /api/field-learning/drafts/edit body:
// the draft's id, the edited declaration to write and the reviewed revision.
type fieldLearningEditInput struct {
	SiteID      int64            `json:"site_id"`
	DraftID     string           `json:"draft_id"`
	Declaration fieldDeclaration `json:"declaration"`
	Revision    int64            `json:"revision"`
	Reason      string           `json:"reason,omitempty"`
}

// fieldLearningRejectInput is the POST /api/field-learning/drafts/reject
// body: the draft's id and an optional reason.
type fieldLearningRejectInput struct {
	SiteID  int64  `json:"site_id"`
	DraftID string `json:"draft_id"`
	Reason  string `json:"reason,omitempty"`
}

// fieldLearningDecisionWrite carries one decision into its transaction.
type fieldLearningDecisionWrite struct {
	SiteID            int64
	DraftID           string
	Action            string
	Proposed          fieldDeclaration
	Declaration       *fieldDeclaration
	Revision          int64
	WritesDeclaration bool
	Reason            string
}

// fieldDecisionQueryer is the read surface the decisions listing needs.
type fieldDecisionQueryer interface {
	Query(context.Context, string, ...any) (pgx.Rows, error)
}

// draftIdentifier is the stable review id of one proposed declaration: a
// hash of its canonical identity (path prefix, location, field name, content
// type and import hosts), so the same proposal keeps its id across listings
// while the evidence behind it changes.
func draftIdentifier(declaration fieldDeclaration) string {
	key := strings.Join([]string{
		declaration.PathPrefix,
		declaration.Location,
		declaration.FieldName,
		declaration.ContentType,
		strings.Join(declaration.ImportHosts, ","),
	}, "\x00")
	return hash(key)[:32]
}

// fieldLearningReviewRoutes registers the verdict-history read and the three
// review actions. Every route is an authenticated management route; the
// mutations follow the application-declaration authority and audit rules.
func fieldLearningReviewRoutes(a *App, m *http.ServeMux) {
	m.HandleFunc("GET /api/field-learning/decisions", a.wrap(true, a.listFieldLearningDecisions))
	m.HandleFunc("POST /api/field-learning/drafts/accept", a.wrap(true, a.acceptFieldLearningDraft))
	m.HandleFunc("POST /api/field-learning/drafts/edit", a.wrap(true, a.editFieldLearningDraft))
	m.HandleFunc("POST /api/field-learning/drafts/reject", a.wrap(true, a.rejectFieldLearningDraft))
}

// pendingFieldLearningDrafts removes drafts that were already decided and
// drafts whose declaration is already stored on the application, so the
// listing proposes only declarations still awaiting a review.
func (a *App) pendingFieldLearningDrafts(ctx context.Context, site int64, drafts []fieldDeclarationDraft) ([]fieldDeclarationDraft, error) {
	if len(drafts) == 0 {
		return drafts, nil
	}
	declarations, e := storedFieldDeclarations(ctx, a.db, site)
	if e != nil {
		return nil, e
	}
	decided, e := fieldLearningDecisionIDs(ctx, a.db, site)
	if e != nil {
		return nil, e
	}
	out := make([]fieldDeclarationDraft, 0, len(drafts))
	for _, draft := range drafts {
		if decided[draft.ID] || declarationInSet(draft.Declaration, declarations) {
			continue
		}
		out = append(out, draft)
	}
	return out, nil
}

// storedFieldDeclarations reads one application's stored declarations without
// the site-existence error, for filtering the draft listing.
func storedFieldDeclarations(ctx context.Context, q rowQuerier, site int64) ([]fieldDeclaration, error) {
	var raw []byte
	e := q.QueryRow(ctx, "SELECT declarations FROM application_declarations WHERE site_id=$1", site).Scan(&raw)
	if errors.Is(e, pgx.ErrNoRows) {
		return nil, nil
	}
	if e != nil {
		return nil, e
	}
	var declarations []fieldDeclaration
	if e = json.Unmarshal(raw, &declarations); e != nil {
		return nil, e
	}
	return normalizeFieldDeclarations(declarations)
}

// declarationInSet reports whether a declaration is already stored.
func declarationInSet(declaration fieldDeclaration, declarations []fieldDeclaration) bool {
	for _, stored := range declarations {
		if sameDeclaration(declaration, stored) {
			return true
		}
	}
	return false
}

// sameDeclarationSet reports whether two normalized declaration sets match.
func sameDeclarationSet(left, right []fieldDeclaration) bool {
	if len(left) != len(right) {
		return false
	}
	for i := range left {
		if !sameDeclaration(left[i], right[i]) {
			return false
		}
	}
	return true
}

// fieldLearningDecisionIDs returns the draft ids of one application that
// already carry a decision.
func fieldLearningDecisionIDs(ctx context.Context, q fieldDecisionQueryer, site int64) (map[string]bool, error) {
	rows, e := q.Query(ctx, "SELECT draft_id FROM field_declaration_decisions WHERE site_id=$1", site)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var id string
		if e = rows.Scan(&id); e != nil {
			return nil, e
		}
		out[id] = true
	}
	return out, rows.Err()
}

// listFieldLearningDecisions serves GET /api/field-learning/decisions?site_id=.
func (a *App) listFieldLearningDecisions(w http.ResponseWriter, r *http.Request, _ identity) error {
	site, e := siteIDParam(r)
	if e != nil {
		return e
	}
	decisions, e := fieldLearningDecisionsFor(r.Context(), a.db, site)
	if e != nil {
		return e
	}
	respond(w, 200, fieldLearningDecisions{SiteID: site, Decisions: decisions})
	return nil
}

// fieldLearningDecisionsFor reads one application's recorded decisions,
// newest first.
func fieldLearningDecisionsFor(ctx context.Context, q fieldDecisionQueryer, site int64) ([]fieldDeclarationDecision, error) {
	rows, e := q.Query(ctx, "SELECT draft_id,action,proposed,declaration,actor,reason,decided_at FROM field_declaration_decisions WHERE site_id=$1 ORDER BY decided_at DESC, draft_id", site)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := []fieldDeclarationDecision{}
	for rows.Next() {
		decision, e := scanFieldLearningDecision(rows)
		if e != nil {
			return nil, e
		}
		out = append(out, decision)
	}
	return out, rows.Err()
}

// scanFieldLearningDecision reads one decision row.
func scanFieldLearningDecision(row pgx.Row) (fieldDeclarationDecision, error) {
	var decision fieldDeclarationDecision
	var proposed, declaration []byte
	if e := row.Scan(&decision.DraftID, &decision.Action, &proposed, &declaration, &decision.Actor, &decision.Reason, &decision.DecidedAt); e != nil {
		return decision, e
	}
	if e := json.Unmarshal(proposed, &decision.Proposed); e != nil {
		return decision, e
	}
	if len(declaration) > 0 {
		var written fieldDeclaration
		if e := json.Unmarshal(declaration, &written); e != nil {
			return decision, e
		}
		decision.Declaration = &written
	}
	return decision, nil
}

// acceptFieldLearningDraft serves POST /api/field-learning/drafts/accept:
// the draft's declaration is written to the application's declarations as
// proposed, guarded by the reviewed revision.
func (a *App) acceptFieldLearningDraft(w http.ResponseWriter, r *http.Request, actor identity) error {
	var input fieldLearningAcceptInput
	if e := decode(w, r, &input); e != nil {
		return e
	}
	if e := validateFieldLearningDraftRef(input.SiteID, input.DraftID); e != nil {
		return e
	}
	reason, e := normalizeFieldDecisionReason(input.Reason)
	if e != nil {
		return e
	}
	draft, e := a.fieldLearningDraftForReview(input.SiteID, input.DraftID)
	if e != nil {
		return e
	}
	wanted, e := normalizeFieldDeclaration(input.Declaration)
	if e != nil {
		return e
	}
	if !sameDeclaration(wanted, draft.Declaration) {
		return invalid("declaration does not match the draft; use the edit action to change it")
	}
	revision, e := a.saveFieldLearningDecision(r.Context(), actor, fieldLearningDecisionWrite{
		SiteID: input.SiteID, DraftID: input.DraftID, Action: "accepted",
		Proposed: draft.Declaration, Declaration: &wanted,
		Revision: input.Revision, WritesDeclaration: true, Reason: reason,
	})
	if e != nil {
		return e
	}
	respond(w, 200, map[string]any{"accepted": true, "draft_id": input.DraftID, "declaration": wanted, "revision": revision})
	return nil
}

// editFieldLearningDraft serves POST /api/field-learning/drafts/edit: the
// edited declaration is written to the application's declarations and both
// the proposed and the written declaration are recorded.
func (a *App) editFieldLearningDraft(w http.ResponseWriter, r *http.Request, actor identity) error {
	var input fieldLearningEditInput
	if e := decode(w, r, &input); e != nil {
		return e
	}
	if e := validateFieldLearningDraftRef(input.SiteID, input.DraftID); e != nil {
		return e
	}
	reason, e := normalizeFieldDecisionReason(input.Reason)
	if e != nil {
		return e
	}
	draft, e := a.fieldLearningDraftForReview(input.SiteID, input.DraftID)
	if e != nil {
		return e
	}
	edited, e := normalizeFieldDeclaration(input.Declaration)
	if e != nil {
		return e
	}
	if sameDeclaration(edited, draft.Declaration) {
		return invalid("edited declaration must differ from the draft; accept it unchanged instead")
	}
	revision, e := a.saveFieldLearningDecision(r.Context(), actor, fieldLearningDecisionWrite{
		SiteID: input.SiteID, DraftID: input.DraftID, Action: "edited",
		Proposed: draft.Declaration, Declaration: &edited,
		Revision: input.Revision, WritesDeclaration: true, Reason: reason,
	})
	if e != nil {
		return e
	}
	respond(w, 200, map[string]any{"edited": true, "draft_id": input.DraftID, "declaration": edited, "revision": revision})
	return nil
}

// rejectFieldLearningDraft serves POST /api/field-learning/drafts/reject:
// the draft is recorded as rejected and the application's declarations stay
// untouched.
func (a *App) rejectFieldLearningDraft(w http.ResponseWriter, r *http.Request, actor identity) error {
	var input fieldLearningRejectInput
	if e := decode(w, r, &input); e != nil {
		return e
	}
	if e := validateFieldLearningDraftRef(input.SiteID, input.DraftID); e != nil {
		return e
	}
	reason, e := normalizeFieldDecisionReason(input.Reason)
	if e != nil {
		return e
	}
	draft, e := a.fieldLearningDraftForReview(input.SiteID, input.DraftID)
	if e != nil {
		return e
	}
	if e = a.recordFieldLearningRejection(r.Context(), actor, fieldLearningDecisionWrite{
		SiteID: input.SiteID, DraftID: input.DraftID, Action: "rejected",
		Proposed: draft.Declaration, Reason: reason,
	}); e != nil {
		return e
	}
	respond(w, 200, map[string]any{"rejected": true, "draft_id": input.DraftID})
	return nil
}

// validateFieldLearningDraftRef checks the application id and draft id every
// review action names.
func validateFieldLearningDraftRef(site int64, draftID string) error {
	if site < 1 {
		return invalid("site_id must be a positive integer")
	}
	if draftID == "" || len(draftID) > fieldLearningDraftIDBytes {
		return invalid("draft_id must name one listed draft")
	}
	return nil
}

// normalizeFieldDecisionReason bounds and validates the optional plain-text
// review reason.
func normalizeFieldDecisionReason(raw string) (string, error) {
	reason := strings.TrimSpace(raw)
	if reason == "" {
		return "", nil
	}
	if utf8.RuneCountInString(reason) > fieldLearningDecisionReasonRunes || len(reason) > fieldLearningDecisionReasonBytes {
		return "", invalid("reason must be at most 500 characters of plain text")
	}
	for _, r := range reason {
		if r == '\n' || r == '\t' || r == '\r' {
			continue
		}
		if r < 0x20 || r == 0x7f {
			return "", invalid("reason must be plain text without control characters")
		}
	}
	return reason, nil
}

// fieldLearningDraftForReview resolves one currently proposed draft by its
// review id while the application observes; an unknown id, a stopped
// observer or a draft whose evidence left the window is a 404.
func (a *App) fieldLearningDraftForReview(site int64, draftID string) (fieldDeclarationDraft, error) {
	settings := a.fieldLearningSettingsForSite(site)
	if settings == nil || settings.Mode != "observe" {
		return fieldDeclarationDraft{}, apiError{404, "draft not found"}
	}
	thresholds := fieldLearningThresholdsFor(settings)
	for _, draft := range a.learning().drafts(site, thresholds) {
		if draft.ID == draftID {
			return draft, nil
		}
	}
	return fieldDeclarationDraft{}, apiError{404, "draft not found"}
}

// saveFieldLearningDecision runs an accept or edit decision inside the
// configuration transaction, so the declaration write, the decision row and
// the audits commit together and a configuration version bump follows.
func (a *App) saveFieldLearningDecision(ctx context.Context, actor identity, write fieldLearningDecisionWrite) (int64, error) {
	var revision int64
	e := a.change(ctx, func(tx pgx.Tx) error {
		var err error
		revision, err = a.applyFieldLearningDecision(ctx, tx, actor, write)
		return err
	})
	return revision, e
}

// recordFieldLearningRejection records a rejection without a configuration
// version bump: no live configuration changes.
func (a *App) recordFieldLearningRejection(ctx context.Context, actor identity, write fieldLearningDecisionWrite) error {
	tx, e := a.db.Begin(ctx)
	if e != nil {
		return e
	}
	defer func() {
		if err := tx.Rollback(ctx); err != nil && !errors.Is(err, pgx.ErrTxClosed) {
			slog.WarnContext(ctx, "field learning decision rollback failed", "error", err)
		}
	}()
	if _, e = a.applyFieldLearningDecision(ctx, tx, actor, write); e != nil {
		return e
	}
	return tx.Commit(ctx)
}

// applyFieldLearningDecision performs one review write inside tx: lock the
// application, check the reviewed revision when declarations change, store
// the decision, write the union of declarations, and audit both rows.
func (a *App) applyFieldLearningDecision(ctx context.Context, tx pgx.Tx, actor identity, write fieldLearningDecisionWrite) (int64, error) {
	if e := lockApplicationForDecision(ctx, tx, write.SiteID); e != nil {
		return 0, e
	}
	revision, updated, changed, e := a.decisionDeclarationChange(ctx, tx, write)
	if e != nil {
		return 0, e
	}
	if e = insertFieldLearningDecision(ctx, tx, actor.Username, write); e != nil {
		return 0, e
	}
	if changed {
		if e = replaceApplicationDeclarations(ctx, tx, write.SiteID, updated); e != nil {
			return 0, e
		}
		revision++
		if e = audit(ctx, tx, actor.Username, "application_declarations.saved", itoa(write.SiteID)); e != nil {
			return 0, e
		}
	}
	if e = audit(ctx, tx, actor.Username, "field_declaration."+write.Action, fieldLearningDecisionResource(write)); e != nil {
		return 0, e
	}
	return revision, nil
}

// lockApplicationForDecision locks the application row so concurrent review
// decisions on one application serialize; an unknown application is a 404.
func lockApplicationForDecision(ctx context.Context, tx pgx.Tx, site int64) error {
	var id int64
	e := tx.QueryRow(ctx, "SELECT id FROM sites WHERE id=$1 FOR UPDATE", site).Scan(&id)
	if errors.Is(e, pgx.ErrNoRows) {
		return apiError{404, "application not found"}
	}
	return e
}

// decisionDeclarationChange resolves the declaration union for an accept or
// edit, requiring the reviewed revision when declarations are written. It
// returns the current revision, the canonical union and whether it changed.
func (a *App) decisionDeclarationChange(ctx context.Context, tx pgx.Tx, write fieldLearningDecisionWrite) (int64, []fieldDeclaration, bool, error) {
	if !write.WritesDeclaration {
		return 0, nil, false, nil
	}
	old, e := readApplicationDeclarations(ctx, tx, write.SiteID)
	if e != nil {
		return 0, nil, false, e
	}
	if old.Revision != write.Revision {
		return 0, nil, false, apiError{409, "field declarations changed; reload before deciding"}
	}
	updated, e := normalizeFieldDeclarations(append(slices.Clone(old.Declarations), *write.Declaration))
	if e != nil {
		return 0, nil, false, e
	}
	return old.Revision, updated, !sameDeclarationSet(old.Declarations, updated), nil
}

// insertFieldLearningDecision stores one decision, refusing a redelivered
// verdict on the same draft with 409.
func insertFieldLearningDecision(ctx context.Context, tx pgx.Tx, actor string, write fieldLearningDecisionWrite) error {
	proposed, e := json.Marshal(write.Proposed)
	if e != nil {
		return e
	}
	var declaration []byte
	if write.Declaration != nil {
		if declaration, e = json.Marshal(*write.Declaration); e != nil {
			return e
		}
	}
	tag, e := tx.Exec(ctx, "INSERT INTO field_declaration_decisions(site_id,draft_id,action,proposed,declaration,actor,reason) VALUES($1,$2,$3,$4,$5,$6,$7) ON CONFLICT(site_id,draft_id) DO NOTHING", write.SiteID, write.DraftID, write.Action, proposed, declaration, actor, write.Reason)
	if e != nil {
		return e
	}
	if tag.RowsAffected() != 1 {
		return apiError{409, "draft has already been decided"}
	}
	return nil
}

// replaceApplicationDeclarations stores the canonical union and bumps the
// application's declaration revision.
func replaceApplicationDeclarations(ctx context.Context, tx pgx.Tx, site int64, declarations []fieldDeclaration) error {
	raw, e := json.Marshal(declarations)
	if e != nil {
		return e
	}
	_, e = tx.Exec(ctx, "INSERT INTO application_declarations(site_id,declarations) VALUES($1,$2) ON CONFLICT(site_id) DO UPDATE SET declarations=excluded.declarations,revision=application_declarations.revision+1", site, raw)
	return e
}

// fieldLearningDecisionResource names the decision in the audit trail: the
// application id first so the change feed attributes it, the draft id, and
// the declaration the decision concerns.
func fieldLearningDecisionResource(write fieldLearningDecisionWrite) string {
	declaration := write.Proposed
	if write.Declaration != nil {
		declaration = *write.Declaration
	}
	raw, e := json.Marshal(declaration)
	if e != nil {
		return fmt.Sprintf("%d draft:%s", write.SiteID, write.DraftID)
	}
	return fmt.Sprintf("%d draft:%s %s", write.SiteID, write.DraftID, raw)
}
