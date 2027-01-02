package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// Agent change proposals (#616): a key holding the propose scope stages an
// operation it may simulate, and a person decides in the console. The row
// holds the exact operation, the reason, the simulation parameters and result,
// the configuration version the simulation ran against, a readable difference
// and an expiry. Approval re-simulates against the present configuration and
// applies the change only when that result matches the stored one or the
// person confirms the new result.

const (
	maxOpenProposalsPerKey      = 10
	defaultProposalExpiryMinute = 1440
	minProposalExpiryMinutes    = 5
	maxProposalExpiryMinutes    = 10080
	maxProposalReasonRunes      = 1000
)

// proposalApplyKey marks an internal request that applies an approved proposal
// as the approving administrator.
type proposalApplyKey struct{}

type proposalApply struct {
	Approver   identity
	ProposalID int64
	ProposerID int64
}

// agentProposal is one stored proposal row.
type agentProposal struct {
	ID               int64
	KeyID            int64
	KeyName          string
	Status           string
	Method           string
	Path             string
	Operation        string
	Input            json.RawMessage
	Reason           string
	SimulationParams json.RawMessage
	Simulation       json.RawMessage
	Diff             json.RawMessage
	ConfigVersion    int64
	CreatedAt        time.Time
	ExpiresAt        time.Time
	DecidedAt        *time.Time
	DecidedBy        string
}

// proposalTarget is one stored or candidate operation.
type proposalTarget struct {
	Method string
	Path   string
	Input  json.RawMessage
}

// proposalSimulationParams is the simulation request a later approval
// re-evaluates against the present configuration.
type proposalSimulationParams struct {
	LookbackMinutes int                   `json:"lookback_minutes"`
	MaxEvents       int                   `json:"max_events"`
	TestPayloads    simulationPayloadList `json:"test_payloads,omitempty"`
}

// proposalCreateInput is the propose_change tool input.
type proposalCreateInput struct {
	Method           string                `json:"method"`
	Path             string                `json:"path"`
	Input            json.RawMessage       `json:"input"`
	Reason           string                `json:"reason"`
	ExpiresInMinutes int                   `json:"expires_in_minutes,omitempty"`
	LookbackMinutes  int                   `json:"lookback_minutes,omitempty"`
	MaxEvents        int                   `json:"max_events,omitempty"`
	TestPayloads     simulationPayloadList `json:"test_payloads,omitempty"`
}

// proposalDraft is a validated, simulated candidate ready to store.
type proposalDraft struct {
	Method        string
	Path          string
	Operation     string
	Input         json.RawMessage
	Reason        string
	Params        json.RawMessage
	Simulation    json.RawMessage
	Diff          json.RawMessage
	ConfigVersion int64
	ExpiresAt     time.Time
}

// proposalRouteAllowed reports whether one catalog route may be proposed. It
// is the simulation gate's route set minus operations whose payload or
// response carries a credential (the shared rate-state password and minted
// canary values) and the API contract import, which is a large document paste
// rather than a reviewable configuration change.
func proposalRouteAllowed(pattern string) bool {
	if pattern == "PUT /api/rate-state" || pattern == "POST /api/sites/{id}/api-contract" || pattern == "POST /api/policies/{id}/duplicate" || strings.Contains(pattern, "canary-credentials") {
		return false
	}
	return requiresRuleSimulation(pattern)
}

// proposalCatalogPattern reports whether pattern is an agent operation.
func proposalCatalogPattern(pattern string) bool {
	_, ok := agentOperationCatalog()[pattern]
	return ok
}

// agentInvocationPermitted reports whether a key may invoke its recorded
// operation: the operation's own scope, or the propose scope on a rolled-back
// candidate evaluation.
func agentInvocationPermitted(invocation agentInvocation) bool {
	if invocation.Principal.has(invocation.Scope) {
		return true
	}
	return invocation.Proposed && invocation.Principal.has("propose")
}

// agentProposalStatus is the effective state: an open proposal past its expiry
// reads as expired even before a reader records the transition.
func agentProposalStatus(status string, expires time.Time) string {
	if status == "open" && !time.Now().Before(expires) {
		return "expired"
	}
	return status
}

// validateProposalReason bounds and checks a proposer's plain-language reason.
func validateProposalReason(raw string) (string, error) {
	reason := strings.TrimSpace(raw)
	if reason == "" || utf8.RuneCountInString(reason) > maxProposalReasonRunes || len(reason) > maxProposalReasonRunes*4 {
		return "", invalid("reason must be 1–1000 characters of plain text")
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

// proposalExpiry resolves the requested lifetime into an absolute time.
func proposalExpiry(minutes int, now time.Time) (time.Time, error) {
	if minutes == 0 {
		minutes = defaultProposalExpiryMinute
	}
	if minutes < minProposalExpiryMinutes || minutes > maxProposalExpiryMinutes {
		return time.Time{}, invalid("expires_in_minutes must be between 5 and 10080")
	}
	return now.Add(time.Duration(minutes) * time.Minute), nil
}

// proposalTargetPattern resolves the management route pattern of a stored
// operation through the live mux. An unreadable target yields an empty
// pattern, which every caller treats as unavailable.
func proposalTargetPattern(ctx context.Context, mux *http.ServeMux, t proposalTarget) string {
	request, e := http.NewRequestWithContext(ctx, t.Method, "http://internal"+t.Path, bytes.NewReader(t.Input))
	if e != nil {
		return ""
	}
	request.Header.Set("Content-Type", "application/json")
	_, pattern := mux.Handler(request)
	return pattern
}

// proposalTargetRequest builds the target request with its path values set,
// so the shared application-scope resolver can inspect it.
func proposalTargetRequest(ctx context.Context, mux *http.ServeMux, t proposalTarget) (*http.Request, string, error) {
	request, e := http.NewRequestWithContext(ctx, t.Method, "http://internal"+t.Path, bytes.NewReader(t.Input))
	if e != nil {
		return nil, "", invalid("invalid proposed operation")
	}
	request.Header.Set("Content-Type", "application/json")
	_, pattern := mux.Handler(request)
	setPatternPathValues(request, pattern, t.Path)
	return request, pattern, nil
}

// setPatternPathValues copies the concrete path segments of path into the
// request's path values for every {name} placeholder in pattern.
func setPatternPathValues(r *http.Request, pattern, path string) {
	_, patternPath, ok := strings.Cut(pattern, " ")
	if !ok {
		return
	}
	u, e := url.Parse(path)
	if e != nil {
		return
	}
	expected := strings.Split(strings.TrimPrefix(patternPath, "/"), "/")
	actual := strings.Split(strings.TrimPrefix(u.Path, "/"), "/")
	if len(expected) != len(actual) {
		return
	}
	for i, segment := range expected {
		if len(segment) > 2 && segment[0] == '{' && segment[len(segment)-1] == '}' {
			r.SetPathValue(segment[1:len(segment)-1], actual[i])
		}
	}
}

// proposalScopeAllowed reports whether an administrator's application scope
// covers the applications a proposal touches.
func (a *App) proposalScopeAllowed(ctx context.Context, who identity, mux *http.ServeMux, t proposalTarget) bool {
	if who.ApplicationScope == nil {
		return true
	}
	request, pattern, e := proposalTargetRequest(ctx, mux, t)
	if e != nil || pattern == "" {
		return false
	}
	targets, ok := a.scopeTargets(ctx, request, pattern, who.ApplicationScope)
	return ok && scopeCovers(who.ApplicationScope, targets)
}

func proposalAdminScopeHook(_ context.Context, _ *App, _ *http.Request, _ identity) bool {
	// Every proposal handler resolves each proposal's target operation against
	// the caller's application scope before showing or applying it.
	return true
}

func init() {
	for _, pattern := range []string{
		"GET /api/agent-proposals", "GET /api/agent-proposals/{id}",
		"POST /api/agent-proposals/{id}/approve", "POST /api/agent-proposals/{id}/reject",
	} {
		adminScopeHooks[pattern] = proposalAdminScopeHook
	}
}

// agentProposalAPI registers the console routes for agent proposals.
func agentProposalAPI(a *App, m *http.ServeMux) {
	m.HandleFunc("GET /api/agent-proposals", a.wrap(true, func(w http.ResponseWriter, r *http.Request, i identity) error {
		return a.listProposals(w, r, i, m)
	}))
	m.HandleFunc("GET /api/agent-proposals/{id}", a.wrap(true, func(w http.ResponseWriter, r *http.Request, i identity) error {
		return a.getProposal(w, r, i, m)
	}))
	m.HandleFunc("POST /api/agent-proposals/{id}/approve", a.wrap(true, func(w http.ResponseWriter, r *http.Request, i identity) error {
		return a.approveProposal(w, r, i, m)
	}))
	m.HandleFunc("POST /api/agent-proposals/{id}/reject", a.wrap(true, func(w http.ResponseWriter, r *http.Request, i identity) error {
		return a.rejectProposal(w, r, i, m)
	}))
}

func init() { registerRoutes(agentProposalAPI) }

const proposalColumns = `p.id,p.key_id,coalesce(k.name,''),p.status,p.method,p.path,p.operation,p.input,p.reason,p.simulation_params,p.simulation,p.diff,p.config_version,p.created_at,p.expires_at,p.decided_at,p.decided_by`

func scanAgentProposal(row pgx.Row) (agentProposal, error) {
	var p agentProposal
	var input, params, simulation, diff []byte
	e := row.Scan(&p.ID, &p.KeyID, &p.KeyName, &p.Status, &p.Method, &p.Path, &p.Operation, &input, &p.Reason, &params, &simulation, &diff, &p.ConfigVersion, &p.CreatedAt, &p.ExpiresAt, &p.DecidedAt, &p.DecidedBy)
	if e != nil {
		return p, e
	}
	p.Input, p.SimulationParams, p.Simulation, p.Diff = input, params, simulation, diff
	return p, nil
}

func (a *App) loadAgentProposal(ctx context.Context, id int64) (agentProposal, error) {
	p, e := scanAgentProposal(a.db.QueryRow(ctx, "SELECT "+proposalColumns+" FROM agent_proposals p LEFT JOIN agent_keys k ON k.id=p.key_id WHERE p.id=$1", id))
	if errors.Is(e, pgx.ErrNoRows) {
		return p, apiError{404, "proposal not found"}
	}
	return p, e
}

// proposalView is the console representation of one proposal.
type proposalView struct {
	ID            int64             `json:"id"`
	KeyID         int64             `json:"key_id"`
	KeyName       string            `json:"key_name"`
	Status        string            `json:"status"`
	Method        string            `json:"method"`
	Path          string            `json:"path"`
	Operation     string            `json:"operation"`
	Input         json.RawMessage   `json:"input,omitempty"`
	Reason        string            `json:"reason"`
	Simulation    simulationSummary `json:"simulation"`
	Diff          []proposalChange  `json:"diff"`
	ConfigVersion int64             `json:"config_version"`
	CreatedAt     time.Time         `json:"created_at"`
	ExpiresAt     time.Time         `json:"expires_at"`
	DecidedAt     *time.Time        `json:"decided_at,omitempty"`
	DecidedBy     string            `json:"decided_by,omitempty"`
	CanApprove    bool              `json:"can_approve"`
	CanReject     bool              `json:"can_reject"`
}

// proposalViewFor renders one row for an administrator, including whether
// that administrator may approve or reject it.
func (a *App) proposalViewFor(ctx context.Context, who identity, mux *http.ServeMux, p agentProposal) (proposalView, bool, error) {
	v := proposalView{ID: p.ID, KeyID: p.KeyID, KeyName: p.KeyName, Status: agentProposalStatus(p.Status, p.ExpiresAt), Method: p.Method, Path: p.Path, Operation: p.Operation, Reason: p.Reason, ConfigVersion: p.ConfigVersion, CreatedAt: p.CreatedAt, ExpiresAt: p.ExpiresAt, DecidedAt: p.DecidedAt, DecidedBy: p.DecidedBy}
	if e := json.Unmarshal(p.Simulation, &v.Simulation); e != nil {
		return v, false, e
	}
	if len(p.Diff) > 0 {
		if e := json.Unmarshal(p.Diff, &v.Diff); e != nil {
			return v, false, e
		}
	}
	if v.Diff == nil {
		v.Diff = []proposalChange{}
	}
	return a.proposalViewAuthority(ctx, who, mux, p, v)
}

// proposalViewAuthority applies the caller's application scope and role to
// one view: an out-of-scope proposal is invisible, and the decision buttons
// require permission for the target operation itself.
func (a *App) proposalViewAuthority(ctx context.Context, who identity, mux *http.ServeMux, p agentProposal, v proposalView) (proposalView, bool, error) {
	target := proposalTarget{Method: p.Method, Path: p.Path, Input: p.Input}
	pattern := proposalTargetPattern(ctx, mux, target)
	scoped := a.proposalScopeAllowed(ctx, who, mux, target)
	if who.ApplicationScope != nil && !scoped {
		return v, false, nil
	}
	roleCanDecide := roleAtLeast(who.Role, adminRouteRole("POST /api/agent-proposals/{id}/approve"))
	if pattern != "" && v.Status == "open" {
		v.CanApprove = roleCanDecide && roleAtLeast(who.Role, adminRouteRole(pattern)) && scoped
		v.CanReject = roleCanDecide && scoped
	}
	return v, true, nil
}

func (a *App) listProposals(w http.ResponseWriter, r *http.Request, i identity, mux *http.ServeMux) error {
	rows, e := a.db.Query(r.Context(), "SELECT "+proposalColumns+" FROM agent_proposals p LEFT JOIN agent_keys k ON k.id=p.key_id ORDER BY (p.status='open') DESC, p.id DESC LIMIT 200")
	if e != nil {
		return e
	}
	defer rows.Close()
	views := []proposalView{}
	for rows.Next() {
		p, e := scanAgentProposal(rows)
		if e != nil {
			return e
		}
		v, visible, e := a.proposalViewFor(r.Context(), i, mux, p)
		if e != nil {
			return e
		}
		if visible {
			views = append(views, v)
		}
	}
	if e = rows.Err(); e != nil {
		return e
	}
	respond(w, 200, views)
	return nil
}

func (a *App) getProposal(w http.ResponseWriter, r *http.Request, i identity, mux *http.ServeMux) error {
	id, e := resourceID(r)
	if e != nil {
		return e
	}
	p, e := a.loadAgentProposal(r.Context(), id)
	if e != nil {
		return e
	}
	v, visible, e := a.proposalViewFor(r.Context(), i, mux, p)
	if e != nil {
		return e
	}
	if !visible {
		return apiError{403, "operation is outside this administrator's application scope"}
	}
	v.Input = p.Input
	respond(w, 200, v)
	return nil
}

// proposalSimulationJSON stores a summary without its volatile receipt fields.
func proposalSimulationJSON(s simulationSummary) ([]byte, error) {
	stored := s
	stored.ID = ""
	stored.Expires = nil
	return json.Marshal(stored)
}

// proposalSimulationEqual compares two summaries ignoring their receipt fields
// and configuration version; the version is checked separately so a version
// bump with an unchanged result is reported as a configuration change.
func proposalSimulationEqual(stored, current simulationSummary) bool {
	stored.Version, current.Version = 0, 0
	left, e := proposalSimulationJSON(stored)
	if e != nil {
		return false
	}
	right, e := proposalSimulationJSON(current)
	if e != nil {
		return false
	}
	return bytes.Equal(left, right)
}

// proposalSimulationFingerprint identifies the exact result a person confirmed.
func proposalSimulationFingerprint(s simulationSummary) string {
	raw, e := proposalSimulationJSON(s)
	if e != nil {
		return ""
	}
	return hash(strconv.FormatInt(s.Version, 10) + "\n" + string(raw))
}

// proposalLoadPrincipal rebuilds the proposing key's boundary for a
// re-simulation. A revoked key still resolves because the proposal it made is
// already staged; the key cannot create new ones.
func (a *App) proposalLoadPrincipal(ctx context.Context, keyID int64) (agentPrincipal, error) {
	var p agentPrincipal
	var raw, allowed, scope, caps []byte
	var name string
	var tighten bool
	e := a.db.QueryRow(ctx, "SELECT id,name,scopes,allowed_addresses,coalesce(application_scope,'\"all\"'),tighten_only,caps FROM agent_keys WHERE id=$1", keyID).Scan(&p.ID, &name, &raw, &allowed, &scope, &tighten, &caps)
	if errors.Is(e, pgx.ErrNoRows) {
		return p, apiError{409, "the proposing key no longer exists"}
	}
	if e != nil {
		return p, e
	}
	p.Name = name
	if e = json.Unmarshal(raw, &p.Scopes); e != nil {
		return p, e
	}
	p.ApplicationScope = parseApplicationScope(scope)
	p.TightenOnly = tighten
	if len(caps) > 0 {
		if e = json.Unmarshal(caps, &p.Caps); e != nil {
			return p, e
		}
	}
	return p, nil
}

func (a *App) proposalSimulationInput(p agentProposal) (simulationInput, error) {
	var params proposalSimulationParams
	if e := json.Unmarshal(p.SimulationParams, &params); e != nil {
		return simulationInput{}, e
	}
	if params.LookbackMinutes == 0 {
		params.LookbackMinutes = 60
	}
	if params.MaxEvents == 0 {
		params.MaxEvents = 200
	}
	return simulationInput{Method: p.Method, Path: p.Path, Input: p.Input, LookbackMinutes: params.LookbackMinutes, MaxEvents: params.MaxEvents, TestPayloads: params.TestPayloads}, nil
}

// proposalValidateCreate checks the method, reason and expiry of one create
// request.
func proposalValidateCreate(input proposalCreateInput) (string, time.Time, error) {
	if input.Method != "POST" && input.Method != "PUT" && input.Method != "DELETE" {
		return "", time.Time{}, invalid("method must be POST, PUT or DELETE")
	}
	reason, e := validateProposalReason(input.Reason)
	if e != nil {
		return "", time.Time{}, e
	}
	expiresAt, e := proposalExpiry(input.ExpiresInMinutes, time.Now())
	if e != nil {
		return "", time.Time{}, e
	}
	return reason, expiresAt, nil
}

// proposalValidateOperation validates the candidate request shape and resolves
// its route, refusing routes that may not be proposed.
func (a *App) proposalValidateOperation(ctx context.Context, mux *http.ServeMux, input proposalCreateInput) (json.RawMessage, string, error) {
	operation, _, payload, e := buildAgentOperation(ctx, agentOperationRequest{Method: input.Method, Path: input.Path, Input: input.Input})
	if e != nil {
		return nil, "", e
	}
	_, pattern := mux.Handler(operation)
	if pattern == "" || !proposalCatalogPattern(pattern) || !proposalRouteAllowed(pattern) {
		return nil, "", invalid("select a permitted live rule, policy, host, application access, protection or existing-address mutation to propose")
	}
	return payload, pattern, nil
}

// proposalSimulationInputFor resolves the simulation defaults for one create
// request.
func proposalSimulationInputFor(input proposalCreateInput, payload json.RawMessage) simulationInput {
	simInput := simulationInput{Method: input.Method, Path: input.Path, Input: payload, LookbackMinutes: input.LookbackMinutes, MaxEvents: input.MaxEvents, TestPayloads: input.TestPayloads}
	if simInput.LookbackMinutes == 0 {
		simInput.LookbackMinutes = 60
	}
	if simInput.MaxEvents == 0 {
		simInput.MaxEvents = 200
	}
	return simInput
}

// proposalDraftFor validates one candidate, runs the non-receipt simulation
// against the present configuration and builds its readable difference.
func (a *App) proposalDraftFor(ctx context.Context, principal agentPrincipal, mux *http.ServeMux, input proposalCreateInput) (proposalDraft, error) {
	reason, expiresAt, e := proposalValidateCreate(input)
	if e != nil {
		return proposalDraft{}, e
	}
	payload, pattern, e := a.proposalValidateOperation(ctx, mux, input)
	if e != nil {
		return proposalDraft{}, e
	}
	simInput := proposalSimulationInputFor(input, payload)
	summary, e := a.simulateRuleImpact(context.WithValue(ctx, simulationNoReceiptKey{}, true), principal, mux, simInput)
	if e != nil {
		return proposalDraft{}, e
	}
	if !summary.Eligible {
		return proposalDraft{}, apiError{409, "proposal not created: the simulation needs evaluable traffic or test payloads and every expected outcome must pass (" + proposalSimulationCounts(summary) + ")"}
	}
	return a.proposalDraft(ctx, proposalDraftMeta{Input: input, Pattern: pattern, Payload: payload, Reason: reason, ExpiresAt: expiresAt, SimInput: simInput, Summary: summary})
}

// proposalDraftMeta carries the validated pieces one draft is built from.
type proposalDraftMeta struct {
	Input     proposalCreateInput
	Pattern   string
	Payload   json.RawMessage
	Reason    string
	ExpiresAt time.Time
	SimInput  simulationInput
	Summary   simulationSummary
}

func (a *App) proposalDraft(ctx context.Context, meta proposalDraftMeta) (proposalDraft, error) {
	diff, e := a.proposalDiff(ctx, meta.Pattern, meta.Input.Path, meta.Payload)
	if e != nil {
		return proposalDraft{}, e
	}
	paramsRaw, e := json.Marshal(proposalSimulationParams{LookbackMinutes: meta.SimInput.LookbackMinutes, MaxEvents: meta.SimInput.MaxEvents, TestPayloads: meta.SimInput.TestPayloads})
	if e != nil {
		return proposalDraft{}, e
	}
	summaryRaw, e := proposalSimulationJSON(meta.Summary)
	if e != nil {
		return proposalDraft{}, e
	}
	diffRaw, e := json.Marshal(diff)
	if e != nil {
		return proposalDraft{}, e
	}
	return proposalDraft{Method: meta.Input.Method, Path: meta.Input.Path, Operation: meta.Pattern, Input: meta.Payload, Reason: meta.Reason, Params: paramsRaw, Simulation: summaryRaw, Diff: diffRaw, ConfigVersion: meta.Summary.Version, ExpiresAt: meta.ExpiresAt}, nil
}

// proposalInsert stores one draft for its key and audits its creation.
func (a *App) proposalInsert(ctx context.Context, principal agentPrincipal, draft proposalDraft) (agentProposal, error) {
	tx, e := a.db.Begin(ctx)
	if e != nil {
		return agentProposal{}, e
	}
	defer proposalRollback(ctx, tx)
	var keyID int64
	if e = tx.QueryRow(ctx, "SELECT id FROM agent_keys WHERE id=$1 FOR UPDATE", principal.ID).Scan(&keyID); e != nil {
		if errors.Is(e, pgx.ErrNoRows) {
			return agentProposal{}, apiError{403, "agent key is no longer active"}
		}
		return agentProposal{}, e
	}
	if e = proposalCheckOpenQuota(ctx, tx, principal.ID, draft.ConfigVersion); e != nil {
		return agentProposal{}, e
	}
	created := agentProposal{KeyID: principal.ID, KeyName: principal.Name, Status: "open", Method: draft.Method, Path: draft.Path, Operation: draft.Operation, Input: draft.Input, Reason: draft.Reason, SimulationParams: draft.Params, Simulation: draft.Simulation, Diff: draft.Diff, ConfigVersion: draft.ConfigVersion, ExpiresAt: draft.ExpiresAt}
	if e = tx.QueryRow(ctx, "INSERT INTO agent_proposals(key_id,method,path,input,operation,reason,simulation_params,simulation,diff,config_version,expires_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11) RETURNING id,created_at,expires_at", principal.ID, draft.Method, draft.Path, draft.Input, draft.Operation, draft.Reason, draft.Params, draft.Simulation, draft.Diff, draft.ConfigVersion, draft.ExpiresAt).Scan(&created.ID, &created.CreatedAt, &created.ExpiresAt); e != nil {
		return agentProposal{}, e
	}
	if _, e = tx.Exec(ctx, "INSERT INTO audit_events(actor,action,resource) VALUES($1,'agent.proposal_created',$2)", agentActorName(principal.ID), fmt.Sprintf("proposal:%d %s", created.ID, draft.Operation)); e != nil {
		return agentProposal{}, e
	}
	if e = tx.Commit(ctx); e != nil {
		return agentProposal{}, e
	}
	return created, nil
}

// proposalCheckOpenQuota verifies the configuration version the simulation
// saw, expires stale open rows for the key, and enforces the open cap.
func proposalCheckOpenQuota(ctx context.Context, tx pgx.Tx, keyID, configVersion int64) error {
	var version int64
	if e := tx.QueryRow(ctx, "SELECT version FROM config_version WHERE id").Scan(&version); e != nil {
		return e
	}
	if version != configVersion {
		return apiError{409, "configuration changed during simulation; propose again"}
	}
	if _, e := tx.Exec(ctx, "UPDATE agent_proposals SET status='expired' WHERE key_id=$1 AND status='open' AND expires_at<=now()", keyID); e != nil {
		return e
	}
	var open int
	if e := tx.QueryRow(ctx, "SELECT count(*) FROM agent_proposals WHERE key_id=$1 AND status='open'", keyID).Scan(&open); e != nil {
		return e
	}
	if open >= maxOpenProposalsPerKey {
		return apiError{409, fmt.Sprintf("this key already has %d open proposals; wait for a decision or let one expire", maxOpenProposalsPerKey)}
	}
	return nil
}

// proposalRollback rolls back a proposal transaction, logging anything other
// than an already-closed transaction.
func proposalRollback(ctx context.Context, tx pgx.Tx) {
	if e := tx.Rollback(ctx); e != nil && !errors.Is(e, pgx.ErrTxClosed) {
		slog.WarnContext(ctx, "proposal transaction rollback failed", "error", e)
	}
}

// proposalCreate stages one operation as an open proposal for the calling key.
func (a *App) proposalCreate(ctx context.Context, principal agentPrincipal, mux *http.ServeMux, input proposalCreateInput) (agentProposal, error) {
	draft, e := a.proposalDraftFor(ctx, principal, mux, input)
	if e != nil {
		return agentProposal{}, e
	}
	return a.proposalInsert(ctx, principal, draft)
}

// proposalSimulationCounts renders one short aggregate line for error text.
func proposalSimulationCounts(s simulationSummary) string {
	passed, failed := 0, 0
	for _, t := range s.Harness {
		if t.Passed {
			passed++
		} else {
			failed++
		}
	}
	return fmt.Sprintf("newly_blocked=%d newly_unblocked=%d unknown=%d tests_passed=%d tests_failed=%d", s.NewlyBlocked, s.NewlyUnblocked, s.Unknown, passed, failed)
}

// proposalRecheck re-runs the stored simulation against the present
// configuration using the proposing key's boundary.
func (a *App) proposalRecheck(ctx context.Context, p agentProposal, mux *http.ServeMux) (simulationSummary, error) {
	principal, e := a.proposalLoadPrincipal(ctx, p.KeyID)
	if e != nil {
		return simulationSummary{}, e
	}
	input, e := a.proposalSimulationInput(p)
	if e != nil {
		return simulationSummary{}, e
	}
	return a.simulateRuleImpact(context.WithValue(ctx, simulationNoReceiptKey{}, true), principal, mux, input)
}

// approveProposal checks one proposal's open state and caller authority, then
// re-simulates and applies or returns the changed result for confirmation.
func (a *App) approveProposal(w http.ResponseWriter, r *http.Request, i identity, mux *http.ServeMux) error {
	id, e := resourceID(r)
	if e != nil {
		return e
	}
	var body struct {
		ConfirmedFingerprint string `json:"confirmed_fingerprint"`
	}
	if e = decode(w, r, &body); e != nil {
		return e
	}
	p, e := a.proposalForDecision(r.Context(), id, i, mux)
	if e != nil {
		return e
	}
	result, e := a.proposalDecide(r.Context(), i, p, body.ConfirmedFingerprint, mux)
	if e != nil {
		return e
	}
	respond(w, 200, result)
	return nil
}

// proposalForDecision loads one proposal and refuses a decided, expired or
// out-of-scope one before any decision.
func (a *App) proposalForDecision(ctx context.Context, id int64, who identity, mux *http.ServeMux) (agentProposal, error) {
	p, e := a.loadAgentProposal(ctx, id)
	if e != nil {
		return p, e
	}
	if e = proposalOpenForDecision(p); e != nil {
		return p, e
	}
	target := proposalTarget{Method: p.Method, Path: p.Path, Input: p.Input}
	if !a.proposalScopeAllowed(ctx, who, mux, target) {
		return p, apiError{403, "operation is outside this administrator's application scope"}
	}
	return p, nil
}

// proposalOpenForDecision refuses a proposal that was decided or has expired.
func proposalOpenForDecision(p agentProposal) error {
	if p.Status != "open" {
		return apiError{409, "proposal has already been decided"}
	}
	if !time.Now().Before(p.ExpiresAt) {
		return apiError{409, "proposal has expired"}
	}
	return nil
}

// proposalDecide implements the re-simulation, confirmation and apply steps.
func (a *App) proposalDecide(ctx context.Context, approver identity, p agentProposal, confirmed string, mux *http.ServeMux) (map[string]any, error) {
	var stored simulationSummary
	if e := json.Unmarshal(p.Simulation, &stored); e != nil {
		return nil, e
	}
	current, e := a.proposalRecheck(ctx, p, mux)
	if e != nil {
		return nil, apiError{409, "the proposal can no longer be applied: " + e.Error()}
	}
	if !current.Eligible {
		return nil, apiError{409, "the proposal can no longer be applied: the simulation no longer qualifies (" + proposalSimulationCounts(current) + ")"}
	}
	fingerprint := proposalSimulationFingerprint(current)
	configChanged := current.Version != p.ConfigVersion
	resultChanged := !proposalSimulationEqual(stored, current)
	if (configChanged || resultChanged) && confirmed != fingerprint {
		return map[string]any{"applied": false, "outcome": "simulation_changed", "message": proposalChangeMessage(configChanged, resultChanged), "simulation": current, "previous_simulation": stored, "confirmation_fingerprint": fingerprint, "config_changed": configChanged}, nil
	}
	if e = a.applyProposal(ctx, approver, p, current, mux); e != nil {
		return nil, e
	}
	return map[string]any{"applied": true, "outcome": "applied", "status": "approved", "simulation": current}, nil
}

func proposalChangeMessage(configChanged, resultChanged bool) string {
	switch {
	case configChanged && resultChanged:
		return "The configuration changed since this proposal was made and the simulation result differs. Review it and approve again to apply."
	case configChanged:
		return "The configuration changed since this proposal was made. The change was simulated again against the present configuration; review it and approve again to apply."
	default:
		return "The simulation result differs from the proposal. Review it and approve again to apply."
	}
}

// proposalApplyCarry is the data one apply transaction needs.
type proposalApplyCarry struct {
	Approver  identity
	Proposal  agentProposal
	Simulated simulationSummary
	Mux       *http.ServeMux
}

// applyProposal runs the stored operation as the approving administrator in
// one transaction with the proposal decision, configuration bump and audit
// rows, so a partial apply is impossible.
func (a *App) applyProposal(ctx context.Context, approver identity, p agentProposal, simulated simulationSummary, mux *http.ServeMux) error {
	tx, e := a.db.Begin(ctx)
	if e != nil {
		return e
	}
	defer proposalRollback(ctx, tx)
	if e = a.applyProposalTx(ctx, tx, proposalApplyCarry{Approver: approver, Proposal: p, Simulated: simulated, Mux: mux}); e != nil {
		return e
	}
	return tx.Commit(ctx)
}

func (a *App) applyProposalTx(ctx context.Context, tx pgx.Tx, carry proposalApplyCarry) error {
	if e := proposalApplyBegin(ctx, tx, carry.Simulated.Version, carry.Proposal.ID); e != nil {
		return e
	}
	pattern, e := proposalRunStoredOperation(ctx, tx, carry)
	if e != nil {
		return e
	}
	return proposalApplyRecord(ctx, tx, carry, pattern)
}

// proposalApplyBegin locks the configuration version and proposal row and
// refuses a stale or decided one.
func proposalApplyBegin(ctx context.Context, tx pgx.Tx, simulatedVersion, proposalID int64) error {
	var version int64
	if e := tx.QueryRow(ctx, "SELECT version FROM config_version WHERE id FOR UPDATE").Scan(&version); e != nil {
		return e
	}
	if version != simulatedVersion {
		return apiError{409, "configuration changed while approving; approve again to simulate the present configuration"}
	}
	return proposalCheckDecidable(ctx, tx, proposalID)
}

// proposalRunStoredOperation dispatches the stored operation on the caller's
// transaction as the approving administrator and returns its route pattern.
func proposalRunStoredOperation(ctx context.Context, tx pgx.Tx, carry proposalApplyCarry) (string, error) {
	target := proposalTarget{Method: carry.Proposal.Method, Path: carry.Proposal.Path, Input: carry.Proposal.Input}
	request, pattern, e := proposalTargetRequest(ctx, carry.Mux, target)
	if e != nil {
		return "", e
	}
	if !proposalUsablePattern(pattern) {
		return "", apiError{409, "the proposed operation is no longer available"}
	}
	ctx = context.WithValue(ctx, simulationTransactionKey{}, tx)
	ctx = context.WithValue(ctx, proposalApplyKey{}, proposalApply{Approver: carry.Approver, ProposalID: carry.Proposal.ID, ProposerID: carry.Proposal.KeyID})
	output := &agentOutput{header: http.Header{}, status: 200}
	carry.Mux.ServeHTTP(output, request.WithContext(ctx))
	if output.status >= 400 {
		return "", proposalRefusal(output)
	}
	return pattern, nil
}

func proposalUsablePattern(pattern string) bool {
	return pattern != "" && proposalCatalogPattern(pattern) && proposalRouteAllowed(pattern)
}

// proposalApplyRecord bumps the configuration version and records the
// decision and its audit row in the apply transaction.
func proposalApplyRecord(ctx context.Context, tx pgx.Tx, carry proposalApplyCarry, pattern string) error {
	if _, e := tx.Exec(ctx, "UPDATE config_version SET version=version+1 WHERE id"); e != nil {
		return e
	}
	summaryRaw, e := proposalSimulationJSON(carry.Simulated)
	if e != nil {
		return e
	}
	if _, e = tx.Exec(ctx, "UPDATE agent_proposals SET status='approved',decided_by=$2,decided_at=now(),config_version=$3,simulation=$4 WHERE id=$1 AND status='open'", carry.Proposal.ID, carry.Approver.Username, carry.Simulated.Version, summaryRaw); e != nil {
		return e
	}
	resource := fmt.Sprintf("proposal:%d proposed_by=agent-key:%d %s", carry.Proposal.ID, carry.Proposal.KeyID, pattern)
	_, e = tx.Exec(ctx, "INSERT INTO audit_events(actor,action,resource) VALUES($1,'agent.proposal_approved',$2)", carry.Approver.Username, resource)
	return e
}

// proposalCheckDecidable locks one proposal and refuses a decided or expired
// one inside the apply transaction.
func proposalCheckDecidable(ctx context.Context, tx pgx.Tx, id int64) error {
	var status string
	var expires time.Time
	if e := tx.QueryRow(ctx, "SELECT status,expires_at FROM agent_proposals WHERE id=$1 FOR UPDATE", id).Scan(&status, &expires); e != nil {
		return e
	}
	if status != "open" {
		return apiError{409, "proposal has already been decided"}
	}
	if !time.Now().Before(expires) {
		return apiError{409, "proposal has expired"}
	}
	return nil
}

// proposalRefusal turns a failed internal operation response into the error
// the console shows.
func proposalRefusal(output *agentOutput) error {
	var body struct {
		Error string `json:"error"`
	}
	if e := json.Unmarshal(output.Bytes(), &body); e != nil || body.Error == "" {
		body.Error = "the proposed operation was refused"
	}
	return apiError{output.status, body.Error}
}

// rejectProposal closes an open proposal without applying it.
func (a *App) rejectProposal(w http.ResponseWriter, r *http.Request, i identity, mux *http.ServeMux) error {
	id, e := resourceID(r)
	if e != nil {
		return e
	}
	var body struct{}
	if e = decode(w, r, &body); e != nil {
		return e
	}
	p, e := a.proposalForDecision(r.Context(), id, i, mux)
	if e != nil {
		return e
	}
	if e = a.proposalReject(r.Context(), i, p); e != nil {
		return e
	}
	respond(w, 200, map[string]any{"rejected": true, "status": "rejected"})
	return nil
}

func (a *App) proposalReject(ctx context.Context, who identity, p agentProposal) error {
	tx, e := a.db.Begin(ctx)
	if e != nil {
		return e
	}
	defer proposalRollback(ctx, tx)
	tag, e := tx.Exec(ctx, "UPDATE agent_proposals SET status='rejected',decided_by=$2,decided_at=now() WHERE id=$1 AND status='open' AND expires_at>now()", p.ID, who.Username)
	if e != nil {
		return e
	}
	if tag.RowsAffected() != 1 {
		return apiError{409, "proposal was decided or expired"}
	}
	if _, e = tx.Exec(ctx, "INSERT INTO audit_events(actor,action,resource) VALUES($1,'agent.proposal_rejected',$2)", who.Username, fmt.Sprintf("proposal:%d proposed_by=agent-key:%d", p.ID, p.KeyID)); e != nil {
		return e
	}
	return tx.Commit(ctx)
}

// proposalKeyOutput is the agent's view of one proposal's state.
type proposalKeyOutput struct {
	ID         int64             `json:"id"`
	Status     string            `json:"status"`
	Operation  string            `json:"operation"`
	Method     string            `json:"method"`
	Path       string            `json:"path"`
	Reason     string            `json:"reason"`
	CreatedAt  time.Time         `json:"created_at"`
	ExpiresAt  time.Time         `json:"expires_at"`
	DecidedAt  *time.Time        `json:"decided_at,omitempty"`
	DecidedBy  string            `json:"decided_by,omitempty"`
	Simulation simulationSummary `json:"simulation"`
}

// proposalKeyOutputFor renders one stored proposal for its proposing key.
func proposalKeyOutputFor(p agentProposal) (proposalKeyOutput, error) {
	out := proposalKeyOutput{ID: p.ID, Status: agentProposalStatus(p.Status, p.ExpiresAt), Operation: p.Operation, Method: p.Method, Path: p.Path, Reason: p.Reason, CreatedAt: p.CreatedAt, ExpiresAt: p.ExpiresAt, DecidedAt: p.DecidedAt, DecidedBy: p.DecidedBy}
	if e := json.Unmarshal(p.Simulation, &out.Simulation); e != nil {
		return out, e
	}
	return out, nil
}

// addAgentProposals registers the propose_change and list_proposals tools for
// keys holding the propose scope.
func (a *App) addAgentProposals(server *mcp.Server, principal agentPrincipal, mux *http.ServeMux) {
	if !principal.has("propose") {
		return
	}
	a.addProposeChangeTool(server, principal, mux)
	a.addListProposalsTool(server, principal)
}

func (a *App) addProposeChangeTool(server *mcp.Server, principal agentPrincipal, mux *http.ServeMux) {
	description := "Propose one management change for a person to approve in the console. Runs the same rolled-back simulation as simulate_rule_impact and requires it to qualify; nothing is applied. The proposal holds the exact operation, your reason, the simulation result and an expiry. A key holding only the propose scope can propose but cannot approve. Approval re-simulates against the present configuration; a changed result is shown to the approver before anything applies."
	server.AddTool(&mcp.Tool{Name: "propose_change", Description: description, InputSchema: proposalCreateSchema(), Annotations: &mcp.ToolAnnotations{ReadOnlyHint: false, DestructiveHint: new(false)}}, a.proposeChangeHandler(principal, mux))
}

func (a *App) proposeChangeHandler(principal agentPrincipal, mux *http.ServeMux) func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	return func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		current, ok := ctx.Value(agentContextKey{}).(agentPrincipal)
		if !ok || current.ID != principal.ID || !current.has("propose") {
			return agentError("permission denied"), nil
		}
		var input proposalCreateInput
		d := json.NewDecoder(bytes.NewReader(req.Params.Arguments))
		d.DisallowUnknownFields()
		if e := d.Decode(&input); e != nil {
			return agentError("invalid proposal input: " + simulationInputFailure(e)), nil
		}
		if !a.proposalRecordToolCall(ctx, current.ID, "propose_change") {
			return agentError("audit store unavailable"), nil
		}
		created, e := a.proposalCreate(ctx, current, mux, input)
		if e != nil {
			var api apiError
			if errors.As(e, &api) {
				return agentError(api.message), nil
			}
			return agentError("proposal not created; database unavailable or configuration invalid"), nil
		}
		return proposalCreateResult(created), nil
	}
}

// proposalRecordToolCall writes the convenience-tool audit row and reports
// whether it landed; a failed audit write refuses tool execution.
func (a *App) proposalRecordToolCall(ctx context.Context, keyID int64, tool string) bool {
	_, e := a.db.Exec(ctx, "INSERT INTO audit_events(actor,action,resource) VALUES($1,'agent.tool_called',$2)", agentActorName(keyID), tool)
	return e == nil
}

func proposalCreateResult(created agentProposal) *mcp.CallToolResult {
	var summary simulationSummary
	if e := json.Unmarshal(created.Simulation, &summary); e != nil {
		return agentError("proposal stored; result unavailable")
	}
	out := proposalKeyOutput{ID: created.ID, Status: "open", Operation: created.Operation, Method: created.Method, Path: created.Path, Reason: created.Reason, CreatedAt: created.CreatedAt, ExpiresAt: created.ExpiresAt, Simulation: summary}
	raw, e := json.Marshal(out)
	if e != nil {
		return agentError("proposal stored; result unavailable")
	}
	return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: string(raw)}}}
}

func (a *App) addListProposalsTool(server *mcp.Server, principal agentPrincipal) {
	description := "Read the state of this key's change proposals (open, approved, rejected or expired), newest first. Input {limit?:1-100} defaults to 50. Use propose_change to stage a new one."
	schema := map[string]any{"type": "object", "properties": map[string]any{"limit": map[string]any{"type": "integer", "minimum": 1, "maximum": 100}}, "additionalProperties": false}
	mcp.AddTool(server, &mcp.Tool{Name: "list_proposals", Description: description, InputSchema: schema, Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true}}, a.listProposalsHandler(principal))
}

func (a *App) listProposalsHandler(principal agentPrincipal) func(context.Context, *mcp.CallToolRequest, proposalListInput) (*mcp.CallToolResult, any, error) {
	return func(ctx context.Context, _ *mcp.CallToolRequest, input proposalListInput) (*mcp.CallToolResult, any, error) {
		current, ok := ctx.Value(agentContextKey{}).(agentPrincipal)
		if !ok || current.ID != principal.ID || !current.has("propose") {
			return agentError("permission denied"), nil, nil
		}
		limit := 50
		if input.Limit != 0 {
			if input.Limit < 1 || input.Limit > 100 {
				return agentError("limit must be between 1 and 100"), nil, nil
			}
			limit = input.Limit
		}
		if !a.proposalRecordToolCall(ctx, current.ID, "list_proposals") {
			return agentError("audit store unavailable"), nil, nil
		}
		result, ok := a.listKeyProposals(ctx, current.ID, limit)
		if !ok {
			return agentError("proposal store unavailable"), nil, nil
		}
		return result, nil, nil
	}
}

func (a *App) listKeyProposals(ctx context.Context, keyID int64, limit int) (*mcp.CallToolResult, bool) {
	rows, e := a.db.Query(ctx, "SELECT "+proposalColumns+" FROM agent_proposals p LEFT JOIN agent_keys k ON k.id=p.key_id WHERE p.key_id=$1 ORDER BY p.id DESC LIMIT $2", keyID, limit)
	if e != nil {
		return nil, false
	}
	defer rows.Close()
	out := []proposalKeyOutput{}
	for rows.Next() {
		p, e := scanAgentProposal(rows)
		if e != nil {
			return nil, false
		}
		item, e := proposalKeyOutputFor(p)
		if e != nil {
			return nil, false
		}
		out = append(out, item)
	}
	if e = rows.Err(); e != nil {
		return nil, false
	}
	raw, e := json.Marshal(map[string]any{"proposals": out})
	if e != nil {
		return nil, false
	}
	return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: string(raw)}}}, true
}

// proposalListInput is the list_proposals tool input.
type proposalListInput struct {
	Limit int `json:"limit,omitempty"`
}

// proposalCreateSchema is the JSON schema of propose_change.
func proposalCreateSchema() map[string]any {
	props := map[string]any{
		"method":             map[string]any{"type": "string", "enum": []string{"POST", "PUT", "DELETE"}},
		"path":               map[string]any{"type": "string", "maxLength": 2048},
		"input":              map[string]any{"type": "object"},
		"reason":             map[string]any{"type": "string", "minLength": 1, "maxLength": maxProposalReasonRunes},
		"expires_in_minutes": map[string]any{"type": "integer", "minimum": minProposalExpiryMinutes, "maximum": maxProposalExpiryMinutes},
		"lookback_minutes":   map[string]any{"type": "integer", "minimum": 1, "maximum": 1440},
		"max_events":         map[string]any{"type": "integer", "minimum": 1, "maximum": 500},
		"test_payloads":      map[string]any{"type": "array", "maxItems": maxSimulationTestPayloads, "items": simulationTestPayloadSchema()},
	}
	return map[string]any{"type": "object", "properties": props, "required": []string{"method", "path", "input", "reason"}, "additionalProperties": false}
}
