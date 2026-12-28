package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"github.com/jackc/pgx/v5"
)

// scopeExplainRequestTargets resolves the applications a request explanation
// names, for scoped administrators and agent keys. The body is decoded with
// the handler's own type and restored for it; an unknown host targets no
// application, while an unreadable body fails closed.
func (a *App) scopeExplainRequestTargets(ctx context.Context, r *http.Request) ([]int64, bool) {
	body, ok := peekBody(r)
	if !ok {
		return nil, false
	}
	r.Body = io.NopCloser(bytes.NewReader(body))
	input, ok := decodeExplainScopeInput(body)
	if !ok {
		return nil, false
	}
	return a.explainScopeTargets(ctx, input)
}

func decodeExplainScopeInput(body []byte) (explainRequestInput, bool) {
	var input explainRequestInput
	d := json.NewDecoder(bytes.NewReader(body))
	d.DisallowUnknownFields()
	if d.Decode(&input) != nil || d.Decode(new(any)) != io.EOF {
		return explainRequestInput{}, false
	}
	return input, true
}

func (a *App) explainScopeTargets(ctx context.Context, input explainRequestInput) ([]int64, bool) {
	if input.ID < 0 || (input.ID != 0 && input.Request != nil) {
		return nil, false
	}
	if input.ID != 0 {
		return a.explainLogScope(ctx, input.ID)
	}
	if input.Request == nil {
		return nil, false
	}
	if input.Request.SiteID > 0 {
		return []int64{input.Request.SiteID}, true
	}
	return a.explainHostScope(ctx, input.Request.Host)
}

func (a *App) explainLogScope(ctx context.Context, id int64) ([]int64, bool) {
	var site int64
	if e := a.db.QueryRow(ctx, "SELECT site_id FROM access_logs WHERE id=$1", id).Scan(&site); e != nil {
		return nil, false
	}
	return []int64{site}, true
}

func (a *App) explainHostScope(ctx context.Context, host string) ([]int64, bool) {
	host = requestHost(host)
	if host == "" {
		return nil, false
	}
	site, found, e := explainHostSite(ctx, a.db, host)
	if e != nil {
		return nil, false
	}
	if !found {
		return nil, true
	}
	return []int64{site}, true
}

// explainHostSite resolves a described request's host to its application.
// found=false means the host routes no application; any lookup failure is
// returned as an error so callers fail closed.
func explainHostSite(ctx context.Context, q rowQuerierAgent, host string) (int64, bool, error) {
	var site int64
	e := q.QueryRow(ctx, "SELECT site_id FROM site_hosts WHERE hostname=$1", host).Scan(&site)
	if errors.Is(e, pgx.ErrNoRows) {
		return 0, false, nil
	}
	if e != nil {
		return 0, false, e
	}
	return site, true, nil
}

// agentCheckExplainRequest enforces an agent key's application scope on the
// explain_request tool's input before the handler runs.
func (a *App) agentCheckExplainRequest(ctx context.Context, p agentPrincipal, tool string, payload json.RawMessage) (json.RawMessage, string, error) {
	input, ok := decodeExplainScopeInput(payload)
	if !ok {
		return nil, "", refused("input must be an object with id or request", refusalProblem{Code: codeInvalidValue, Field: "input", Hint: "pass {id} for a recorded request or {request:{...}} for a described one"})
	}
	if e := validateExplainInput(input); e != nil {
		return nil, "", e
	}
	if input.ID != 0 {
		return a.agentCheckAccessLogSite(ctx, p, tool, input.ID, payload)
	}
	return a.agentCheckExplainApplicationScope(ctx, p, tool, payload, input.Request)
}

func (a *App) agentCheckExplainApplicationScope(ctx context.Context, p agentPrincipal, tool string, payload json.RawMessage, request *explainRequestSpec) (json.RawMessage, string, error) {
	if request.SiteID > 0 {
		if !scopeCovers(p.ApplicationScope, []int64{request.SiteID}) {
			return a.agentRefuseScope(ctx, p, tool, "input.request.site_id", "application is outside this key's application scope")
		}
		return payload, "", nil
	}
	host := requestHost(request.Host)
	if host == "" {
		return nil, "", refused("input must name an application", refusalProblem{Code: codeMissingField, Field: "input.request.site_id", Hint: "set request.site_id or request.host"})
	}
	site, found, e := explainHostSite(ctx, a.db, host)
	if e != nil {
		return nil, "", e
	}
	if found && !scopeCovers(p.ApplicationScope, []int64{site}) {
		return a.agentRefuseScope(ctx, p, tool, "input.request.site_id", "application is outside this key's application scope")
	}
	return payload, "", nil
}
