package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
)

// API contract routes (#237 stage 1). The import stores one versioned,
// audited OpenAPI document per application and replaces the derived endpoint
// inventory wholesale; reads summarize the current contract and list its
// inventory. The strict document parse lives in openapi_contract.go.

func (a *App) apiContractImport(w http.ResponseWriter, r *http.Request, i identity) error {
	site, e := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if e != nil {
		return refused("site id must be an integer", refusalProblem{Code: codeInvalidValue, Field: "id", Received: r.PathValue("id"), Hint: "use a positive integer application id in the path"})
	}
	var input struct {
		Document any `json:"document"`
	}
	if e = decode(w, r, &input); e != nil {
		return e
	}
	stored, endpoints, e := parseContractDocument(input.Document)
	if e != nil {
		return e
	}
	ctx := r.Context()
	tx, e := a.db.Begin(ctx)
	if e != nil {
		return e
	}
	defer rollbackContract(ctx, tx)
	contractID, e := contractStore(ctx, tx, site, contractParsed{stored: stored, endpoints: endpoints}, i.Username)
	if e != nil {
		return e
	}
	if e = tx.Commit(ctx); e != nil {
		return e
	}
	respond(w, 201, map[string]any{"id": contractID, "endpoints": len(endpoints)})
	return nil
}

// contractParsed bundles what parsing one document produced: the normalized
// JSON for storage and the derived endpoint inventory.
type contractParsed struct {
	stored    []byte
	endpoints []contractEndpoint
}

// rollbackContract rolls back an unfinished import transaction, treating the
// expected ErrTxClosed after a successful commit as success.
func rollbackContract(ctx context.Context, tx pgx.Tx) {
	if e := tx.Rollback(ctx); e != nil && !errors.Is(e, pgx.ErrTxClosed) {
		slog.Warn("api contract rollback failed", "error", e)
	}
}

// contractStore writes one contract import inside the caller's transaction:
// the versioned document row, the wholesale inventory replacement and the
// audit event, returning the new contract id.
func contractStore(ctx context.Context, tx pgx.Tx, site int64, parsed contractParsed, actor string) (int64, error) {
	if _, e := tx.Exec(ctx, "SELECT version FROM config_version WHERE id FOR UPDATE"); e != nil {
		return 0, e
	}
	if e := contractRequireSite(ctx, tx, site); e != nil {
		return 0, e
	}
	var contractID int64
	if e := tx.QueryRow(ctx,
		"INSERT INTO api_contracts(site_id,document,endpoints,actor) VALUES($1,$2::jsonb,$3,$4) RETURNING id",
		site, string(parsed.stored), len(parsed.endpoints), actor).Scan(&contractID); e != nil {
		return 0, e
	}
	if e := contractReplaceEndpoints(ctx, tx, site, contractID, parsed.endpoints); e != nil {
		return 0, e
	}
	if e := contractReclassifyTraffic(ctx, tx, site); e != nil {
		return 0, e
	}
	if e := audit(ctx, tx, actor, "api_contract.imported",
		fmt.Sprintf("site:%d endpoints:%d contract:%d", site, len(parsed.endpoints), contractID)); e != nil {
		return 0, e
	}
	if _, e := tx.Exec(ctx, "UPDATE config_version SET version=version+1 WHERE id"); e != nil {
		return 0, e
	}
	return contractID, nil
}

// contractRequireSite turns a missing application into a 404 inside the
// import's own transaction, before any contract row is written.
func contractRequireSite(ctx context.Context, tx pgx.Tx, site int64) error {
	var exists bool
	if e := tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM sites WHERE id=$1)", site).Scan(&exists); e != nil {
		return e
	}
	if !exists {
		return refusedAt(404, "site not found", refusalProblem{Code: codeNotFound, Field: "id", Received: site, Hint: "list applications and use a current application id"})
	}
	return nil
}

// contractReplaceEndpoints deletes the previous inventory and inserts the
// new one wholesale, so the inventory always describes exactly the current
// document.
func contractReplaceEndpoints(ctx context.Context, tx pgx.Tx, site, contractID int64, endpoints []contractEndpoint) error {
	if _, e := tx.Exec(ctx, "DELETE FROM api_endpoints WHERE site_id=$1", site); e != nil {
		return e
	}
	if len(endpoints) == 0 {
		return nil
	}
	batch := &pgx.Batch{}
	for _, endpoint := range endpoints {
		encoded, e := json.Marshal(contractParamList(endpoint.Parameters))
		if e != nil {
			return e
		}
		contentTypes := endpoint.ContentTypes
		if contentTypes == nil {
			contentTypes = []string{}
		}
		batch.Queue(
			"INSERT INTO api_endpoints(site_id,contract_id,method,path,parameters,content_types) VALUES($1,$2,$3,$4,$5::jsonb,$6)",
			site, contractID, endpoint.Method, endpoint.Path, string(encoded), contentTypes)
	}
	results := tx.SendBatch(ctx, batch)
	for range endpoints {
		if _, e := results.Exec(); e != nil {
			return contractCloseBatch(results, e)
		}
	}
	if e := results.Close(); e != nil {
		return e
	}
	return nil
}

// contractCloseBatch closes a partially-executed batch's results, keeping the
// execution error as the failure even if the close also fails.
func contractCloseBatch(results pgx.BatchResults, cause error) error {
	if e := results.Close(); e != nil {
		slog.Warn("api contract batch close failed", "error", e)
	}
	return cause
}

// contractParamList normalizes a nil parameter slice to empty so jsonb
// stores [] rather than null.
func contractParamList(parameters []contractParam) []contractParam {
	if parameters == nil {
		return []contractParam{}
	}
	return parameters
}

func (a *App) apiContractCurrent(w http.ResponseWriter, r *http.Request, _ identity) error {
	site, e := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if e != nil {
		return refused("site id must be an integer", refusalProblem{Code: codeInvalidValue, Field: "id", Received: r.PathValue("id"), Hint: "use a positive integer application id in the path"})
	}
	var current struct {
		ID        int64     `json:"id"`
		Endpoints int       `json:"endpoints"`
		Actor     string    `json:"actor"`
		CreatedAt time.Time `json:"created_at"`
	}
	e = a.db.QueryRow(r.Context(),
		"SELECT id,endpoints,actor,created_at FROM api_contracts WHERE site_id=$1 ORDER BY id DESC LIMIT 1", site).
		Scan(&current.ID, &current.Endpoints, &current.Actor, &current.CreatedAt)
	if errors.Is(e, pgx.ErrNoRows) {
		return apiError{404, "no API contract imported"}
	}
	if e != nil {
		return e
	}
	respond(w, 200, current)
	return nil
}

func (a *App) apiContractEndpoints(w http.ResponseWriter, r *http.Request, _ identity) error {
	site, e := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if e != nil {
		return refused("site id must be an integer", refusalProblem{Code: codeInvalidValue, Field: "id", Received: r.PathValue("id"), Hint: "use a positive integer application id in the path"})
	}
	endpoints, e := a.contractInventory(r.Context(), site)
	if e != nil {
		return e
	}
	respond(w, 200, map[string]any{"endpoints": endpoints})
	return nil
}

// contractScanEndpoints reads the stored inventory rows and normalizes the
// empty arrays the columns yield so the read matches what parsing the same
// document produces.
func contractScanEndpoints(rows pgx.Rows) ([]contractEndpoint, error) {
	endpoints := []contractEndpoint{}
	for rows.Next() {
		var endpoint contractEndpoint
		var parameters []byte
		if e := rows.Scan(&endpoint.Method, &endpoint.Path, &parameters, &endpoint.ContentTypes); e != nil {
			return nil, e
		}
		if e := json.Unmarshal(parameters, &endpoint.Parameters); e != nil {
			return nil, e
		}
		if len(endpoint.Parameters) == 0 {
			endpoint.Parameters = nil
		}
		if len(endpoint.ContentTypes) == 0 {
			endpoint.ContentTypes = nil
		}
		endpoints = append(endpoints, endpoint)
	}
	return endpoints, rows.Err()
}
