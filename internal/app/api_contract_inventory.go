package app

import (
	"context"
	"errors"
	"sort"
	"time"

	"github.com/jackc/pgx/v5"
)

// API contract inventory read (stage 1 observed traffic, #593). The inventory
// lists every endpoint the current contract declares plus every undeclared
// endpoint observed in validated traffic, each with its observed traffic
// statistics when seen. Declared endpoints come from api_endpoints; the
// statistics come from api_endpoint_traffic, which survives contract
// re-imports. The read is bounded by the contract import endpoint limit plus
// the undeclared traffic cap.

// contractInventoryEndpoint is one inventory row: a declared or undeclared
// endpoint with its observed traffic. first_seen and last_seen are absent for
// a declared endpoint that has not yet seen traffic.
type contractInventoryEndpoint struct {
	Method       string          `json:"method"`
	Path         string          `json:"path"`
	Parameters   []contractParam `json:"parameters"`
	ContentTypes []string        `json:"request_content_types"`
	Declared     bool            `json:"declared"`
	RequestCount int64           `json:"request_count"`
	FirstSeen    *time.Time      `json:"first_seen,omitempty"`
	LastSeen     *time.Time      `json:"last_seen,omitempty"`
}

// contractInventoryTraffic is one stored observed-traffic row.
type contractInventoryTraffic struct {
	method, path string
	declared     bool
	first, last  time.Time
	count        int64
}

// contractInventory reads the current contract's declared endpoints merged
// with the application's observed traffic. It returns the same 404 as the
// other contract reads when no contract has been imported.
func (a *App) contractInventory(ctx context.Context, site int64) ([]contractInventoryEndpoint, error) {
	var contractID int64
	if e := a.db.QueryRow(ctx, "SELECT id FROM api_contracts WHERE site_id=$1 ORDER BY id DESC LIMIT 1", site).Scan(&contractID); e != nil {
		if errors.Is(e, pgx.ErrNoRows) {
			return nil, apiError{404, "no API contract imported"}
		}
		return nil, e
	}
	declared, e := a.contractDeclaredInventory(ctx, site, contractID)
	if e != nil {
		return nil, e
	}
	traffic, e := a.contractTrafficInventory(ctx, site)
	if e != nil {
		return nil, e
	}
	return mergeContractInventory(declared, traffic), nil
}

// contractDeclaredInventory reads the inventory rows derived from the current
// contract document.
func (a *App) contractDeclaredInventory(ctx context.Context, site, contractID int64) ([]contractEndpoint, error) {
	rows, e := a.db.Query(ctx,
		"SELECT method,path,parameters,content_types FROM api_endpoints WHERE site_id=$1 AND contract_id=$2 ORDER BY path,method",
		site, contractID)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	return contractScanEndpoints(rows)
}

// contractTrafficInventory reads the application's stored observed-traffic
// rows, bounded by the declared inventory limit and the undeclared cap.
func (a *App) contractTrafficInventory(ctx context.Context, site int64) ([]contractInventoryTraffic, error) {
	rows, e := a.db.Query(ctx,
		"SELECT method,path,declared,first_seen,last_seen,request_count FROM api_endpoint_traffic WHERE site_id=$1 ORDER BY path,method LIMIT $2",
		site, contractMaxEndpoints+contractUndeclaredTrafficLimit)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	traffic := []contractInventoryTraffic{}
	for rows.Next() {
		var row contractInventoryTraffic
		if e = rows.Scan(&row.method, &row.path, &row.declared, &row.first, &row.last, &row.count); e != nil {
			return nil, e
		}
		traffic = append(traffic, row)
	}
	return traffic, rows.Err()
}

// mergeContractInventory joins the declared inventory with the observed
// traffic: every declared endpoint stays listed with its statistics attached,
// and every observed endpoint the current contract does not declare is added
// as an undeclared entry. The result is ordered by path then method.
func mergeContractInventory(declared []contractEndpoint, traffic []contractInventoryTraffic) []contractInventoryEndpoint {
	stats := make(map[[2]string]contractInventoryTraffic, len(traffic))
	for _, row := range traffic {
		stats[[2]string{row.method, row.path}] = row
	}
	listed := make(map[[2]string]bool, len(declared))
	out := make([]contractInventoryEndpoint, 0, len(declared)+len(traffic))
	for _, endpoint := range declared {
		key := [2]string{endpoint.Method, endpoint.Path}
		listed[key] = true
		entry := contractInventoryEndpoint{Method: endpoint.Method, Path: endpoint.Path, Parameters: endpoint.Parameters, ContentTypes: endpoint.ContentTypes, Declared: true}
		if row, ok := stats[key]; ok {
			first, last := row.first, row.last
			entry.RequestCount, entry.FirstSeen, entry.LastSeen = row.count, &first, &last
		}
		out = append(out, entry)
	}
	for _, row := range traffic {
		if listed[[2]string{row.method, row.path}] {
			continue
		}
		first, last := row.first, row.last
		out = append(out, contractInventoryEndpoint{Method: row.method, Path: row.path, Declared: false, RequestCount: row.count, FirstSeen: &first, LastSeen: &last})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Path != out[j].Path {
			return out[i].Path < out[j].Path
		}
		return out[i].Method < out[j].Method
	})
	return out
}
