package app

import (
	"context"
	"sort"
	"time"

	"github.com/jackc/pgx/v5"
)

// Observed API endpoint traffic (API contract stage 1, #593). Every request
// the contract validator inspects is counted per endpoint identity — the
// matched method and path template for a declared operation, or the matched
// template / bounded observed path for an undeclared one. The counts live in
// api_endpoint_traffic, keyed by application, method and path, apart from
// api_endpoints (which every import replaces wholesale), so first seen, last
// seen and request count survive a contract re-import; a re-import only
// reclassifies the stored rows as declared or undeclared against the new
// inventory.
//
// Writes run off the request path inside the access-log batch transaction,
// aggregated per endpoint for the batch. Cardinality is bounded: declared
// endpoints cannot exceed the contract import limit, and at most
// contractUndeclaredTrafficLimit undeclared endpoints are retained per
// application (the most recently seen win; older rows are evicted).

const contractUndeclaredTrafficLimit = 256

// contractTrafficLockSQL serialises the per-site upsert and prune across
// replicas for the duration of the batch transaction, so concurrent batches
// cannot both insert past the undeclared cap.
const contractTrafficLockSQL = "SELECT pg_advisory_xact_lock(hashtext('api_endpoint_traffic:' || ($1::bigint)::text))"

const contractTrafficUpsertSQL = `INSERT INTO api_endpoint_traffic(site_id,method,path,declared,first_seen,last_seen,request_count)
SELECT $1, u.method, u.path, u.declared, u.first_seen, u.last_seen, u.request_count
FROM unnest($2::text[],$3::text[],$4::boolean[],$5::timestamptz[],$6::timestamptz[],$7::bigint[])
  AS u(method,path,declared,first_seen,last_seen,request_count)
ON CONFLICT(site_id,method,path) DO UPDATE SET
  declared=EXCLUDED.declared,
  first_seen=LEAST(api_endpoint_traffic.first_seen,EXCLUDED.first_seen),
  last_seen=GREATEST(api_endpoint_traffic.last_seen,EXCLUDED.last_seen),
  request_count=api_endpoint_traffic.request_count+EXCLUDED.request_count`

const contractTrafficPruneSQL = `DELETE FROM api_endpoint_traffic WHERE ctid IN (
  SELECT ctid FROM api_endpoint_traffic WHERE site_id=$1 AND NOT declared
  ORDER BY last_seen DESC, method, path OFFSET $2)`

// contractTrafficKey identifies one observed endpoint row.
type contractTrafficKey struct {
	site         int64
	method, path string
}

// contractTrafficStat aggregates one batch's events for one endpoint.
type contractTrafficStat struct {
	site         int64
	method, path string
	declared     bool
	first, last  time.Time
	count        int64
}

// contractTrafficStats folds the batch's contract-validated events into one
// aggregate per endpoint, ordered by application, method and path.
func contractTrafficStats(batch []accessEvent) []contractTrafficStat {
	byKey := map[contractTrafficKey]*contractTrafficStat{}
	for _, event := range batch {
		if event.contractMethod == "" || event.contractPath == "" {
			continue
		}
		key := contractTrafficKey{site: event.site, method: event.contractMethod, path: event.contractPath}
		stat := byKey[key]
		if stat == nil {
			stat = &contractTrafficStat{site: key.site, method: key.method, path: key.path, first: event.at, last: event.at}
			byKey[key] = stat
		}
		if event.at.Before(stat.first) {
			stat.first = event.at
		}
		if event.at.After(stat.last) {
			stat.last = event.at
		}
		stat.declared = event.contractDeclared
		stat.count++
	}
	out := make([]contractTrafficStat, 0, len(byKey))
	for _, stat := range byKey {
		out = append(out, *stat)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].site != out[j].site {
			return out[i].site < out[j].site
		}
		if out[i].method != out[j].method {
			return out[i].method < out[j].method
		}
		return out[i].path < out[j].path
	})
	return out
}

// storeContractTraffic upserts the batch's observed endpoint statistics and
// prunes undeclared rows past the per-application cap. It runs inside the
// access-log batch transaction; events that were not contract-validated carry
// no endpoint and are skipped.
func storeContractTraffic(ctx context.Context, tx pgx.Tx, batch []accessEvent) error {
	stats := contractTrafficStats(batch)
	for start := 0; start < len(stats); {
		site := stats[start].site
		end := start + 1
		for end < len(stats) && stats[end].site == site {
			end++
		}
		if e := storeSiteContractTraffic(ctx, tx, stats[start:end]); e != nil {
			return e
		}
		start = end
	}
	return nil
}

// storeSiteContractTraffic upserts one application's stats in one statement
// and prunes its undeclared rows. The advisory lock is held until the
// transaction commits.
func storeSiteContractTraffic(ctx context.Context, tx pgx.Tx, stats []contractTrafficStat) error {
	site := stats[0].site
	if _, e := tx.Exec(ctx, contractTrafficLockSQL, site); e != nil {
		return e
	}
	methods := make([]string, len(stats))
	paths := make([]string, len(stats))
	declared := make([]bool, len(stats))
	firstSeen := make([]time.Time, len(stats))
	lastSeen := make([]time.Time, len(stats))
	counts := make([]int64, len(stats))
	for n, stat := range stats {
		methods[n], paths[n], declared[n] = stat.method, stat.path, stat.declared
		firstSeen[n], lastSeen[n], counts[n] = stat.first, stat.last, stat.count
	}
	if _, e := tx.Exec(ctx, contractTrafficUpsertSQL, site, methods, paths, declared, firstSeen, lastSeen, counts); e != nil {
		return e
	}
	return contractPruneUndeclaredTraffic(ctx, tx, site)
}

// contractPruneUndeclaredTraffic keeps at most contractUndeclaredTrafficLimit
// undeclared endpoints per application, evicting the least recently seen.
func contractPruneUndeclaredTraffic(ctx context.Context, tx pgx.Tx, site int64) error {
	_, e := tx.Exec(ctx, contractTrafficPruneSQL, site, contractUndeclaredTrafficLimit)
	return e
}

// contractReclassifyTraffic re-derives the declared flag of every stored
// traffic row against the freshly imported endpoint inventory, then applies
// the undeclared cap to rows the new contract no longer declares.
func contractReclassifyTraffic(ctx context.Context, tx pgx.Tx, site int64) error {
	if _, e := tx.Exec(ctx, contractTrafficLockSQL, site); e != nil {
		return e
	}
	if _, e := tx.Exec(ctx, `UPDATE api_endpoint_traffic t SET declared = EXISTS (
  SELECT 1 FROM api_endpoints e WHERE e.site_id=t.site_id AND e.method=t.method AND e.path=t.path)
WHERE t.site_id=$1`, site); e != nil {
		return e
	}
	return contractPruneUndeclaredTraffic(ctx, tx, site)
}
