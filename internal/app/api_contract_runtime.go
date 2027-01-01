package app

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5"
)

// Runtime wiring for API contract validation (#237 stage 2): loading each
// application's latest stored document into the active snapshot, and running
// the validator on the request path in Observe.

// loadAPIContracts compiles the latest imported contract of every application
// into the snapshot. A stored document that no longer decodes is an error: the
// refresh retains the previous snapshot instead of silently dropping a
// contract the operator imported.
func loadAPIContracts(ctx context.Context, tx pgx.Tx, s *snapshot) error {
	s.contracts = map[int64]*apiContractValidator{}
	rows, e := tx.Query(ctx, "SELECT DISTINCT ON (site_id) site_id,document FROM api_contracts ORDER BY site_id,id DESC")
	if e != nil {
		return e
	}
	defer rows.Close()
	for rows.Next() {
		var site int64
		var stored []byte
		if e = rows.Scan(&site, &stored); e != nil {
			return e
		}
		validator, e := compileAPIContract(stored)
		if e != nil {
			return fmt.Errorf("contract for site %d: %w", site, e)
		}
		s.contracts[site] = validator
	}
	return rows.Err()
}

// validateAPIContract runs the application's contract validator when it has
// one and the request is still heading for the application. Violations are
// recorded on the access row; an application with enforcement enabled also
// blocks when at least one violation is in a blocked class and not covered by
// an endpoint-scoped exception. The matched endpoint identity rides on the
// flow so the access logger can count observed traffic for the inventory.
func (f *requestFlow) validateAPIContract() {
	validator := f.s.contracts[f.rt.site.ID]
	if validator == nil || f.skipContractValidation() {
		return
	}
	observation := validator.observeRequest(f.r)
	settings := f.s.contractEnforcement[f.rt.site.ID]
	observation = contractEnforcedObservation(settings, observation)
	f.violations = observation.Violations
	f.contractMethod, f.contractPath, f.contractDeclared = observation.Method, observation.Path, observation.Declared
	if len(f.violations) == 0 {
		return
	}
	f.signals = append(f.signals, "api_contract_violation")
	for _, violation := range f.violations {
		if violation.Rule == "anomaly" || violation.Rule == "unsupported_keyword" {
			f.signals = append(f.signals, "api_contract_anomaly")
			break
		}
	}
	if len(contractBlockingViolations(settings, observation)) > 0 {
		f.contractBlocked = true
		f.signals = append(f.signals, "api_contract_blocked")
	}
}

// skipContractValidation mirrors the earlier request-path stages: traffic that
// was answered at the gateway, bypassed the WAF, or already blocked is not
// contract-validated.
func (f *requestFlow) skipContractValidation() bool {
	return f.botEndpoint || f.trapHit || f.temporaryBlocked || f.network.Blocked || f.network.BypassWAF || f.protectionBlocked || f.blocked || f.methodBlocked
}

func init() { registerSnapshotSection(180, "API contracts", appSnapshotSection(loadAPIContracts)) }
