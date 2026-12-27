package app

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
)

// applyBundle validates and writes the bundle inside the caller's
// transaction. Sections run in dependency order and every write goes through
// the same validators the dashboard API uses, so a malformed bundle fails with
// the API's own errors instead of reaching the load path.
func (a *App) applyBundle(ctx context.Context, tx pgx.Tx, bundle *configBundle, actor string) (*importReport, error) {
	s := &importScope{
		ctx:     ctx,
		tx:      tx,
		bundle:  bundle,
		actor:   actor,
		report:  &importReport{Changes: []importChange{}, Summary: map[string][3]int{}},
		certs:   map[string]int64{},
		sites:   map[string]int64{},
		rules:   map[int64]int64{},
		objects: map[int64]int64{},
		groups:  map[int64]int64{},
	}
	for _, step := range []func() error{
		s.importAddresses,
		s.importCertificates,
		s.importSignatureSets,
		s.importSites,
		s.importRules,
		s.importPolicies,
		s.importRuleFeeds,
		s.importAlertRules,
		s.importSettings,
	} {
		if e := step(); e != nil {
			return nil, e
		}
	}
	if e := checkPolicyAssignments(ctx, tx); e != nil {
		return nil, e
	}
	if e := validateAddressConsumers(ctx, tx); e != nil {
		return nil, e
	}
	return s.report, nil
}

// importScope threads the state every section importer shares: the
// transaction the whole import runs in, the bundle being applied, the report
// each section records into, and the ID maps earlier sections create for
// later ones to remap exported references against.
type importScope struct {
	ctx    context.Context
	tx     pgx.Tx
	bundle *configBundle
	actor  string
	report *importReport

	certs   map[string]int64 // certificate name -> target ID
	sites   map[string]int64 // site name -> target ID
	rules   map[int64]int64  // bundle rule ID -> target ID
	objects map[int64]int64  // bundle address-object ID -> target ID
	groups  map[int64]int64  // bundle address-group ID -> target ID
}

// importSignatureSets verifies every managed signature set the bundle
// references is loaded on this deployment with the digest it expects: sets
// are installation-level content, so a bundle only carries the reference.
func (s *importScope) importSignatureSets() error {
	for _, item := range s.bundle.SignatureSets {
		var digest string
		e := s.tx.QueryRow(s.ctx, "SELECT digest FROM signature_sets WHERE id=$1", item.ID).Scan(&digest)
		if errors.Is(e, pgx.ErrNoRows) {
			return invalid("managed signature set '" + item.ID + "' (" + item.Name + " " + item.Version + ") is not loaded on this deployment; install it before importing this bundle")
		}
		if e != nil {
			return e
		}
		if digest != item.Digest {
			return invalid("managed signature set '" + item.ID + "' has digest " + digest + " but the bundle expects " + item.Digest + "; install the matching set version before importing")
		}
		s.report.record("signature_sets", "skip", item.ID, "reference verified against the loaded set")
	}
	return nil
}

// remapSelectionIDs rewrites exported address references to the IDs this
// import created. Unresolvable references fail the import: policy and
// protection settings must never point at objects the target lacks.
func remapSelectionIDs(selection *addressSelection, objects, groups map[int64]int64) error {
	for index, id := range selection.ObjectIDs {
		mapped, ok := objects[id]
		if !ok {
			return invalid("settings reference an address object that the bundle does not contain")
		}
		selection.ObjectIDs[index] = mapped
	}
	for index, id := range selection.GroupIDs {
		mapped, ok := groups[id]
		if !ok {
			return invalid("settings reference an address group that the bundle does not contain")
		}
		selection.GroupIDs[index] = mapped
	}
	return nil
}
