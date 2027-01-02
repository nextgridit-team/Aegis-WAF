package app

import (
	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
)

// applyParameterExclusions applies the parameter-scoped scoped exclusions now
// that the query, header and path argument collections are populated, before
// phase 1 runs; the body arguments arrive later and are checked after the
// body processor ran (foldedParameterConflict).
func (d *managedInspection) applyParameterExclusions() error {
	applied, e := applySignatureParameterExceptions(d.transaction, d.runtime.ParameterRuleHelpers, d.options.ScopedExclusions, d.exceptionScope(), d.declinedParameters)
	if e != nil {
		return e
	}
	d.appliedParameters = applied
	return nil
}

// foldedParameterConflict returns the parameters this pass removed that the
// transaction now files a folded alias under: a removal for the literal name
// would exempt that alias too (issue #530), so the parameter has to be
// declined and the request inspected again without it. The argument
// collections are complete only after the body processor ran.
func (d *managedInspection) foldedParameterConflict() []string {
	if len(d.appliedParameters) == 0 {
		return nil
	}
	state, ok := d.transaction.(plugintypes.TransactionState)
	if !ok {
		// The collections cannot be read: decline them all (fail closed).
		return d.appliedParameters
	}
	arguments := state.Variables()
	var conflict []string
	for _, name := range d.appliedParameters {
		if foldedAliasFiled(arguments.ArgsGet(), name) || foldedAliasFiled(arguments.ArgsPost(), name) {
			conflict = append(conflict, name)
		}
	}
	return conflict
}
