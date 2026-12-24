package app

import (
	"log/slog"
	"net/http"
)

// managedRequestEngine resolves the managed-signature engine a request's
// selected policy compiles to, compiling it on demand. A compile failure
// under Block rejects the request closed (503, managed_signature_engine_error)
// and reports ok=false, so the caller stops. Every other outcome returns the
// policy's tuning with either the runtime or compiling=true, which the caller
// reports as a "compiling" inspection — inspection is never skipped.
func (a *App) managedRequestEngine(site Site, selected *compiledPolicyBinding, w http.ResponseWriter, r *http.Request) (runtime *managedSignatureRuntime, options managedSignatureOptions, compiling bool, ok bool) {
	if selected == nil || selected.ManagedKey == "" {
		return nil, options, false, true
	}
	options = selected.ManagedOptions
	runtime, e := a.acquireManagedEngine(selected.ManagedSet, selected.ManagedKey, selected.ManagedOptions)
	if e != nil {
		if options.Mode == "block" {
			site.rejectRequest(w, r, http.StatusServiceUnavailable, "managed_signature_engine_error")
			return nil, options, false, false
		}
		slog.Error("managed signature engine compile failed", "policy", selected.ID, "error", e)
	}
	return runtime, options, runtime == nil, true
}

// managedCompilingResult reports a request that arrived while its engine was
// still compiling. Inspection is never skipped: Observe records a "compiling"
// inspection and the request continues (serve=true); Block fails closed with
// 503 and reports serve=false, so the caller stops.
func managedCompilingResult(options managedSignatureOptions, site Site, w http.ResponseWriter, r *http.Request) (result managedSignatureResult, serve bool) {
	if options.Mode == "block" {
		site.rejectRequest(w, r, http.StatusServiceUnavailable, "managed_signature_engine_compiling")
		return result, false
	}
	return managedSignatureResult{SetID: options.SetID, Mode: options.Mode, Inspection: "compiling", RuleIDs: []int{}}, true
}
