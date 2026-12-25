package app

import (
	"log/slog"
	"net/http"
)

// managedEngineState reports how a request's managed-signature engine
// resolved: the policy has no managed signatures, the runtime is ready, its
// first build is still in progress, or the build failed.
type managedEngineState int

const (
	managedEngineAbsent managedEngineState = iota
	managedEngineReady
	managedEngineCompiling
	managedEngineFailed
)

// managedRequestEngine resolves the managed-signature engine a request's
// selected policy compiles to, compiling it on demand. It reports the state
// the caller handles: absent or ready continue to inspection; compiling or
// failed are answered by the caller according to the policy's mode. A failed
// build is logged so its cause is visible without stopping Observe traffic.
func (a *App) managedRequestEngine(selected *compiledPolicyBinding) (runtime *managedSignatureRuntime, options managedSignatureOptions, state managedEngineState) {
	if selected == nil || selected.ManagedKey == "" {
		return nil, options, managedEngineAbsent
	}
	options = selected.ManagedOptions
	runtime, e := a.acquireManagedEngine(selected.ManagedSet, selected.ManagedKey, selected.ManagedOptions)
	if e != nil {
		slog.Error("managed signature engine compile failed", "policy", selected.ID, "error", e)
		return nil, options, managedEngineFailed
	}
	if runtime == nil {
		return nil, options, managedEngineCompiling
	}
	return runtime, options, managedEngineReady
}

// engineUnavailableResult records the managed inspection state for a request
// answered or forwarded while its engine is not ready.
func engineUnavailableResult(options managedSignatureOptions, state managedEngineState) managedSignatureResult {
	inspection := "compiling"
	if state == managedEngineFailed {
		inspection = "error"
	}
	return managedSignatureResult{SetID: options.SetID, Mode: options.Mode, Inspection: inspection, RuleIDs: []int{}}
}

// managedCompilingResult reports a request that arrived while its engine was
// not ready. Under Block it rejects the request with 503 and reports
// answered=true; otherwise it records the engine state and reports
// answered=false so the request continues (inspection is never skipped).
func managedCompilingResult(options managedSignatureOptions, state managedEngineState, site Site, w http.ResponseWriter, r *http.Request) (result managedSignatureResult, answered bool) {
	result = engineUnavailableResult(options, state)
	if options.Mode != "block" {
		return result, false
	}
	code := "managed_signature_engine_compiling"
	if state == managedEngineFailed {
		code = "managed_signature_engine_error"
	}
	site.rejectRequest(w, r, http.StatusServiceUnavailable, code)
	return result, true
}
