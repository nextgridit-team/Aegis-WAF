package app

// Rx pre-filter (issue #1241). Coraza's SecRxPreFilter builds a cheap
// necessary-condition check for each @rx pattern at rule-load time and skips
// the full regex evaluation only when the input lacks a literal the pattern
// requires or is shorter than its minimum match length. The prefilter never
// decides that a value matches: any uncertainty (non-ASCII input with a
// case-insensitive pattern, an unparseable pattern, an unknown AST node)
// falls through to the full regex, so the decision is unchanged.
//
// It is enabled on the managed engine base by default because it removes
// most regex evaluations on JSON and browser traffic. Operators can turn it
// off per policy with rx_prefilter=off, which compiles a separate engine
// (the setting is part of the shared-engine key).

// rxPreFilterDirective returns the SecLang directive that sets Coraza's @rx
// pre-filter for an engine compiled from the normalized managed options.
func rxPreFilterDirective(options managedSignatureOptions) string {
	if options.RxPreFilter == "off" {
		return "SecRxPreFilter Off\n"
	}
	return "SecRxPreFilter On\n"
}

// normalizeRxPreFilterOptions defaults the pre-filter to on and rejects any
// other value.
func normalizeRxPreFilterOptions(o *managedSignatureOptions) error {
	if o.RxPreFilter == "" {
		o.RxPreFilter = "on"
	}
	if o.RxPreFilter != "on" && o.RxPreFilter != "off" {
		return refused("rx prefilter must be on or off", refusalProblem{Code: codeInvalidValue, Field: "spec.managed_signatures." + "rx_prefilter", Received: o.RxPreFilter, Allowed: []string{"on", "off"}, Hint: "set the option to on or off"})
	}
	return nil
}

func init() { registerOptionNormaliser(normalizeRxPreFilterOptions) }
