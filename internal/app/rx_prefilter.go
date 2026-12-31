package app

// Rx pre-filter (issue #1241). Coraza's SecRxPreFilter builds a cheap
// necessary-condition check for each @rx pattern at rule-load time and skips
// the full regex evaluation only when the input lacks a literal the pattern
// requires or is shorter than its minimum match length. The prefilter never
// decides that a value matches: any uncertainty (non-ASCII input with a
// case-insensitive pattern, an unparseable pattern, an unknown AST node)
// falls through to the full regex, so the decision is unchanged.

// rxPreFilterDirective returns the SecLang directive that sets Coraza's @rx
// pre-filter for the shared managed engine base.
func rxPreFilterDirective() string {
	return "SecRxPreFilter On\n"
}
