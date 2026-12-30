package app

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// Form honeypot injection (issue #373, deception stage 3): an option in a
// policy's deception settings adds one hidden input to eligible same-application
// POST forms on complete UTF-8 text/html 200 answers to GET on the configured
// routes. The option is off by default; an absent block or one with an empty
// route list leaves every response byte and header untouched. A submission that
// carries the per-installation field name records the honeypot_field client-risk
// signal and is stripped before forwarding, and the signal never blocks alone.
const (
	maxHoneypotRoutes  = 16
	honeypotFieldLimit = 256 << 10
	honeypotReadWait   = 5 * time.Second
	maxHoneypotForms   = 16
)

// honeypotFieldBases are ordinary-looking form field base names; the
// installation suffix keeps the generated name unique per installation.
var honeypotFieldBases = []string{
	"website", "company", "fax", "nickname", "homepage", "department",
	"organisation", "reference", "subject", "extension", "billing_email",
	"work_phone", "office", "contact_name", "secondary_email", "employer",
	"address_line2", "postcode", "title", "role_name", "account_ref",
	"preferred_name", "alternate_phone", "building", "room", "desk_number",
	"project", "branch", "customer_ref", "supplier", "division", "territory",
}

// honeypotFieldRoute is one stored rule selecting pages whose forms receive
// the hidden field: the normalized path pattern and the match mode.
type honeypotFieldRoute struct {
	PathPattern string `json:"path_pattern"`
	Match       string `json:"match,omitempty"`
}

// honeypotFieldRouteInput is the request twin of honeypotFieldRoute.
type honeypotFieldRouteInput struct {
	PathPattern string `json:"path_pattern"`
	Match       string `json:"match,omitempty"`
}

// honeypotFieldSettings is the stored honeypot field option.
type honeypotFieldSettings struct {
	Routes []honeypotFieldRoute `json:"routes,omitempty"`
}

// honeypotFieldSettingsInput is the request twin of honeypotFieldSettings.
type honeypotFieldSettingsInput struct {
	Routes []honeypotFieldRouteInput `json:"routes,omitempty"`
}

// compiledHoneypotRoute is one compiled honeypot field route.
type compiledHoneypotRoute struct {
	Pattern string
	Exact   bool
}

// compiledHoneypotField is the compiled honeypot field option; nil when off.
type compiledHoneypotField struct {
	Routes []compiledHoneypotRoute
}

// honeypotFieldKeys and honeypotFieldRouteKeys are the JSON keys the
// honeypot_field option and its route entries accept.
var (
	honeypotFieldKeys      = map[string]bool{"routes": true}
	honeypotFieldRouteKeys = map[string]bool{"path_pattern": true, "match": true}
)

// honeypotPlan carries the per-request decision to add the hidden field
// through the forwarding path. It is attached to the request context only
// when the selected policy enables the option and the request route matches.
type honeypotPlan struct {
	name   string
	host   string
	port   string
	limit  int
	cancel context.CancelFunc
	timeUS *int64
}

type honeypotContextKey struct{}

// rejectUnknownHoneypotFieldKeys reports unknown keys in the
// deception.honeypot_field object and its route entries by name, mirroring the
// hidden-link guard. Malformed JSON is left to the strict decode step.
func rejectUnknownHoneypotFieldKeys(raw json.RawMessage) error {
	if len(raw) == 0 {
		return nil
	}
	var settings map[string]json.RawMessage
	if e := json.Unmarshal(raw, &settings); e == nil {
		for _, key := range sortedKeys(settings) {
			if !honeypotFieldKeys[key] {
				return refused(fmt.Sprintf("deception honeypot_field has unknown key %q; allowed keys are routes", key), refusalProblem{Code: codeUnknownField, Field: "spec.deception.honeypot_field." + key, Allowed: []string{"routes"}, Hint: "remove the unknown honeypot_field key"})
			}
		}
		return rejectUnknownHoneypotRouteKeys(settings["routes"])
	}
	return nil
}

// rejectUnknownHoneypotRouteKeys reports unknown keys in a honeypot route
// entry by name.
func rejectUnknownHoneypotRouteKeys(raw json.RawMessage) error {
	var routes []map[string]json.RawMessage
	if e := json.Unmarshal(raw, &routes); e == nil {
		for n, route := range routes {
			for _, key := range sortedKeys(route) {
				if !honeypotFieldRouteKeys[key] {
					return refused(fmt.Sprintf("deception honeypot_field route %d has unknown key %q; allowed keys are path_pattern and match", n+1, key), refusalProblem{Code: codeUnknownField, Field: fmt.Sprintf("spec.deception.honeypot_field.routes[%d].%s", n, key), Allowed: []string{"path_pattern", "match"}, Hint: "remove the unknown honeypot_field route key"})
				}
			}
		}
	}
	return nil
}

// normalizeHoneypotFieldRoute validates one honeypot route and returns it with
// defaults materialized: the pattern in its normalized spelling and the match
// mode explicit. A prefix pattern of / is refused because it would select
// every page; an exact / selects only the root page and is allowed.
func normalizeHoneypotFieldRoute(pattern, match string) (honeypotFieldRoute, error) {
	if match == "" {
		match = "prefix"
	}
	if match != "prefix" && match != "exact" {
		return honeypotFieldRoute{}, refused("deception honeypot_field match must be prefix or exact", refusalProblem{Code: codeInvalidValue, Field: "spec.deception.honeypot_field.routes.match", Received: match, Allowed: []string{"prefix", "exact"}, Hint: "set match to prefix or exact"})
	}
	if pattern == "" || len(pattern) > maxTrapPattern || !strings.HasPrefix(pattern, "/") || strings.ContainsRune(pattern, 0) {
		return honeypotFieldRoute{}, refused("deception honeypot_field path_pattern must start with / and be at most 1024 bytes", refusalProblem{Code: codeInvalidValue, Field: "spec.deception.honeypot_field.routes.path_pattern", Limit: maxLimit(maxTrapPattern, "bytes"), Hint: "start path_pattern with / and fit 1024 bytes"})
	}
	normalized := matchPath(pattern)
	if match == "prefix" && normalized == "/" {
		return honeypotFieldRoute{}, refused("deception honeypot_field prefix must not match every path; there is no all-pages choice", refusalProblem{Code: codeInvalidValue, Field: "spec.deception.honeypot_field.routes.path_pattern", Received: pattern, Hint: "use an exact path or a path prefix more specific than /"})
	}
	return honeypotFieldRoute{PathPattern: normalized, Match: match}, nil
}

// normalizeHoneypotField validates the optional honeypot_field option. An
// absent block or an empty route list means off.
func normalizeHoneypotField(in *honeypotFieldSettingsInput) (*honeypotFieldSettings, error) {
	if in == nil || len(in.Routes) == 0 {
		return nil, nil
	}
	if len(in.Routes) > maxHoneypotRoutes {
		return nil, honeypotRouteCapError(len(in.Routes))
	}
	routes := make([]honeypotFieldRoute, 0, len(in.Routes))
	for _, route := range in.Routes {
		normalized, e := normalizeHoneypotFieldRoute(route.PathPattern, route.Match)
		if e != nil {
			return nil, e
		}
		routes = append(routes, normalized)
	}
	return &honeypotFieldSettings{Routes: routes}, nil
}

// honeypotRouteCapError reports the 16-route cap for the honeypot_field option.
func honeypotRouteCapError(count int) error {
	return refused(fmt.Sprintf("at most %d deception honeypot_field routes per policy", maxHoneypotRoutes), refusalProblem{Code: codeTooMany, Field: "spec.deception.honeypot_field.routes", Received: count, Limit: maxLimit(maxHoneypotRoutes, "routes"), Hint: "keep at most the allowed number of honeypot_field routes"})
}

// compileHoneypotField validates the stored honeypot_field option and compiles
// the route list. Absent or empty compiles to nil (off).
func compileHoneypotField(s *honeypotFieldSettings) (*compiledHoneypotField, error) {
	if s == nil || len(s.Routes) == 0 {
		return nil, nil
	}
	if len(s.Routes) > maxHoneypotRoutes {
		return nil, honeypotRouteCapError(len(s.Routes))
	}
	routes := make([]compiledHoneypotRoute, 0, len(s.Routes))
	for _, route := range s.Routes {
		normalized, e := normalizeHoneypotFieldRoute(route.PathPattern, route.Match)
		if e != nil {
			return nil, e
		}
		routes = append(routes, compiledHoneypotRoute{Pattern: normalized.PathPattern, Exact: normalized.Match == "exact"})
	}
	return &compiledHoneypotField{Routes: routes}, nil
}

// validateCachedHoneypotField re-checks the compiled honeypot route list
// restored from the sealed snapshot cache: a corrupted cache must fail the
// restore instead of answering traffic with forged routes.
func validateCachedHoneypotField(field *compiledHoneypotField) (*compiledHoneypotField, error) {
	if field == nil || len(field.Routes) == 0 {
		return nil, nil
	}
	if len(field.Routes) > maxHoneypotRoutes {
		return nil, cachedHoneypotInvalid()
	}
	for _, route := range field.Routes {
		match := "prefix"
		if route.Exact {
			match = "exact"
		}
		normalized, e := normalizeHoneypotFieldRoute(route.Pattern, match)
		if e != nil || normalized.PathPattern != route.Pattern {
			return nil, cachedHoneypotInvalid()
		}
	}
	return field, nil
}

// cachedHoneypotInvalid reports a corrupted cached honeypot route list.
func cachedHoneypotInvalid() error {
	return refused("cached deception honeypot_field is invalid", refusalProblem{Code: codePrecondition, Field: "spec.deception.honeypot_field.routes", Hint: "re-save the policy deception settings"})
}

// composeHoneypotField unions the honeypot routes of stacked scope members,
// keeping first-seen order and deduplicating identical routes under the
// per-policy route cap.
func composeHoneypotField(current, next *honeypotFieldSettings) (*honeypotFieldSettings, error) {
	if next == nil || len(next.Routes) == 0 {
		return current, nil
	}
	merged := honeypotFieldSettingsInput{}
	seen := map[honeypotFieldRoute]bool{}
	if current != nil {
		appendHoneypotRoutes(seen, &merged, current.Routes)
	}
	appendHoneypotRoutes(seen, &merged, next.Routes)
	return normalizeHoneypotField(&merged)
}

// appendHoneypotRoutes adds unseen routes from source to merged in order.
func appendHoneypotRoutes(seen map[honeypotFieldRoute]bool, merged *honeypotFieldSettingsInput, source []honeypotFieldRoute) {
	for _, route := range source {
		if seen[route] {
			continue
		}
		seen[route] = true
		merged.Routes = append(merged.Routes, honeypotFieldRouteInput(route))
	}
}

// honeypotFieldNameFor derives this installation's form field name from the
// installation encryption key. Every installation has its own key, so the
// name differs per installation while staying stable across replicas and
// restarts that share the key.
func honeypotFieldNameFor(key []byte) string {
	mac := hmac.New(sha256.New, key)
	if _, e := mac.Write([]byte("aegis-honeypot-field-v1")); e != nil {
		panic(e)
	}
	sum := mac.Sum(nil)
	return honeypotFieldBases[int(sum[0])%len(honeypotFieldBases)] + "_" + hex.EncodeToString(sum[1:4])
}

// honeypotFieldName returns the installation's honeypot form field name.
func (a *App) honeypotFieldName() string {
	return honeypotFieldNameFor(a.cfg.Key)
}

// matchesPath reports whether the request path selects one of the configured
// honeypot field routes, comparing normalized paths.
func (h *compiledHoneypotField) matchesPath(path string) bool {
	if h == nil {
		return false
	}
	path = matchPath(path)
	for _, route := range h.Routes {
		if route.Exact {
			if path == route.Pattern {
				return true
			}
			continue
		}
		if strings.HasPrefix(path, route.Pattern) {
			return true
		}
	}
	return false
}

// honeypotFieldPlan builds the per-request injection plan, or nil when the
// option is off, the policy does not apply, the client bypasses the WAF, the
// request is not a GET on a web profile, or the path selects no route.
func (f *requestFlow) honeypotFieldPlan() *honeypotPlan {
	if !f.honeypotPlanApplies() {
		return nil
	}
	limit := f.selected.ManagedOptions.ResponseBodyLimit
	if limit <= 0 {
		limit = honeypotFieldLimit
	}
	return &honeypotPlan{name: f.app.honeypotFieldName(), host: requestHost(f.r.Host), port: requestPort(f.r, f.policy.forwardedProto(f.r)), limit: limit, timeUS: &f.honeypotUS}
}

// honeypotPlanApplies reports whether this request may receive the injected
// field: the option is on, the policy and route match, the client is not
// bypassed, and the request is a GET on a web profile.
func (f *requestFlow) honeypotPlanApplies() bool {
	if f.selected == nil || f.policy == nil || f.policy.honeypotField == nil || f.network.BypassWAF || f.rt == nil || f.app == nil {
		return false
	}
	if f.r.Method != http.MethodGet || f.rt.site.machineEndpoint() {
		return false
	}
	return f.policy.honeypotField.matchesPath(f.path)
}

// eligible reports whether the response is a complete UTF-8 text/html 200 GET
// answer within the buffer limit that may be changed.
func (p *honeypotPlan) eligible(response *http.Response) bool {
	if response.Request == nil || response.Request.Method != http.MethodGet || response.StatusCode != http.StatusOK {
		return false
	}
	if response.Body == nil || response.Body == http.NoBody || response.ContentLength > int64(p.limit) {
		return false
	}
	return hiddenLinkHeadersEligible(response.Header)
}

// apply adds the hidden field to eligible forms after response inspection.
// Any error, uncertainty or ineligible response leaves the original page bytes
// and headers untouched.
func (p *honeypotPlan) apply(response *http.Response) {
	if !p.eligible(response) {
		return
	}
	started := time.Now()
	original, ok := p.readBody(response)
	if p.timeUS != nil {
		*p.timeUS += time.Since(started).Microseconds()
	}
	if !ok {
		return
	}
	updated, changed, ok := injectHoneypotFields(original, p.name, p.host, p.port)
	if !ok || !changed || len(updated) > p.limit {
		response.Body = io.NopCloser(bytes.NewReader(original))
		return
	}
	response.Body = io.NopCloser(bytes.NewReader(updated))
	response.TransferEncoding = nil
	response.ContentLength = int64(len(updated))
	response.Header.Set("Content-Length", strconv.Itoa(len(updated)))
	weakenResponseETag(response.Header)
}

// readBody reads the complete response body within the configured limit. When
// the body exceeds the limit, fails or times out, it restores the original
// bytes for pass-through and reports false.
func (p *honeypotPlan) readBody(response *http.Response) ([]byte, bool) {
	timer := time.AfterFunc(honeypotReadWait, func() {
		if p.cancel != nil {
			p.cancel()
		}
	})
	prefix, readErr := io.ReadAll(io.LimitReader(response.Body, int64(p.limit)+1))
	stopped := timer.Stop()
	if readErr != nil || !stopped || len(prefix) > p.limit {
		response.Body = &replayResponseBody{prefix: bytes.NewReader(prefix), rest: response.Body}
		return nil, false
	}
	if e := response.Body.Close(); e != nil {
		slog.Debug("closing upstream response body", "error", e)
	}
	if !utf8.Valid(prefix) {
		response.Body = io.NopCloser(bytes.NewReader(prefix))
		return nil, false
	}
	return prefix, true
}
