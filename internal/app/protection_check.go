package app

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5"
)

// protectionCheckTimeout bounds one built-in protection check. Every sample is
// inspected offline by the same engine live traffic uses.
const protectionCheckTimeout = 30 * time.Second

// protectionCheckClientIP is the documentation-range client address the
// maintained samples are evaluated as. Nothing is sent to the application.
const protectionCheckClientIP = "198.51.100.1"

// protectionCheckInput names the application the built-in protection check
// runs against.
type protectionCheckInput struct {
	SiteID int64 `json:"site_id"`
}

// protectionCheckFinding is one sample reported because its outcome did not
// match what the sample expects. The text is the server's maintained sample
// text, never traffic data.
type protectionCheckFinding struct {
	Name     string  `json:"name"`
	Category string  `json:"category"`
	Method   string  `json:"method"`
	Path     string  `json:"path"`
	Decision string  `json:"decision"`
	Layer    string  `json:"layer,omitempty"`
	RuleIDs  []int64 `json:"rule_ids"`
}

// protectionCheckCounts tallies the maintained sample set's outcomes.
type protectionCheckCounts struct {
	Attacks     int `json:"attacks"`
	Ordinary    int `json:"ordinary"`
	Caught      int `json:"caught"`
	Missed      int `json:"missed"`
	FalseAlarms int `json:"false_alarms"`
}

// protectionCheckResult is the built-in protection check's answer: the
// maintained attack samples the application's effective policy caught or
// missed, and the ordinary requests it stopped or challenged.
type protectionCheckResult struct {
	SiteID      int64                    `json:"site_id"`
	Application string                   `json:"application"`
	Host        string                   `json:"host"`
	Samples     protectionCheckCounts    `json:"samples"`
	Caught      []protectionCheckFinding `json:"caught"`
	Missed      []protectionCheckFinding `json:"missed"`
	FalseAlarms []protectionCheckFinding `json:"false_alarms"`
	Warnings    []string                 `json:"warnings,omitempty"`
}

// protectionCheckApplication is the stored routing context the check reads.
type protectionCheckApplication struct {
	name      string
	enabled   bool
	hostnames []string
}

// protectionCheckAPI registers the read-only built-in protection check.
func protectionCheckAPI(a *App, m *http.ServeMux) {
	m.HandleFunc("POST /api/protection-check", a.wrap(true, a.protectionCheck))
}

func init() { registerRoutes(protectionCheckAPI) }

// protectionCheck runs the maintained sample set against the application's
// effective policy without sending anything to the application. It requires
// Read permission; the answer carries counts and sample text only.
func (a *App) protectionCheck(w http.ResponseWriter, r *http.Request, _ identity) error {
	var input protectionCheckInput
	if e := decode(w, r, &input); e != nil {
		return e
	}
	if e := validateProtectionCheckInput(input); e != nil {
		return e
	}
	snapshot := a.active.Load()
	if snapshot == nil {
		return apiError{503, "configuration unavailable"}
	}
	ctx, cancel := context.WithTimeout(r.Context(), protectionCheckTimeout)
	defer cancel()
	release, e := a.acquireExplanationWork()
	if e != nil {
		return e
	}
	defer release()
	result, e := a.runProtectionCheck(ctx, snapshot, input.SiteID)
	if e != nil {
		return e
	}
	respond(w, 200, result)
	return nil
}

func validateProtectionCheckInput(input protectionCheckInput) error {
	if input.SiteID < 1 {
		return refused("site_id is required", refusalProblem{Code: codeMissingField, Field: "site_id", Received: input.SiteID, Hint: "set site_id to an application id from GET /api/sites"})
	}
	return nil
}

func (a *App) loadProtectionCheckApplication(ctx context.Context, siteID int64) (protectionCheckApplication, error) {
	var out protectionCheckApplication
	e := a.db.QueryRow(ctx, "SELECT name,enabled,hostnames FROM sites WHERE id=$1", siteID).Scan(&out.name, &out.enabled, &out.hostnames)
	if errors.Is(e, pgx.ErrNoRows) {
		return out, refusedAt(404, "application not found", refusalProblem{Code: codeNotFound, Field: "site_id", Received: siteID, Hint: "list applications and use a current application id"})
	}
	return out, e
}

func (a *App) runProtectionCheck(ctx context.Context, snapshot *snapshot, siteID int64) (protectionCheckResult, error) {
	app, e := a.loadProtectionCheckApplication(ctx, siteID)
	if e != nil {
		return protectionCheckResult{}, e
	}
	host := protectionCheckHost(snapshot, siteID, app.hostnames)
	if host == "" {
		return protectionCheckResult{}, refused("application is not routed in the present configuration", refusalProblem{Code: codePrecondition, Field: "site_id", Received: siteID, Hint: "wait for the configuration refresh to load the application, then run the check"})
	}
	samples := protectionCheckSamples()
	explanations, e := a.evaluateProtectionCheckSamples(ctx, snapshot, host, samples)
	if e != nil {
		return protectionCheckResult{}, e
	}
	result := protectionCheckReport(siteID, app.name, host, samples, explanations)
	if !app.enabled {
		result.Warnings = append(result.Warnings, "The application is disabled, so the check reports its stored policy and no traffic reaches it.")
	}
	if len(snapshot.policyBindings[siteID]) == 0 {
		result.Warnings = append(result.Warnings, "No policy is assigned to this application; only its local protection settings apply.")
	} else if len(explanations) > 0 && explanations[0].Policy == nil {
		result.Warnings = append(result.Warnings, "No assigned policy covers the check client address 198.51.100.1, so no policy judged these samples.")
	}
	return result, nil
}

// protectionCheckHost picks the host the samples are routed by: the
// application's first hostname when the present configuration routes it,
// otherwise its lowest routed hostname. An application with no route yields an
// empty host.
func protectionCheckHost(snapshot *snapshot, siteID int64, hostnames []string) string {
	for _, raw := range hostnames {
		host := requestHost(raw)
		if route := snapshot.routes[host]; route != nil && route.site.ID == siteID {
			return host
		}
	}
	host := ""
	for candidate, route := range snapshot.routes {
		if route == nil || route.site.ID != siteID {
			continue
		}
		if host == "" || candidate < host {
			host = candidate
		}
	}
	return host
}

func (a *App) evaluateProtectionCheckSamples(ctx context.Context, snapshot *snapshot, host string, samples []protectionCheckSample) ([]requestExplanation, error) {
	harness, release := a.newSimulationHarness()
	defer release()
	out := make([]requestExplanation, 0, len(samples))
	for _, sample := range samples {
		if e := ctx.Err(); e != nil {
			return nil, e
		}
		explanation, e := evaluateProtectionCheckSample(ctx, harness, snapshot, host, sample)
		if e != nil {
			return nil, e
		}
		out = append(out, explanation)
	}
	return out, nil
}

// evaluateProtectionCheckSample evaluates one maintained sample the way a
// simulation test payload is evaluated: synthetically, on the isolated
// harness, without reaching the application or consuming its counters.
func evaluateProtectionCheckSample(ctx context.Context, harness *App, snapshot *snapshot, host string, sample protectionCheckSample) (requestExplanation, error) {
	headers := protectionCheckBrowserHeaders()
	if sample.ContentType != "" {
		headers["Content-Type"] = sample.ContentType
	}
	payload := simulationPayload{Host: host, Method: sample.Method, Path: sample.Path, ClientIP: protectionCheckClientIP, Headers: headers, Body: sample.Body}
	return simulatePayloadExplanation(ctx, harness, snapshot, payload)
}

// protectionCheckReport classifies each sample's explanation. An attack sample
// whose decision is block is caught and any other decision is missed; an
// ordinary request whose decision is allow passes, while block or challenge is
// a false alarm.
func protectionCheckReport(siteID int64, application, host string, samples []protectionCheckSample, explanations []requestExplanation) protectionCheckResult {
	result := protectionCheckResult{
		SiteID: siteID, Application: application, Host: host,
		Caught: []protectionCheckFinding{}, Missed: []protectionCheckFinding{}, FalseAlarms: []protectionCheckFinding{},
	}
	for n, sample := range samples {
		finding := protectionCheckFindingFor(sample, explanations[n])
		if sample.Category == categoryOrdinary {
			result.Samples.Ordinary++
			if finding.Decision == "allow" {
				continue
			}
			result.Samples.FalseAlarms++
			result.FalseAlarms = append(result.FalseAlarms, finding)
			continue
		}
		result.Samples.Attacks++
		if finding.Decision == "block" {
			result.Samples.Caught++
			result.Caught = append(result.Caught, finding)
			continue
		}
		result.Samples.Missed++
		result.Missed = append(result.Missed, finding)
	}
	return result
}

func protectionCheckFindingFor(sample protectionCheckSample, explanation requestExplanation) protectionCheckFinding {
	return protectionCheckFinding{
		Name: sample.Name, Category: sample.Category, Method: sample.Method, Path: sample.Path,
		Decision: explanation.Decision, Layer: explanation.Layer, RuleIDs: append([]int64{}, explanation.RuleIDs...),
	}
}
