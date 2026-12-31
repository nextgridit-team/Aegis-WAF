// Command rehearsal-mcp drives the MCP agent surface of a rehearsal replica
// with a real bearer key and reports what each scope actually permits.
//
// It is test scaffolding for docs/operator-verification.md: the checks assert
// the published authorization boundaries (read-only key, scoped key denied
// outside its grant, single-use simulation receipt before a live protection
// mutation) against a disposable deployment. It never sends requests upstream
// and never reads credentials back.
//
// Usage:
//
//	AEGIS_REHEARSAL_BEARER_KEY=KEY go run ./tests/rehearsal-mcp -host rehearsal.example.com -port PORT -scenario read
//
// The bearer key is read from the AEGIS_REHEARSAL_BEARER_KEY environment
// variable so it never appears in argv or local process listings; -key remains
// for interactive use.
//
// Scenarios: read, scoped, receipt.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type check struct {
	Name   string `json:"name"`
	OK     bool   `json:"ok"`
	Detail string `json:"detail"`
}

type report struct {
	Scenario string  `json:"scenario"`
	Checks   []check `json:"checks"`
	Failed   int     `json:"failed"`
}

type bearerTransport struct {
	key  string
	base http.RoundTripper
}

func (t bearerTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header = r.Header.Clone()
	r.Header.Set("Authorization", "Bearer "+t.key)
	return t.base.RoundTrip(r)
}

// outcome is the result of one MCP tool call: its text and whether the tool
// reported a failure.
type outcome struct {
	text   string
	failed bool
}

// expectation is the failure state a check requires of a tool call.
type expectation int

const (
	expectAllowed expectation = iota
	expectFailure
)

// verdict is the outcome of one recorded check.
type verdict int

const (
	checkPassed verdict = iota
	checkFailed
)

type client struct {
	session *mcp.ClientSession
	report  *report
}

// call invokes one tool and records whether it failed, so the caller can assert
// the boundary in either direction: a permitted call must succeed and a denied
// one must report a tool error rather than a transport failure.
func (c *client) call(name string, args map[string]any) outcome {
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	result, err := c.session.CallTool(ctx, &mcp.CallToolParams{Name: name, Arguments: args})
	if err != nil {
		return outcome{text: "transport error: " + err.Error(), failed: true}
	}
	text := ""
	for _, content := range result.Content {
		if block, ok := content.(*mcp.TextContent); ok {
			text += block.Text
		}
	}
	return outcome{text: text, failed: result.IsError}
}

// expect records whether the tool call ended in the failure state the scenario
// requires.
func (c *client) expect(name string, want expectation, res outcome) {
	wantFailure := want == expectFailure
	ok := wantFailure == res.failed
	detail := "permitted"
	if res.failed {
		detail = "refused: " + firstLine(res.text)
	}
	if !ok {
		detail = fmt.Sprintf("expected failure=%v, got failure=%v: %s", wantFailure, res.failed, firstLine(res.text))
	}
	v := checkPassed
	if !ok {
		v = checkFailed
	}
	c.record(name, v, detail)
}

// record appends one check and counts it when it failed.
func (c *client) record(name string, v verdict, detail string) {
	c.report.Checks = append(c.report.Checks, check{Name: name, OK: v == checkPassed, Detail: detail})
	if v == checkFailed {
		c.report.Failed++
	}
}

// expectRefused asserts a request was refused for the stated reason rather than
// failing payload validation, so an authorization check cannot pass by accident
// on a malformed body.
func (c *client) expectRefused(name string, res outcome, markers ...string) {
	refused := res.failed && !strings.Contains(firstLine(res.text), "invalid JSON request")
	if len(markers) > 0 {
		named := false
		for _, marker := range markers {
			named = named || strings.Contains(strings.ToLower(res.text), marker)
		}
		refused = refused && named
	}
	detail := "refused: " + firstLine(res.text)
	v := checkPassed
	if !refused {
		detail = "expected a policy refusal, got: " + firstLine(res.text)
		v = checkFailed
	}
	c.record(name, v, detail)
}

func firstLine(text string) string {
	text = strings.TrimSpace(text)
	if i := strings.IndexByte(text, '\n'); i >= 0 {
		text = text[:i]
	}
	if len(text) > 300 {
		text = text[:300] + "..."
	}
	return text
}

type policy struct {
	ID           int64           `json:"id"`
	Name         string          `json:"name"`
	Revision     int64           `json:"revision"`
	Spec         json.RawMessage `json:"spec"`
	Applications json.RawMessage `json:"applications"`
}

// options holds the command-line settings for one rehearsal run.
type options struct {
	host        string
	port        int
	caFile      string
	key         string
	siteHost    string
	blockPath   string
	blockHeader string
	scenario    string
}

// usageError reports a bad invocation combination the flag parser cannot see;
// the run ends with exit status 2.
type usageError string

func (e usageError) Error() string { return string(e) }

// parseOptions parses the command line and resolves the bearer key. A false
// result ends the run at exitCode; for a flag error the flag package has
// already written the usage text.
func parseOptions(args []string, stderr io.Writer) (options, int, bool) {
	fs := flag.NewFlagSet(args[0], flag.ContinueOnError)
	fs.SetOutput(stderr)
	var o options
	fs.StringVar(&o.host, "host", "127.0.0.1", "management host name (TLS server name)")
	fs.IntVar(&o.port, "port", 0, "published management TLS port on loopback")
	fs.StringVar(&o.caFile, "ca", "", "PEM certificate to trust (empty: system roots)")
	fs.StringVar(&o.key, "key", "", "bearer key for the rehearsal agent (prefer the AEGIS_REHEARSAL_BEARER_KEY environment variable)")
	fs.StringVar(&o.siteHost, "site-host", "", "fixture site host used for synthetic simulation payloads")
	fs.StringVar(&o.blockPath, "block-path", "/rehearsal-block", "fixture path the rehearsal rule blocks")
	fs.StringVar(&o.blockHeader, "block-header", "X-Rehearsal: block", "fixture header the rehearsal rule matches")
	fs.StringVar(&o.scenario, "scenario", "read", "read, scoped or receipt")
	if err := fs.Parse(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return options{}, 0, false
		}
		return options{}, 2, false
	}
	// Prefer the environment over argv so the bearer key is absent from
	// local process listings while the rehearsal runs.
	if o.key == "" {
		o.key = os.Getenv("AEGIS_REHEARSAL_BEARER_KEY")
	}
	if o.port == 0 || o.key == "" {
		diagnosticf(stderr, "-port and a key (-key or AEGIS_REHEARSAL_BEARER_KEY) are required")
		return options{}, 2, false
	}
	return o, 0, true
}

// tlsConfig builds the client TLS settings for the management listener.
func (o options) tlsConfig() (*tls.Config, error) {
	// Agent access requires TLS off loopback, so the client dials the published
	// loopback port while presenting the management host name.
	cfg := &tls.Config{ServerName: o.host, MinVersion: tls.VersionTLS12}
	if o.caFile == "" {
		return cfg, nil
	}
	pem, err := os.ReadFile(o.caFile)
	if err != nil {
		return nil, fmt.Errorf("read ca: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, errors.New("ca file has no certificate")
	}
	cfg.RootCAs = pool
	return cfg, nil
}

// newHTTPClient dials the published loopback port while presenting the
// management host name, and attaches the bearer key to every request.
func newHTTPClient(o options, cfg *tls.Config) *http.Client {
	dial := fmt.Sprintf("127.0.0.1:%d", o.port)
	return &http.Client{Transport: bearerTransport{key: o.key, base: &http.Transport{
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, dial)
		},
		TLSClientConfig: cfg,
	}}}
}

// connect opens an MCP session to the management endpoint.
func connect(ctx context.Context, o options, httpClient *http.Client) (*mcp.ClientSession, error) {
	endpoint := fmt.Sprintf("https://%s:%d/mcp", o.host, o.port)
	session, err := mcp.NewClient(&mcp.Implementation{Name: "aegis-rehearsal", Version: "1"}, nil).Connect(ctx,
		&mcp.StreamableClientTransport{Endpoint: endpoint, HTTPClient: httpClient}, nil)
	if err != nil {
		return nil, fmt.Errorf("connect: %w", err)
	}
	return session, nil
}

// listTools returns the tool names the session's key sees. A failed listing
// leaves the set empty, so its checks report the missing tools.
func listTools(ctx context.Context, session *mcp.ClientSession) map[string]bool {
	tools := map[string]bool{}
	list, err := session.ListTools(ctx, nil)
	if err != nil {
		return tools
	}
	for _, tool := range list.Tools {
		tools[tool.Name] = true
	}
	return tools
}

// simulationPayloads builds the synthetic requests for the fixture site: one
// the rehearsal rule blocks and one it allows.
func (o options) simulationPayloads() []map[string]any {
	headerName, headerValue, _ := strings.Cut(o.blockHeader, ":")
	headerName, headerValue = strings.TrimSpace(headerName), strings.TrimSpace(headerValue)
	return []map[string]any{
		{"host": o.siteHost, "method": "GET", "path": o.blockPath, "headers": map[string]string{headerName: headerValue}, "expected": "block"},
		{"host": o.siteHost, "method": "GET", "path": o.blockPath + "-allow", "expected": "allow"},
	}
}

// diagnosticf writes one "rehearsal-mcp: " prefixed line to w. A failed
// diagnostic write cannot be reported further; the exit status carries the
// outcome.
func diagnosticf(w io.Writer, format string, args ...any) {
	if _, err := fmt.Fprintf(w, "rehearsal-mcp: "+format+"\n", args...); err != nil {
		return
	}
}

// writeReport writes the report as one JSON line on stdout.
func writeReport(stdout io.Writer, out *report) error {
	encoded, err := json.Marshal(out)
	if err != nil {
		return fmt.Errorf("encode report: %w", err)
	}
	if _, err := fmt.Fprintln(stdout, string(encoded)); err != nil {
		return fmt.Errorf("write report: %w", err)
	}
	return nil
}

// firstPolicy reads the first stored policy and rebuilds its writable body.
func firstPolicy(c *client) (policy, map[string]any, error) {
	res := c.call("management_operation", map[string]any{"method": "GET", "path": "/api/policies"})
	if res.failed {
		return policy{}, nil, fmt.Errorf("cannot read policies: %s", firstLine(res.text))
	}
	var policies []policy
	if err := json.Unmarshal([]byte(res.text), &policies); err != nil || len(policies) == 0 {
		return policy{}, nil, errors.New("unexpected policy listing")
	}
	body, err := policyBody(policies[0])
	if err != nil {
		return policy{}, nil, err
	}
	return policies[0], body, nil
}

// runReadScenario checks the boundaries of a read-only key.
func runReadScenario(c *client, tools map[string]bool) error {
	c.expect("read key sees the read tools", expectAllowed, outcome{failed: !tools["list_rules"]})
	c.expect("read key has no enforce tool", expectAllowed, outcome{failed: tools["activate_rule"] || tools["save_policy"]})
	res := c.call("management_operation", map[string]any{"method": "GET", "path": "/api/policies"})
	c.expect("read key reads policies", expectAllowed, res)
	res = c.call("management_operation", map[string]any{"method": "POST", "path": "/api/sites", "input": map[string]any{}})
	c.expect("read key cannot create a site", expectFailure, res)
	res = c.call("management_operation", map[string]any{"method": "GET", "path": "/api/metrics"})
	c.expect("read key reads metrics through the agent surface", expectAllowed, res)
	c.expect("the metrics read returns exposition", expectAllowed, outcome{failed: !strings.Contains(res.text, "aegis_decisions_total")})
	return nil
}

// runScopedScenario checks that a configuration key stays inside its grant.
func runScopedScenario(c *client, tools map[string]bool) error {
	res := c.call("management_operation", map[string]any{"method": "POST", "path": "/api/address-objects",
		"input": map[string]any{"name": "rehearsal-scoped-object", "value": "172.16.0.0/12"}})
	c.expect("configuration grant writes an address object", expectAllowed, res)
	target, body, err := firstPolicy(c)
	if err != nil {
		return err
	}
	res = c.call("management_operation", map[string]any{"method": "PUT",
		"path": fmt.Sprintf("/api/policies/%d", target.ID), "input": body})
	c.expectRefused("configuration grant cannot save a policy", res, "grant", "permission")
	c.expect("configuration grant is not reported as enforce", expectAllowed, outcome{failed: tools["activate_rule"] || tools["save_policy"]})
	return nil
}

// runReceiptScenario checks the single-use simulation receipt boundary.
func runReceiptScenario(c *client, opts options) error {
	target, body, err := firstPolicy(c)
	if err != nil {
		return err
	}
	path := fmt.Sprintf("/api/policies/%d", target.ID)
	// An enforce key without a receipt must be refused, and the identical
	// operation must then succeed exactly once with the simulated receipt.
	res := c.call("management_operation", map[string]any{"method": "PUT", "path": path, "input": body})
	c.expectRefused("live mutation without a receipt is refused", res, "simulat")
	if opts.siteHost == "" {
		return usageError("-site-host is required for the receipt scenario")
	}
	simulationID, ok := simulateReceipt(c, opts, path, body)
	if !ok {
		return nil
	}
	res = c.call("management_operation", map[string]any{"method": "PUT", "path": path, "input": body, "simulation_id": simulationID})
	c.expect("the simulated operation applies once", expectAllowed, res)
	res = c.call("management_operation", map[string]any{"method": "PUT", "path": path, "input": body, "simulation_id": simulationID})
	c.expectRefused("the receipt is single use", res, "simulat")
	return nil
}

// simulateReceipt asks for a simulation of the policy change and records the
// "receipt issued" check when the response carries no receipt id.
func simulateReceipt(c *client, opts options, path string, body map[string]any) (string, bool) {
	// Eligibility needs evaluable traffic, and captured facts are unavailable
	// to a key without the evidence grant, so the simulation carries explicit
	// synthetic payloads for the fixture host instead.
	res := c.call("simulate_rule_impact", map[string]any{"method": "PUT", "path": path, "input": body,
		"test_payloads": opts.simulationPayloads()})
	c.expect("policy change simulates with a receipt", expectAllowed, res)
	var simulation struct {
		ID string `json:"simulation_id"`
	}
	unmarshalErr := json.Unmarshal([]byte(res.text), &simulation)
	if unmarshalErr == nil && simulation.ID != "" {
		return simulation.ID, true
	}
	detail := "no simulation_id in " + firstLine(res.text)
	if unmarshalErr != nil {
		detail = "receipt response could not be decoded: " + unmarshalErr.Error()
	}
	c.record("receipt issued", checkFailed, detail)
	return "", false
}

// runScenario dispatches the selected scenario against the connected client.
func runScenario(c *client, opts options, tools map[string]bool) error {
	switch opts.scenario {
	case "read":
		return runReadScenario(c, tools)
	case "scoped":
		return runScopedScenario(c, tools)
	case "receipt":
		return runReceiptScenario(c, opts)
	default:
		return usageError(fmt.Sprintf("unknown scenario %q", opts.scenario))
	}
}

// runner holds the settings and report of one rehearsal run.
type runner struct {
	opts options
	out  report
}

// perform connects, runs the selected scenario and closes the session.
func (r *runner) perform() error {
	cfg, err := r.opts.tlsConfig()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	session, err := connect(ctx, r.opts, newHTTPClient(r.opts, cfg))
	if err != nil {
		return err
	}
	defer session.Close()
	c := &client{session: session, report: &r.out}
	return runScenario(c, r.opts, listTools(ctx, session))
}

// run executes one rehearsal scenario and returns the process exit status.
func run(args []string, stdout, stderr io.Writer) int {
	opts, code, ok := parseOptions(args, stderr)
	if !ok {
		return code
	}
	r := &runner{opts: opts, out: report{Scenario: opts.scenario, Checks: []check{}}}
	if err := r.perform(); err != nil {
		diagnosticf(stderr, "%v", err)
		var usage usageError
		if errors.As(err, &usage) {
			return 2
		}
		return 1
	}
	if err := writeReport(stdout, &r.out); err != nil {
		diagnosticf(stderr, "%v", err)
		return 1
	}
	if r.out.Failed > 0 {
		return 1
	}
	return 0
}

func main() {
	os.Exit(run(os.Args, os.Stdout, os.Stderr))
}

// policyBody rebuilds the writable policy payload from a read response: a save
// replays the stored spec and revision, so the rehearsal proves the receipt
// boundary without changing what any policy enforces. The read view of
// community_mitigations expands each curated rule into its full spec, which is
// not the write shape, so the rehearsal drops that key and leaves community
// mitigations exactly as stored.
func policyBody(p policy) (map[string]any, error) {
	var applications any = []any{}
	if len(p.Applications) > 0 && string(p.Applications) != "null" {
		if err := json.Unmarshal(p.Applications, &applications); err != nil {
			return nil, fmt.Errorf("decode policy applications: %w", err)
		}
	}
	spec := map[string]any{}
	if err := json.Unmarshal(p.Spec, &spec); err != nil {
		return nil, fmt.Errorf("decode policy spec: %w", err)
	}
	delete(spec, "community_mitigations")
	return map[string]any{"spec": spec, "revision": p.Revision, "applications": applications}, nil
}
