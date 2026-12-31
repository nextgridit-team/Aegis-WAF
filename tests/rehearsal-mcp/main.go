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
	"flag"
	"fmt"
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

type client struct {
	session *mcp.ClientSession
	report  *report
}

// call invokes one tool and records whether it failed, so the caller can assert
// the boundary in either direction: a permitted call must succeed and a denied
// one must report a tool error rather than a transport failure.
func (c *client) call(name string, args map[string]any) (string, bool) {
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	result, err := c.session.CallTool(ctx, &mcp.CallToolParams{Name: name, Arguments: args})
	if err != nil {
		return "transport error: " + err.Error(), true
	}
	text := ""
	for _, content := range result.Content {
		if block, ok := content.(*mcp.TextContent); ok {
			text += block.Text
		}
	}
	return text, result.IsError
}

func (c *client) expect(name string, wantFailure bool, text string, failed bool) {
	ok := wantFailure == failed
	detail := "permitted"
	if failed {
		detail = "refused: " + firstLine(text)
	}
	if !ok {
		detail = fmt.Sprintf("expected failure=%v, got failure=%v: %s", wantFailure, failed, firstLine(text))
	}
	c.report.Checks = append(c.report.Checks, check{Name: name, OK: ok, Detail: detail})
	if !ok {
		c.report.Failed++
	}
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

func main() {
	host := flag.String("host", "127.0.0.1", "management host name (TLS server name)")
	port := flag.Int("port", 0, "published management TLS port on loopback")
	caFile := flag.String("ca", "", "PEM certificate to trust (empty: system roots)")
	key := flag.String("key", "", "bearer key for the rehearsal agent (prefer the AEGIS_REHEARSAL_BEARER_KEY environment variable)")
	siteHost := flag.String("site-host", "", "fixture site host used for synthetic simulation payloads")
	blockPath := flag.String("block-path", "/rehearsal-block", "fixture path the rehearsal rule blocks")
	blockHeader := flag.String("block-header", "X-Rehearsal: block", "fixture header the rehearsal rule matches")
	scenario := flag.String("scenario", "read", "read, scoped or receipt")
	flag.Parse()
	// Prefer the environment over argv so the bearer key is absent from
	// local process listings while the rehearsal runs.
	if *key == "" {
		*key = os.Getenv("AEGIS_REHEARSAL_BEARER_KEY")
	}
	if *port == 0 || *key == "" {
		fmt.Fprintln(os.Stderr, "rehearsal-mcp: -port and a key (-key or AEGIS_REHEARSAL_BEARER_KEY) are required")
		os.Exit(2)
	}

	out := report{Scenario: *scenario, Checks: []check{}}
	// Agent access requires TLS off loopback, so the client dials the published
	// loopback port while presenting the management host name.
	tlsConfig := &tls.Config{ServerName: *host, MinVersion: tls.VersionTLS12}
	if *caFile != "" {
		pem, err := os.ReadFile(*caFile)
		if err != nil {
			fmt.Fprintf(os.Stderr, "rehearsal-mcp: read ca: %v\n", err)
			os.Exit(1)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			fmt.Fprintln(os.Stderr, "rehearsal-mcp: ca file has no certificate")
			os.Exit(1)
		}
		tlsConfig.RootCAs = pool
	}
	dial := fmt.Sprintf("127.0.0.1:%d", *port)
	httpClient := &http.Client{Transport: bearerTransport{*key, &http.Transport{
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, dial)
		},
		TLSClientConfig: tlsConfig,
	}}}
	endpoint := fmt.Sprintf("https://%s:%d/mcp", *host, *port)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	session, err := mcp.NewClient(&mcp.Implementation{Name: "aegis-rehearsal", Version: "1"}, nil).Connect(ctx,
		&mcp.StreamableClientTransport{Endpoint: endpoint, HTTPClient: httpClient}, nil)
	if err != nil {
		fmt.Fprintf(os.Stderr, "rehearsal-mcp: connect: %v\n", err)
		os.Exit(1)
	}
	defer session.Close()
	c := &client{session: session, report: &out}

	tools := map[string]bool{}
	if list, err := session.ListTools(ctx, nil); err == nil {
		for _, tool := range list.Tools {
			tools[tool.Name] = true
		}
	}

	switch *scenario {
	case "read":
		c.expect("read key sees the read tools", false, "", !tools["list_rules"])
		c.expect("read key has no enforce tool", false, "", tools["activate_rule"] || tools["save_policy"])
		text, failed := c.call("management_operation", map[string]any{"method": "GET", "path": "/api/policies"})
		c.expect("read key reads policies", false, text, failed)
		text, failed = c.call("management_operation", map[string]any{"method": "POST", "path": "/api/sites", "input": map[string]any{}})
		c.expect("read key cannot create a site", true, text, failed)
		text, failed = c.call("management_operation", map[string]any{"method": "GET", "path": "/api/metrics"})
		c.expect("read key reads metrics through the agent surface", false, text, failed)
		c.expect("the metrics read returns exposition", false, "", !strings.Contains(text, "aegis_decisions_total"))
	case "scoped":
		text, failed := c.call("management_operation", map[string]any{"method": "POST", "path": "/api/address-objects",
			"input": map[string]any{"name": "rehearsal-scoped-object", "value": "172.16.0.0/12"}})
		c.expect("configuration grant writes an address object", false, text, failed)
		text, failed = c.call("management_operation", map[string]any{"method": "GET", "path": "/api/policies"})
		if failed {
			fmt.Fprintln(os.Stderr, "rehearsal-mcp: cannot read policies:", firstLine(text))
			os.Exit(1)
		}
		var policies []policy
		if err := json.Unmarshal([]byte(text), &policies); err != nil || len(policies) == 0 {
			fmt.Fprintln(os.Stderr, "rehearsal-mcp: unexpected policy listing")
			os.Exit(1)
		}
		body, bodyErr := policyBody(policies[0])
		if bodyErr != nil {
			fmt.Fprintln(os.Stderr, "rehearsal-mcp:", bodyErr) //nolint:revive // error report to stderr; exits immediately
			os.Exit(1)
		}
		text, failed = c.call("management_operation", map[string]any{"method": "PUT",
			"path": fmt.Sprintf("/api/policies/%d", policies[0].ID), "input": body})
		c.expectRefused("configuration grant cannot save a policy", text, failed, "grant", "permission")
		c.expect("configuration grant is not reported as enforce", false, "", tools["activate_rule"] || tools["save_policy"])
	case "receipt":
		text, failed := c.call("management_operation", map[string]any{"method": "GET", "path": "/api/policies"})
		if failed {
			fmt.Fprintln(os.Stderr, "rehearsal-mcp: cannot read policies:", firstLine(text))
			os.Exit(1)
		}
		var policies []policy
		if err := json.Unmarshal([]byte(text), &policies); err != nil || len(policies) == 0 {
			fmt.Fprintln(os.Stderr, "rehearsal-mcp: unexpected policy listing")
			os.Exit(1)
		}
		target := policies[0]
		path := fmt.Sprintf("/api/policies/%d", target.ID)
		body, bodyErr := policyBody(target)
		if bodyErr != nil {
			fmt.Fprintln(os.Stderr, "rehearsal-mcp:", bodyErr) //nolint:revive // error report to stderr; exits immediately
			os.Exit(1)
		}
		// An enforce key without a receipt must be refused, and the identical
		// operation must then succeed exactly once with the simulated receipt.
		text, failed = c.call("management_operation", map[string]any{"method": "PUT", "path": path, "input": body})
		c.expectRefused("live mutation without a receipt is refused", text, failed, "simulat")
		// Eligibility needs evaluable traffic, and captured facts are unavailable
		// to a key without the evidence grant, so the simulation carries explicit
		// synthetic payloads for the fixture host instead.
		if *siteHost == "" {
			fmt.Fprintln(os.Stderr, "rehearsal-mcp: -site-host is required for the receipt scenario")
			os.Exit(2)
		}
		headerName, headerValue, _ := strings.Cut(*blockHeader, ":")
		headerName, headerValue = strings.TrimSpace(headerName), strings.TrimSpace(headerValue)
		payloads := []map[string]any{
			{"host": *siteHost, "method": "GET", "path": *blockPath, "headers": map[string]string{headerName: headerValue}, "expected": "block"},
			{"host": *siteHost, "method": "GET", "path": *blockPath + "-allow", "expected": "allow"},
		}
		text, failed = c.call("simulate_rule_impact", map[string]any{"method": "PUT", "path": path, "input": body,
			"test_payloads": payloads})
		c.expect("policy change simulates with a receipt", false, text, failed)
		var simulation struct {
			ID string `json:"simulation_id"`
		}
		unmarshalErr := json.Unmarshal([]byte(text), &simulation)
		if unmarshalErr != nil || simulation.ID == "" {
			detail := "no simulation_id in " + firstLine(text)
			if unmarshalErr != nil {
				detail = "receipt response could not be decoded: " + unmarshalErr.Error()
			}
			out.Checks = append(out.Checks, check{Name: "receipt issued", OK: false, Detail: detail})
			out.Failed++
			break
		}
		text, failed = c.call("management_operation", map[string]any{"method": "PUT", "path": path, "input": body, "simulation_id": simulation.ID})
		c.expect("the simulated operation applies once", false, text, failed)
		text, failed = c.call("management_operation", map[string]any{"method": "PUT", "path": path, "input": body, "simulation_id": simulation.ID})
		c.expectRefused("the receipt is single use", text, failed, "simulat")
	default:
		fmt.Fprintf(os.Stderr, "rehearsal-mcp: unknown scenario %q\n", *scenario)
		os.Exit(2)
	}

	encoded, err := json.Marshal(out)
	if err != nil {
		fmt.Fprintln(os.Stderr, "rehearsal-mcp: encode report:", err) //nolint:revive // error report to stderr; exits immediately
		os.Exit(1)
	}
	fmt.Println(string(encoded))
	if out.Failed > 0 {
		os.Exit(1)
	}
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

// expectRefused asserts a request was refused for the stated reason rather than
// failing payload validation, so an authorization check cannot pass by accident
// on a malformed body.
func (c *client) expectRefused(name, text string, failed bool, markers ...string) {
	refused := failed && !strings.Contains(firstLine(text), "invalid JSON request")
	if len(markers) > 0 {
		named := false
		for _, marker := range markers {
			named = named || strings.Contains(strings.ToLower(text), marker)
		}
		refused = refused && named
	}
	detail := "refused: " + firstLine(text)
	if !refused {
		detail = "expected a policy refusal, got: " + firstLine(text)
	}
	c.report.Checks = append(c.report.Checks, check{Name: name, OK: refused, Detail: detail})
	if !refused {
		c.report.Failed++
	}
}
