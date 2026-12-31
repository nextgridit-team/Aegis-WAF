package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestParseOptionsDefaultsAndEnvironmentKey(t *testing.T) {
	t.Setenv("AEGIS_REHEARSAL_BEARER_KEY", "env-key")
	opts, code, ok := parseOptions([]string{"rehearsal-mcp", "-port", "8443"}, &bytes.Buffer{})
	if !ok || code != 0 {
		t.Fatalf("parseOptions accepted defaults: ok=%v code=%d", ok, code)
	}
	if opts.host != "127.0.0.1" || opts.port != 8443 || opts.key != "env-key" {
		t.Fatalf("unexpected host/port/key: %+v", opts)
	}
	if opts.blockPath != "/rehearsal-block" || opts.blockHeader != "X-Rehearsal: block" || opts.scenario != "read" {
		t.Fatalf("unexpected fixture defaults: %+v", opts)
	}
}

func TestParseOptionsFlagKeyOverridesEnvironment(t *testing.T) {
	t.Setenv("AEGIS_REHEARSAL_BEARER_KEY", "env-key")
	opts, _, ok := parseOptions([]string{"rehearsal-mcp", "-port", "8443", "-key", "flag-key",
		"-scenario", "receipt", "-site-host", "rehearsal.example.com"}, &bytes.Buffer{})
	if !ok {
		t.Fatal("parseOptions rejected explicit flags")
	}
	if opts.key != "flag-key" || opts.scenario != "receipt" || opts.siteHost != "rehearsal.example.com" {
		t.Fatalf("unexpected parsed options: %+v", opts)
	}
}

func TestParseOptionsRejectsMissingPortOrKey(t *testing.T) {
	t.Setenv("AEGIS_REHEARSAL_BEARER_KEY", "")
	cases := []struct {
		name string
		args []string
	}{
		{"missing port", []string{"rehearsal-mcp", "-key", "k"}},
		{"missing key", []string{"rehearsal-mcp", "-port", "8443"}},
	}
	const want = "rehearsal-mcp: -port and a key (-key or AEGIS_REHEARSAL_BEARER_KEY) are required\n"
	for _, tc := range cases {
		var stderr bytes.Buffer
		_, code, ok := parseOptions(tc.args, &stderr)
		if ok || code != 2 {
			t.Fatalf("%s: ok=%v code=%d; want refused with 2", tc.name, ok, code)
		}
		if stderr.String() != want {
			t.Fatalf("%s: stderr = %q; want %q", tc.name, stderr.String(), want)
		}
	}
}

func TestParseOptionsFlagErrors(t *testing.T) {
	var stderr bytes.Buffer
	_, code, ok := parseOptions([]string{"rehearsal-mcp", "-nope"}, &stderr)
	if ok || code != 2 {
		t.Fatalf("unknown flag: ok=%v code=%d; want refused with 2", ok, code)
	}
	if !strings.Contains(stderr.String(), "flag provided but not defined: -nope") {
		t.Fatalf("unknown flag stderr = %q", stderr.String())
	}
	if strings.Contains(stderr.String(), "rehearsal-mcp: ") {
		t.Fatalf("unknown flag printed a duplicate diagnostic: %q", stderr.String())
	}

	stderr.Reset()
	_, code, ok = parseOptions([]string{"rehearsal-mcp", "-h"}, &stderr)
	if ok || code != 0 {
		t.Fatalf("help: ok=%v code=%d; want exit 0", ok, code)
	}
	if !strings.Contains(stderr.String(), "Usage of rehearsal-mcp:") {
		t.Fatalf("help stderr = %q", stderr.String())
	}
}

func TestRunReportsParseFailure(t *testing.T) {
	t.Setenv("AEGIS_REHEARSAL_BEARER_KEY", "")
	var stdout, stderr bytes.Buffer
	code := run([]string{"rehearsal-mcp"}, &stdout, &stderr)
	if code != 2 {
		t.Fatalf("run exit = %d; want 2", code)
	}
	if stdout.Len() != 0 {
		t.Fatalf("run wrote stdout on a parse failure: %q", stdout.String())
	}
	if got, want := stderr.String(), "rehearsal-mcp: -port and a key (-key or AEGIS_REHEARSAL_BEARER_KEY) are required\n"; got != want {
		t.Fatalf("run stderr = %q; want %q", got, want)
	}
}

func TestTLSConfig(t *testing.T) {
	cfg, err := options{host: "rehearsal.example.com"}.tlsConfig()
	if err != nil {
		t.Fatalf("tlsConfig without CA: %v", err)
	}
	if cfg.ServerName != "rehearsal.example.com" || cfg.MinVersion != tls.VersionTLS12 || cfg.RootCAs != nil {
		t.Fatalf("unexpected tls defaults: %+v", cfg)
	}

	missing := filepath.Join(t.TempDir(), "missing.pem")
	if _, err := (options{host: "rehearsal.example.com", caFile: missing}).tlsConfig(); err == nil ||
		!strings.HasPrefix(err.Error(), "read ca: ") || !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing CA error = %v", err)
	}

	invalid := filepath.Join(t.TempDir(), "invalid.pem")
	if err := os.WriteFile(invalid, []byte("not a certificate"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := (options{host: "rehearsal.example.com", caFile: invalid}).tlsConfig(); err == nil ||
		err.Error() != "ca file has no certificate" {
		t.Fatalf("invalid CA error = %v", err)
	}

	valid := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(valid, selfSignedPEM(t), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err = (options{host: "rehearsal.example.com", caFile: valid}).tlsConfig()
	if err != nil || cfg.RootCAs == nil {
		t.Fatalf("valid CA: cfg=%+v err=%v", cfg, err)
	}
}

func selfSignedPEM(t *testing.T) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "rehearsal.example.com"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func TestSimulationPayloads(t *testing.T) {
	opts := options{siteHost: "rehearsal.example.com", blockPath: "/rehearsal-block", blockHeader: " X-Rehearsal : block "}
	payloads := opts.simulationPayloads()
	if len(payloads) != 2 {
		t.Fatalf("payload count = %d; want 2", len(payloads))
	}
	if payloads[0]["host"] != "rehearsal.example.com" || payloads[0]["method"] != "GET" ||
		payloads[0]["path"] != "/rehearsal-block" || payloads[0]["expected"] != "block" {
		t.Fatalf("block payload = %+v", payloads[0])
	}
	headers, ok := payloads[0]["headers"].(map[string]string)
	if !ok || headers["X-Rehearsal"] != "block" {
		t.Fatalf("block payload headers = %+v", payloads[0]["headers"])
	}
	if payloads[1]["path"] != "/rehearsal-block-allow" || payloads[1]["expected"] != "allow" {
		t.Fatalf("allow payload = %+v", payloads[1])
	}
	if _, present := payloads[1]["headers"]; present {
		t.Fatalf("allow payload unexpectedly carries headers: %+v", payloads[1])
	}
}

func TestExpectationDetails(t *testing.T) {
	cases := []struct {
		name       string
		want       expectation
		res        outcome
		wantOK     bool
		wantDetail string
		wantFailed int
	}{
		{"allowed succeeds", expectAllowed, outcome{text: "ok"}, true, "permitted", 0},
		{"allowed failed", expectAllowed, outcome{text: "denied\nmore", failed: true}, false,
			"expected failure=false, got failure=true: denied", 1},
		{"failure refused", expectFailure, outcome{text: "denied\nmore", failed: true}, true, "refused: denied", 0},
		{"failure succeeded", expectFailure, outcome{text: "ok"}, false,
			"expected failure=true, got failure=false: ok", 1},
	}
	for _, tc := range cases {
		r := &report{}
		c := &client{report: r}
		c.expect("check", tc.want, tc.res)
		if len(r.Checks) != 1 {
			t.Fatalf("%s: checks = %d; want 1", tc.name, len(r.Checks))
		}
		got := r.Checks[0]
		if got.Name != "check" || got.OK != tc.wantOK || got.Detail != tc.wantDetail || r.Failed != tc.wantFailed {
			t.Fatalf("%s: check = %+v failed=%d; want ok=%v detail=%q failed=%d",
				tc.name, got, r.Failed, tc.wantOK, tc.wantDetail, tc.wantFailed)
		}
	}
}

func TestExpectRefusedDetails(t *testing.T) {
	cases := []struct {
		name       string
		res        outcome
		markers    []string
		wantOK     bool
		wantDetail string
	}{
		{"named refusal", outcome{text: "permission denied", failed: true},
			[]string{"grant", "permission"}, true, "refused: permission denied"},
		{"case folded marker", outcome{text: "Simulation receipt required", failed: true},
			[]string{"simulat"}, true, "refused: Simulation receipt required"},
		{"missing marker", outcome{text: "grant missing", failed: true},
			[]string{"permission"}, false, "expected a policy refusal, got: grant missing"},
		{"malformed body", outcome{text: "invalid JSON request: bad", failed: true},
			[]string{"permission"}, false, "expected a policy refusal, got: invalid JSON request: bad"},
		{"not refused", outcome{text: "permitted"}, nil, false, "expected a policy refusal, got: permitted"},
		{"no markers needed", outcome{text: "refused", failed: true}, nil, true, "refused: refused"},
	}
	for _, tc := range cases {
		r := &report{}
		c := &client{report: r}
		c.expectRefused("check", tc.res, tc.markers...)
		if len(r.Checks) != 1 {
			t.Fatalf("%s: checks = %d; want 1", tc.name, len(r.Checks))
		}
		got := r.Checks[0]
		if got.OK != tc.wantOK || got.Detail != tc.wantDetail {
			t.Fatalf("%s: check = %+v; want ok=%v detail=%q", tc.name, got, tc.wantOK, tc.wantDetail)
		}
		wantFailed := 0
		if !tc.wantOK {
			wantFailed = 1
		}
		if r.Failed != wantFailed {
			t.Fatalf("%s: failed = %d; want %d", tc.name, r.Failed, wantFailed)
		}
	}
}

func TestPolicyBody(t *testing.T) {
	p := policy{
		Revision:     4,
		Spec:         json.RawMessage(`{"name":"fixture","community_mitigations":["rule"]}`),
		Applications: json.RawMessage(`[{"id":1}]`),
	}
	body, err := policyBody(p)
	if err != nil {
		t.Fatalf("policyBody: %v", err)
	}
	if body["revision"] != int64(4) {
		t.Fatalf("revision = %v", body["revision"])
	}
	spec, ok := body["spec"].(map[string]any)
	if !ok || spec["name"] != "fixture" || len(spec) != 1 {
		t.Fatalf("spec = %+v", body["spec"])
	}
	if _, present := spec["community_mitigations"]; present {
		t.Fatalf("community_mitigations survived: %+v", spec)
	}
	wantApps := []any{map[string]any{"id": float64(1)}}
	if !reflect.DeepEqual(body["applications"], wantApps) {
		t.Fatalf("applications = %+v; want %+v", body["applications"], wantApps)
	}

	nullApps, err := policyBody(policy{Spec: json.RawMessage(`{}`), Applications: json.RawMessage(`null`)})
	if err != nil {
		t.Fatalf("null applications: %v", err)
	}
	if !reflect.DeepEqual(nullApps["applications"], []any{}) {
		t.Fatalf("null applications decoded to %+v; want empty list", nullApps["applications"])
	}

	if _, err := policyBody(policy{Applications: json.RawMessage(`{"bad":`), Spec: json.RawMessage(`{}`)}); err == nil ||
		!strings.HasPrefix(err.Error(), "decode policy applications: ") {
		t.Fatalf("bad applications error = %v", err)
	}
	if _, err := policyBody(policy{Spec: json.RawMessage(`{"bad":`)}); err == nil ||
		!strings.HasPrefix(err.Error(), "decode policy spec: ") {
		t.Fatalf("bad spec error = %v", err)
	}
}

func TestFirstLine(t *testing.T) {
	if got := firstLine("  first line\nsecond  "); got != "first line" {
		t.Fatalf("firstLine = %q; want %q", got, "first line")
	}
	long := strings.Repeat("a", 310)
	got := firstLine(long)
	if len(got) != 303 || !strings.HasSuffix(got, "...") {
		t.Fatalf("long firstLine length = %d suffix = %q", len(got), got[len(got)-3:])
	}
	if got := firstLine("short"); got != "short" {
		t.Fatalf("short firstLine = %q", got)
	}
}

func TestWriteReport(t *testing.T) {
	var stdout bytes.Buffer
	out := &report{
		Scenario: "read",
		Checks:   []check{{Name: "a", OK: true, Detail: "permitted"}},
	}
	if err := writeReport(&stdout, out); err != nil {
		t.Fatalf("writeReport: %v", err)
	}
	const want = `{"scenario":"read","checks":[{"name":"a","ok":true,"detail":"permitted"}],"failed":0}` + "\n"
	if stdout.String() != want {
		t.Fatalf("report = %q; want %q", stdout.String(), want)
	}
}

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) {
	return 0, errors.New("disk full")
}

func TestWriteReportReportsWriteFailure(t *testing.T) {
	err := writeReport(failingWriter{}, &report{Scenario: "read", Checks: []check{}})
	if err == nil || err.Error() != "write report: disk full" {
		t.Fatalf("write failure = %v", err)
	}
}
