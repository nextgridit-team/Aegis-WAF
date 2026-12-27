package app

import (
	"testing"
	"time"
)

func TestAccessSpoolEventRoundtrip(t *testing.T) {
	at := time.Date(2026, 12, 22, 10, 0, 0, 123456789, time.UTC)
	original := accessEvent{
		requestID: "req-1", host: "h.test", siteName: "site", stdoutEmitted: true,
		observedCountry: "US", locationSource: "geoip", locationReferenceIP: "203.0.113.9",
		responseSource: "upstream", regionCode: "SC", regionName: "South Carolina",
		network: networkAccessResult{GeoChecked: true}, managed: managedSignatureResult{Matches: 2},
		policyID: 5, policyRevision: 7, policyName: "p", fingerprint: "fp", at: at,
		site: 9, method: "POST", status: 403, duration: 17, upstreamUS: 1234, peer: "198.51.100.7",
		pathClass: "api", results: []RuleResult{{RuleID: 942100, Action: "block"}}, violations: []contractViolation{{Endpoint: "POST /t", Field: "body.name", Rule: "required"}}, country: "US",
		contractMethod: "POST", contractPath: "/t", contractDeclared: true,
		blocked: true, signals: []string{"managed_signature"}, exemptions: []string{"bot"},
		evidence: &evidenceEvent{id: "ev1", at: at, site: 9, expires: at.Add(time.Hour), data: []byte(`{"k":"v"}`)},
	}
	spooled, e := spoolEvent(original)
	if e != nil {
		t.Fatal(e)
	}
	if string(spooled.Results) == "" || spooled.Evidence == nil {
		t.Fatalf("projection dropped structured fields: %+v", spooled)
	}
	back, e := spoolAccessEvent(spooled)
	if e != nil {
		t.Fatal(e)
	}
	if back.requestID != original.requestID || back.host != original.host || back.siteName != original.siteName ||
		back.stdoutEmitted != original.stdoutEmitted || back.observedCountry != original.observedCountry ||
		back.locationSource != original.locationSource || back.locationReferenceIP != original.locationReferenceIP ||
		back.responseSource != original.responseSource || back.regionCode != original.regionCode ||
		back.regionName != original.regionName || back.policyID != original.policyID ||
		back.policyRevision != original.policyRevision || back.policyName != original.policyName ||
		back.fingerprint != original.fingerprint || back.site != original.site || back.method != original.method ||
		back.status != original.status || back.duration != original.duration || back.upstreamUS != original.upstreamUS ||
		back.peer != original.peer || back.pathClass != original.pathClass || back.country != original.country ||
		back.blocked != original.blocked {
		t.Fatalf("scalar fields lost: %+v", back)
	}
	if !back.at.Equal(original.at) {
		t.Fatalf("at = %v, want %v", back.at, original.at)
	}
	if len(back.results) != 1 || back.results[0].RuleID != 942100 || back.results[0].Action != "block" {
		t.Fatalf("results lost: %+v", back.results)
	}
	if len(back.signals) != 1 || back.signals[0] != "managed_signature" || len(back.exemptions) != 1 || back.exemptions[0] != "bot" {
		t.Fatalf("string slices lost: %v %v", back.signals, back.exemptions)
	}
	if back.managed.Matches != 2 || !back.network.GeoChecked {
		t.Fatalf("structured results lost: %+v %+v", back.managed, back.network)
	}
	if len(back.violations) != 1 || back.violations[0].Endpoint != "POST /t" || back.violations[0].Field != "body.name" || back.violations[0].Rule != "required" {
		t.Fatalf("contract violations lost: %+v", back.violations)
	}
	if back.contractMethod != "POST" || back.contractPath != "/t" || !back.contractDeclared {
		t.Fatalf("observed contract endpoint lost: %s %s %v", back.contractMethod, back.contractPath, back.contractDeclared)
	}
	if back.evidence == nil || back.evidence.id != "ev1" || string(back.evidence.data) != `{"k":"v"}` || !back.evidence.expires.Equal(original.evidence.expires) {
		t.Fatalf("evidence lost: %+v", back.evidence)
	}
	// The bot field has no assertion above; it roundtrips as raw JSON.
	var zero accessEvent
	spooled, e = spoolEvent(zero)
	if e != nil {
		t.Fatal(e)
	}
	if string(spooled.Bot) == "" {
		t.Fatal("zero event must still project a bot blob")
	}
	if back2, e := spoolAccessEvent(spooled); e != nil || back2.evidence != nil || back2.blocked {
		t.Fatalf("zero event roundtrip gained state: %+v %v", back2, e)
	}
}
