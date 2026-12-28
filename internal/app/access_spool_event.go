package app

import (
	"encoding/json"
	"fmt"
	"time"
)

// spooledAccessEvent is the persisted projection of one access event at
// the point its batch was flushed: enrichment and stdout already ran, and
// the runtime-only pointer fields are gone. The four structured fields are
// kept as raw JSON so the projection never depends on their internal
// shape; storeAccessBatch re-marshals them identically.
type spooledAccessEvent struct {
	At                  time.Time        `json:"at"`
	Site                int64            `json:"site"`
	Method              string           `json:"method"`
	Status              int              `json:"status"`
	Duration            int64            `json:"duration_ms"`
	UpstreamUS          int64            `json:"upstream_us"`
	Peer                string           `json:"peer"`
	PathClass           string           `json:"path_class"`
	RequestID           string           `json:"request_id"`
	Host                string           `json:"host"`
	SiteName            string           `json:"site_name"`
	StdoutEmitted       bool             `json:"stdout_emitted"`
	Country             string           `json:"country"`
	RegionCode          string           `json:"region_code"`
	RegionName          string           `json:"region_name"`
	ResponseSource      string           `json:"response_source"`
	Listener            string           `json:"listener"`
	ObservedCountry     string           `json:"observed_country"`
	LocationSource      string           `json:"location_source"`
	LocationReferenceIP string           `json:"location_reference_ip"`
	Fingerprint         string           `json:"client_fingerprint"`
	Blocked             bool             `json:"blocked"`
	PolicyID            int64            `json:"policy_id"`
	PolicyRevision      int64            `json:"policy_revision"`
	PolicyName          string           `json:"policy_name"`
	Results             json.RawMessage  `json:"rule_results"`
	Signals             []string         `json:"signals"`
	Exemptions          []string         `json:"protection_exemptions"`
	Managed             json.RawMessage  `json:"managed_signatures"`
	Network             json.RawMessage  `json:"network_access"`
	Bot                 json.RawMessage  `json:"bot"`
	Websocket           json.RawMessage  `json:"websocket"`
	Violations          json.RawMessage  `json:"api_contract_violations"`
	ContractMethod      string           `json:"contract_method,omitempty"`
	ContractPath        string           `json:"contract_path,omitempty"`
	ContractDeclared    bool             `json:"contract_declared,omitempty"`
	Evidence            *spooledEvidence `json:"evidence,omitempty"`
}

// spooledEvidence is the captured evidence payload of one event; its data
// is the exact JSON blob storeAccessBatch writes to traffic_evidence.
type spooledEvidence struct {
	ID      string    `json:"id"`
	At      time.Time `json:"at"`
	Site    int64     `json:"site"`
	Expires time.Time `json:"expires_at"`
	Data    []byte    `json:"data"`
}

// spoolEvent projects a flushed (enriched) access event. It must run only
// on batches that left flush(), where the runtime pointer fields are nil
// and the derived fields are set.
func spoolEvent(e accessEvent) (spooledAccessEvent, error) {
	out := spooledAccessEvent{
		At: e.at, Site: e.site, Method: e.method, Status: e.status, Duration: e.duration,
		UpstreamUS: e.upstreamUS, Peer: e.peer, PathClass: e.pathClass, RequestID: e.requestID,
		Host: e.host, SiteName: e.siteName, StdoutEmitted: e.stdoutEmitted, Country: e.country,
		RegionCode: e.regionCode, RegionName: e.regionName, ResponseSource: e.responseSource,
		Listener: e.listener, ObservedCountry: e.observedCountry, LocationSource: e.locationSource,
		LocationReferenceIP: e.locationReferenceIP, Fingerprint: e.fingerprint, Blocked: e.blocked,
		PolicyID: e.policyID, PolicyRevision: e.policyRevision, PolicyName: e.policyName,
		Signals: e.signals, Exemptions: e.exemptions,
		ContractMethod: e.contractMethod, ContractPath: e.contractPath, ContractDeclared: e.contractDeclared,
	}
	var err error
	if out.Results, err = json.Marshal(e.results); err != nil {
		return out, fmt.Errorf("marshal access results: %w", err)
	}
	if out.Managed, err = json.Marshal(e.managed); err != nil {
		return out, fmt.Errorf("marshal managed-signature results: %w", err)
	}
	if out.Network, err = json.Marshal(e.network); err != nil {
		return out, fmt.Errorf("marshal network results: %w", err)
	}
	if out.Bot, err = json.Marshal(e.bot); err != nil {
		return out, fmt.Errorf("marshal bot results: %w", err)
	}
	if out.Websocket, err = json.Marshal(e.websocket); err != nil {
		return out, fmt.Errorf("marshal websocket summary: %w", err)
	}
	if out.Violations, err = json.Marshal(e.violations); err != nil {
		return out, fmt.Errorf("marshal contract violations: %w", err)
	}
	if e.evidence != nil {
		out.Evidence = &spooledEvidence{ID: e.evidence.id, At: e.evidence.at, Site: e.evidence.site, Expires: e.evidence.expires, Data: e.evidence.data}
	}
	return out, nil
}

// spoolAccessEvent rebuilds the event for storeAccessBatch; enrich is a
// no-op on the reconstructed event because every runtime pointer is nil.
func spoolAccessEvent(e spooledAccessEvent) (accessEvent, error) {
	out := accessEvent{
		at: e.At, site: e.Site, method: e.Method, status: e.Status, duration: e.Duration,
		upstreamUS: e.UpstreamUS, peer: e.Peer, pathClass: e.PathClass, requestID: e.RequestID,
		host: e.Host, siteName: e.SiteName, stdoutEmitted: e.StdoutEmitted, country: e.Country,
		regionCode: e.RegionCode, regionName: e.RegionName, responseSource: e.ResponseSource,
		listener: e.Listener, observedCountry: e.ObservedCountry, locationSource: e.LocationSource,
		locationReferenceIP: e.LocationReferenceIP, fingerprint: e.Fingerprint, blocked: e.Blocked,
		policyID: e.PolicyID, policyRevision: e.PolicyRevision, policyName: e.PolicyName,
		signals: e.Signals, exemptions: e.Exemptions,
		contractMethod: e.ContractMethod, contractPath: e.ContractPath, contractDeclared: e.ContractDeclared,
	}
	var err error
	if len(e.Results) > 0 {
		if err = json.Unmarshal(e.Results, &out.results); err != nil {
			return out, fmt.Errorf("unmarshal access results: %w", err)
		}
	}
	if len(e.Managed) > 0 {
		if err = json.Unmarshal(e.Managed, &out.managed); err != nil {
			return out, fmt.Errorf("unmarshal managed-signature results: %w", err)
		}
	}
	if len(e.Network) > 0 {
		if err = json.Unmarshal(e.Network, &out.network); err != nil {
			return out, fmt.Errorf("unmarshal network results: %w", err)
		}
	}
	if len(e.Bot) > 0 {
		if err = json.Unmarshal(e.Bot, &out.bot); err != nil {
			return out, fmt.Errorf("unmarshal bot results: %w", err)
		}
	}
	if len(e.Websocket) > 0 {
		if err = json.Unmarshal(e.Websocket, &out.websocket); err != nil {
			return out, fmt.Errorf("unmarshal websocket summary: %w", err)
		}
	}
	if len(e.Violations) > 0 {
		if err = json.Unmarshal(e.Violations, &out.violations); err != nil {
			return out, fmt.Errorf("unmarshal contract violations: %w", err)
		}
	}
	if e.Evidence != nil {
		out.evidence = &evidenceEvent{id: e.Evidence.ID, at: e.Evidence.At, site: e.Evidence.Site, expires: e.Evidence.Expires, data: e.Evidence.Data}
	}
	return out, nil
}

// spoolAccessEvents rebuilds a whole batch.
func spoolAccessEvents(events []spooledAccessEvent) ([]accessEvent, error) {
	out := make([]accessEvent, len(events))
	for n := range events {
		event, err := spoolAccessEvent(events[n])
		if err != nil {
			return nil, err
		}
		out[n] = event
	}
	return out, nil
}
