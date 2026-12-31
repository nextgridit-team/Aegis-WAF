package app

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"time"
)

// Called from the bounded logging worker after the request action. Never write
// stdout or wait for a log sink from the forwarding goroutine.
func emitSecurityEvent(logger *slog.Logger, e accessEvent) error {
	ids := []int64{}
	triggers := []string{}
	seen := map[string]bool{}
	add := func(value string) {
		if !seen[value] {
			seen[value] = true
			triggers = append(triggers, value)
		}
	}
	for _, r := range e.results {
		if r.Result == "matched" {
			ids = append(ids, r.RuleID)
			add(fmt.Sprintf("custom:%d", r.RuleID))
		}
	}
	signatureIDs := e.managed.RuleIDs
	if signatureIDs == nil {
		signatureIDs = []int{}
	}
	for _, id := range signatureIDs {
		add(fmt.Sprintf("crs:%d", id))
	}
	signals := e.signals
	if signals == nil {
		signals = []string{}
	}
	for _, signal := range signals {
		add("signal:" + signal)
	}
	kind, action := "http_access", "allowed"
	if len(signals) > 0 || len(ids) > 0 || len(signatureIDs) > 0 {
		kind, action = "waf_observe", "observed"
	}
	if e.blocked {
		kind, action = "waf_block", "blocked"
	} else if e.network.BypassWAF {
		kind, action = "waf_allow", "allowed"
	}
	if e.network.Decision != "" && (e.network.Blocked || e.network.WouldBlock || e.network.BypassWAF) {
		add("network:" + e.network.Decision)
	}
	if e.managed.Inspection != "" && e.managed.Inspection != "complete" {
		add("inspection:" + e.managed.Inspection)
	}
	if e.blocked && len(triggers) == 0 {
		add("waf:unspecified")
	}
	var payload *string
	source := "disabled"
	truncated := false
	if e.securitySamples && !e.securityDisabled {
		source = "unavailable"
		if e.evidence != nil {
			var sample TrafficEvidence
			if json.Unmarshal(e.evidence.data, &sample) == nil && len(sample.Facts) > 0 {
				raw, marshalErr := json.Marshal(sample.Facts)
				if marshalErr == nil {
					text := truncateUTF8(string(raw), 2048)
					payload = &text
					truncated = len(raw) > len(text)
					source = "redacted_request_context"
				}
			}
		}
	}
	responseSource := e.responseSource
	if responseSource == "" {
		if e.blocked {
			responseSource = "waf"
		} else {
			responseSource = "unknown"
		}
	}
	attrs := []slog.Attr{
		slog.String("request_id", e.requestID), slog.String("replica", e.replica), slog.Uint64("sequence", e.sequence), slog.String("host", e.host), slog.String("site_name", e.siteName), slog.String("policy_name", e.policyName),
		slog.String("country", e.country), slog.String("region_code", e.regionCode), slog.String("region_name", e.regionName),
		slog.Int("schema_version", 1), slog.String("event", kind), slog.String("action", action), slog.Time("timestamp", e.at.UTC()), slog.Time("request_at", e.at),
		slog.Int64("site_id", e.site), slog.Int64("policy_id", e.policyID), slog.Int64("policy_revision", e.policyRevision), slog.String("client_ip", e.peer), slog.String("method", e.method), slog.Int("status", e.status), slog.String("response_source", responseSource), slog.Int64("duration_ms", e.duration),
		slog.Any("rule_triggered", triggers), slog.Any("matched_payload", payload), slog.String("matched_payload_source", source), slog.Bool("payload_truncated", truncated),
		slog.Any("rule_ids", ids), slog.Any("signature_ids", signatureIDs), slog.Any("signals", signals), slog.Any("network_access", e.network), slog.Any("bot", e.bot),
	}
	attrs = append(attrs, securityEventLocationAttrs(e)...)
	if e.listener != "" {
		attrs = append(attrs, slog.String("listener", e.listener))
	}
	if len(e.managed.Decoded) > 0 {
		// Layer "decode": field, transformation chain and rule ids of each
		// decoded match, so an exception can be scoped to that parameter.
		attrs = append(attrs, slog.Any("decoded", e.managed.Decoded))
	}
	if len(e.managed.GraphQLWaived) > 0 {
		// Layer "graphql": which arguments were confirmed as documents and
		// which rules' weight on them was not counted.
		attrs = append(attrs, slog.Any("graphql", map[string]any{"fields": e.managed.GraphQLFields, "waived_rule_ids": e.managed.GraphQLWaived}))
	}
	if len(e.managed.HeaderFields) > 0 {
		// Layer "header": the request headers whose values, inspected as
		// arguments header.<name>, matched; an exception can name that
		// parameter.
		attrs = append(attrs, slog.Any("headers", e.managed.HeaderFields))
	}
	if len(e.managed.PathFields) > 0 {
		// Layer "path": the URL path segments, inspected as arguments
		// path.<n>, that matched; an exception can name that parameter.
		attrs = append(attrs, slog.Any("path", e.managed.PathFields))
	}
	if e.managed.XML != nil {
		// Layer "xml": the field and kind of declaration found, so an
		// operator can see which document and why.
		attrs = append(attrs, slog.Any("xml", e.managed.XML))
	}
	if e.evidence != nil {
		attrs = append(attrs, slog.String("evidence_id", e.evidence.id))
	}
	if e.fingerprint != "" {
		attrs = append(attrs, slog.String("client_fingerprint", e.fingerprint))
	}
	if len(e.violations) > 0 {
		attrs = append(attrs, slog.Any("api_contract_violations", e.violations))
	}
	if e.websocket != nil {
		attrs = append(attrs, slog.Any("websocket", e.websocket))
	}
	if payload != nil {
		attrs = append(attrs, slog.String("request_sample", *payload))
	}
	record := slog.NewRecord(time.Now(), slog.LevelInfo, "request completed", 0)
	record.AddAttrs(attrs...)
	// The event is logged outside the request that produced it, so it uses its
	// own context rather than a request context that may already be done.
	return logger.Handler().Handle(context.Background(), record)
}
