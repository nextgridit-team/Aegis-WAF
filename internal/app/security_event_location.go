package app

import (
	"fmt"
	"log/slog"
	"strings"
	"unicode"
)

// securityEventUserAgentMaxBytes bounds the emitted user-agent text after
// control-character escaping, keeping one field small in every stdout record.
const securityEventUserAgentMaxBytes = 512

// sanitizeSecurityEventUserAgent bounds a browser string, repairs invalid
// UTF-8, and escapes every Unicode control character as visible text so a
// hostile header cannot break the one-line JSON contract or carry terminal
// escape sequences into a collector.
func sanitizeSecurityEventUserAgent(raw string) string {
	if raw == "" {
		return ""
	}
	raw = strings.ToValidUTF8(truncateUTF8(raw, securityEventUserAgentMaxBytes), "\ufffd")
	var out strings.Builder
	for _, r := range raw {
		piece := string(r)
		switch {
		case r == '\n':
			piece = `\n`
		case r == '\r':
			piece = `\r`
		case r == '\t':
			piece = `\t`
		case unicode.IsControl(r):
			piece = fmt.Sprintf(`\u%04x`, r)
		}
		if out.Len()+len(piece) > securityEventUserAgentMaxBytes {
			break
		}
		out.WriteString(piece)
	}
	return out.String()
}

// securityEventLocationAttrs adds the request location fields to an event.
// path_class is always present (empty only when no request path was parsed);
// user_agent appears only when the deployment opted in and the event captured
// a browser string.
func securityEventLocationAttrs(e accessEvent) []slog.Attr {
	attrs := []slog.Attr{slog.String("path_class", e.pathClass)}
	if e.includeUserAgent {
		attrs = append(attrs, slog.String("user_agent", e.userAgent))
	}
	return attrs
}

// accessEventFromStoredRecord rebuilds a stored access row for stdout
// backfill. Historical rows carry path_class but never a browser string, so
// replay cannot invent consent for user_agent.
func accessEventFromStoredRecord(e storedAccessRecord, requestID string) accessEvent {
	return accessEvent{requestID: requestID, replica: e.Replica, sequence: e.Sequence, host: e.Host, siteName: e.SiteName, at: e.At, site: e.SiteID, method: e.Method, status: e.Status, duration: e.Duration, peer: e.Peer, pathClass: e.PathClass, results: e.Results, country: e.Country, regionCode: e.RegionCode, regionName: e.RegionName, blocked: e.Blocked, signals: e.Signals, policyID: e.PolicyID, policyRevision: e.PolicyRevision, policyName: e.PolicyName, managed: e.Managed, network: e.Network, bot: e.Bot, websocket: e.Websocket, violations: e.Violations, responseSource: e.ResponseSource, listener: e.Listener, fingerprint: e.Fingerprint}
}
