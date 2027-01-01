package app

import (
	"context"
	"net/http"
	"strings"

	"github.com/jackc/pgx/v5"
)

// signalClientHeaderUntrusted marks a request that carried a header the
// notice table reads as naming a client address while its transport peer is
// not one of the application's trusted proxies. The header was ignored, so
// the recorded client address is the peer — usually a proxy or load
// balancer that hides every visitor behind its own address.
const signalClientHeaderUntrusted = "client_header_untrusted"

// signalClientHeaderMismatched marks a request from a trusted proxy that
// carried a client address header and still resolved to the proxy's own
// address, so the header did not supply the client identity.
const signalClientHeaderMismatched = "client_header_mismatched"

// Why a client address header was not read as the visitor identity. The
// reason and the header name ride on the recorded signal so the notice hint
// can name them.
const (
	clientHeaderReasonPeerUntrusted = "peer_not_trusted"
	clientHeaderReasonOtherHeader   = "other_header_configured"
	clientHeaderReasonValueUnusable = "value_unusable"
	clientHeaderReasonUnsupported   = "header_not_supported"
)

// defaultUntrustedProxyHint is the standing advice every notice hint ends
// with.
const defaultUntrustedProxyHint = "If those addresses are your proxy or load balancer, add them to trusted_proxies and choose the client_ip_header it sets."

// The untrusted-proxy notice reads the newest bounded sample of each
// application's traffic in the last 15 minutes. It appears when the sample
// holds at least 20 requests, more than half of them carried a client
// address header that was not read as the visitor identity, and those
// requests came from at most five source addresses.
const (
	untrustedProxyWindowMinutes = 15
	untrustedProxySampleLimit   = 1000
	untrustedProxyMinRequests   = 20
	untrustedProxyMaxAddresses  = 5
)

// protectionUntrustedProxy is the protection-status notice for an
// application whose recent traffic arrives through a few addresses whose
// client address header is not read as the visitor identity. It carries
// counts only, never the addresses.
type protectionUntrustedProxy struct {
	Reason               string `json:"reason"`
	Hint                 string `json:"hint"`
	WindowMinutes        int    `json:"window_minutes"`
	Requests             int64  `json:"requests"`
	SourceAddresses      int    `json:"source_addresses"`
	ClientHeaderRequests int64  `json:"client_header_requests"`
}

// protectionClientIdentitySQL reads one bounded sample per application: the
// newest untrustedProxySampleLimit access rows of the notice window. The
// lateral join keeps the rows read for each application independent of how
// busy the others are. The address cap counts the distinct peers of the rows
// whose client address header was not read as the visitor identity, so
// direct visitors that send no such header do not affect it. The most
// frequent marked signal of the sample rides along for the notice hint; a
// signal recorded before the header and reason were part of it still counts.
const protectionClientIdentitySQL = `SELECT s.id, traffic.requests, traffic.header_addresses, traffic.client_header_requests, traffic.hint
FROM sites s
JOIN LATERAL (
	WITH recent AS (
		SELECT peer, signals
		FROM access_logs
		WHERE site_id = s.id AND at > now() - ($2::int * interval '1 minute')
		ORDER BY at DESC, id DESC
		LIMIT $3::int
	), marked AS (
		SELECT peer, (SELECT e.value FROM jsonb_array_elements_text(signals) AS e WHERE e.value LIKE 'client_header_untrusted%' OR e.value LIKE 'client_header_mismatched%' LIMIT 1) AS signal
		FROM recent
	)
	SELECT count(*) AS requests,
	       count(DISTINCT peer) FILTER (WHERE signal IS NOT NULL) AS header_addresses,
	       count(*) FILTER (WHERE signal IS NOT NULL) AS client_header_requests,
	       coalesce((SELECT signal FROM marked WHERE signal IS NOT NULL GROUP BY signal ORDER BY count(*) DESC, signal LIMIT 1), '') AS hint
	FROM marked
) traffic ON true
WHERE s.id = ANY($1)`

// appendClientHeaderUntrustedSignal records the access-row signal when this
// request carried a header that names a client address and Aegis still
// resolved the visitor to the transport peer: the peer is not a trusted
// proxy of the effective protection policy, or the peer is trusted but the
// header did not supply the client identity. The signal names the header it
// saw and, when one honestly applies, why it was not read, so the notice can
// name them.
func (f *requestFlow) appendClientHeaderUntrustedSignal() {
	if !requestCarriesClientAddressHeader(f.r) {
		return
	}
	peer := transportPeer(f.r)
	if !f.policy.trusts(peer) {
		f.signals = append(f.signals, clientHeaderSignal(signalClientHeaderUntrusted, firstClientAddressHeader(f.r), clientHeaderReasonPeerUntrusted))
		return
	}
	client, _ := f.policy.resolveClientIP(f.r)
	if client != peer {
		return
	}
	reason, header := clientHeaderMismatchReason(f.r, f.policy.clientHeader())
	if header == "" {
		return
	}
	f.signals = append(f.signals, clientHeaderSignal(signalClientHeaderMismatched, header, reason))
}

// clientAddressHeaders lists every header Aegis can read as an identity
// source behind a trusted proxy.
var clientAddressHeaders = []string{"X-Forwarded-For", "X-Real-IP", "CF-Connecting-IP"}

// noticeOnlyClientAddressHeaders names headers a proxy may set that Aegis
// never reads as an identity source. The untrusted-proxy notice watches them
// so a proxy whose only client address header is one of them is still
// named; none of them becomes a client identity source.
var noticeOnlyClientAddressHeaders = []string{"Forwarded", "True-Client-IP", "X-Client-IP"}

// requestCarriesClientAddressHeader reports whether the request holds a
// non-empty value for any header the untrusted-proxy notice reads as naming
// a client address.
func requestCarriesClientAddressHeader(r *http.Request) bool {
	return firstClientAddressHeader(r) != ""
}

// firstClientAddressHeader returns the first notice-table header the request
// holds a non-empty value for, or the empty string.
func firstClientAddressHeader(r *http.Request) string {
	for _, name := range clientAddressHeaders {
		if hasHeaderValue(r, name) {
			return name
		}
	}
	for _, name := range noticeOnlyClientAddressHeaders {
		if hasHeaderValue(r, name) {
			return name
		}
	}
	return ""
}

// clientHeaderMismatchReason explains why a request from a trusted proxy that
// carries a client address header still resolved to the proxy's own address,
// and names the header that best explains it: the configured header when its
// value was not usable, another readable header when only that was sent,
// otherwise a header outside the readable vocabulary. It returns an empty
// reason when the connection's PROXY protocol header named no address:
// resolution stopped at the transport peer before any client address header
// was read, so the header's value is not what stopped it, and the signal
// names the header that was seen without a reason.
func clientHeaderMismatchReason(r *http.Request, configured string) (string, string) {
	if claim := proxyProtocolClaimOf(r); claim.parsed && !claim.addr.IsValid() {
		return "", firstClientAddressHeader(r)
	}
	if hasHeaderValue(r, configured) {
		return clientHeaderReasonValueUnusable, configured
	}
	for _, name := range clientAddressHeaders {
		if strings.EqualFold(name, configured) {
			continue
		}
		if hasHeaderValue(r, name) {
			return clientHeaderReasonOtherHeader, name
		}
	}
	for _, name := range noticeOnlyClientAddressHeaders {
		if hasHeaderValue(r, name) {
			return clientHeaderReasonUnsupported, name
		}
	}
	return "", ""
}

// clientHeaderSignal formats one access-row client-header signal: the
// marker, the header that was seen and, when one holds, the reason it was
// not read. An empty reason leaves the signal at the marker and header, so
// the notice hint keeps the standing advice.
func clientHeaderSignal(marker, header, reason string) string {
	if reason == "" {
		return marker + ":" + clientAddressHeaderSpelling(header)
	}
	return marker + ":" + clientAddressHeaderSpelling(header) + ":" + reason
}

// clientAddressHeaderSpelling returns the notice-table spelling of a header
// name, so a configured lowercase name and the table agree on one form.
func clientAddressHeaderSpelling(name string) string {
	for _, list := range [][]string{clientAddressHeaders, noticeOnlyClientAddressHeaders} {
		for _, candidate := range list {
			if strings.EqualFold(candidate, name) {
				return candidate
			}
		}
	}
	return http.CanonicalHeaderKey(name)
}

// hasHeaderValue reports whether the request holds a non-empty value for
// the header, reading every value a repeated header carries: a blank line
// never hides the values behind it.
func hasHeaderValue(r *http.Request, name string) bool {
	for _, value := range r.Header.Values(name) {
		if strings.TrimSpace(value) != "" {
			return true
		}
	}
	return false
}

// protectionTrafficSample is the bounded traffic sample one application's
// untrusted-proxy notice is decided from. headerAddresses counts the
// distinct peers of the requests whose client address header was not read as
// the visitor identity; requests that send no such header do not affect
// it. hint is the most frequent marked signal of the sample, empty when no
// marked signal carries the header and reason.
type protectionTrafficSample struct {
	requests             int64
	headerAddresses      int
	clientHeaderRequests int64
	hint                 string
}

// untrustedProxyNotice applies the notice thresholds to one sample and returns
// the notice, or nil when the traffic does not show an untrusted proxy.
func untrustedProxyNotice(sample protectionTrafficSample) *protectionUntrustedProxy {
	if sample.requests < untrustedProxyMinRequests || sample.headerAddresses > untrustedProxyMaxAddresses {
		return nil
	}
	if sample.clientHeaderRequests*2 <= sample.requests {
		return nil
	}
	return &protectionUntrustedProxy{
		Reason:               "Most recent requests came from a few addresses whose client address header was not read as the visitor identity, so logs, country rules and flood limits see the proxy address, not the visitor.",
		Hint:                 clientHeaderNoticeHint(sample.hint),
		WindowMinutes:        untrustedProxyWindowMinutes,
		Requests:             sample.requests,
		SourceAddresses:      sample.headerAddresses,
		ClientHeaderRequests: sample.clientHeaderRequests,
	}
}

// clientHeaderNoticeHint names the header the sample most often saw and why
// it was not read, in front of the standing advice. A signal recorded before
// the header and reason were part of it, one that cannot be read, or one
// without a reason, keeps the standing advice alone.
func clientHeaderNoticeHint(mostFrequent string) string {
	parts := strings.Split(mostFrequent, ":")
	if len(parts) != 3 {
		return defaultUntrustedProxyHint
	}
	header, reason := parts[1], parts[2]
	article := "a"
	if strings.HasPrefix(header, "X-") {
		article = "an"
	}
	var seen string
	switch reason {
	case clientHeaderReasonPeerUntrusted:
		seen = article + " " + header + " from an address outside trusted_proxies"
	case clientHeaderReasonOtherHeader:
		seen = article + " " + header + ", which is not the selected client_ip_header"
	case clientHeaderReasonValueUnusable:
		seen = article + " " + header + " whose value does not resolve to a client address"
	case clientHeaderReasonUnsupported:
		seen = article + " " + header + " header, which is not read as a client identity"
	default:
		return defaultUntrustedProxyHint
	}
	return "Most of these requests carried " + seen + ". " + defaultUntrustedProxyHint
}

// loadProtectionClientIdentities reads the bounded traffic sample of each
// application and returns the untrusted-proxy notice per application that
// meets the thresholds. Applications without a notice are absent from the map.
func loadProtectionClientIdentities(ctx context.Context, tx pgx.Tx, sites []statusSite) (map[int64]*protectionUntrustedProxy, error) {
	out := map[int64]*protectionUntrustedProxy{}
	if len(sites) == 0 {
		return out, nil
	}
	ids := make([]int64, 0, len(sites))
	for _, site := range sites {
		ids = append(ids, site.id)
	}
	rows, e := tx.Query(ctx, protectionClientIdentitySQL, ids, untrustedProxyWindowMinutes, untrustedProxySampleLimit)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	for rows.Next() {
		var id int64
		var sample protectionTrafficSample
		if e = rows.Scan(&id, &sample.requests, &sample.headerAddresses, &sample.clientHeaderRequests, &sample.hint); e != nil {
			return nil, e
		}
		if notice := untrustedProxyNotice(sample); notice != nil {
			out[id] = notice
		}
	}
	return out, rows.Err()
}
