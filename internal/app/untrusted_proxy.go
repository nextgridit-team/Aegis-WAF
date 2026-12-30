package app

import (
	"context"
	"net/http"
	"strings"

	"github.com/jackc/pgx/v5"
)

// signalClientHeaderUntrusted marks a request that carried a client address
// header (X-Forwarded-For, X-Real-IP or CF-Connecting-IP) while its transport
// peer is not one of the application's trusted proxies. The header was
// ignored, so the recorded client address is the peer — usually a proxy or
// load balancer that hides every visitor behind its own address.
const signalClientHeaderUntrusted = "client_header_untrusted"

// The untrusted-proxy notice reads the newest bounded sample of each
// application's traffic in the last 15 minutes. It appears when the sample
// holds at least 20 requests from at most five source addresses, and more
// than half of them carried an untrusted client address header.
const (
	untrustedProxyWindowMinutes = 15
	untrustedProxySampleLimit   = 1000
	untrustedProxyMinRequests   = 20
	untrustedProxyMaxAddresses  = 5
)

// protectionUntrustedProxy is the protection-status notice for an
// application whose recent traffic arrives through a few addresses that send
// a client address header their own address is not trusted to supply. It
// carries counts only, never the addresses.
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
// busy the others are.
const protectionClientIdentitySQL = `SELECT s.id, traffic.requests, traffic.addresses, traffic.client_header_requests
FROM sites s
JOIN LATERAL (
	SELECT count(*) AS requests,
	       count(DISTINCT peer) AS addresses,
	       count(*) FILTER (WHERE signals ? 'client_header_untrusted') AS client_header_requests
	FROM (
		SELECT peer, signals
		FROM access_logs
		WHERE site_id = s.id AND at > now() - ($2::int * interval '1 minute')
		ORDER BY at DESC, id DESC
		LIMIT $3::int
	) recent
) traffic ON true
WHERE s.id = ANY($1)`

// appendClientHeaderUntrustedSignal records the access-row signal when this
// request carried a client address header and its transport peer is not a
// trusted proxy of the effective protection policy, so the header was not
// read as the client identity.
func (f *requestFlow) appendClientHeaderUntrustedSignal() {
	if !requestCarriesClientAddressHeader(f.r) {
		return
	}
	if f.policy.trusts(transportPeer(f.r)) {
		return
	}
	f.signals = append(f.signals, signalClientHeaderUntrusted)
}

// requestCarriesClientAddressHeader reports whether the request holds a
// non-empty value for any client address header Aegis can read as an identity
// source.
func requestCarriesClientAddressHeader(r *http.Request) bool {
	return hasHeaderValue(r, "X-Forwarded-For") || hasHeaderValue(r, "X-Real-IP") || hasHeaderValue(r, "CF-Connecting-IP")
}

func hasHeaderValue(r *http.Request, name string) bool {
	return strings.TrimSpace(r.Header.Get(name)) != ""
}

// protectionTrafficSample is the bounded traffic sample one application's
// untrusted-proxy notice is decided from.
type protectionTrafficSample struct {
	requests             int64
	addresses            int
	clientHeaderRequests int64
}

// untrustedProxyNotice applies the notice thresholds to one sample and returns
// the notice, or nil when the traffic does not show an untrusted proxy.
func untrustedProxyNotice(sample protectionTrafficSample) *protectionUntrustedProxy {
	if sample.requests < untrustedProxyMinRequests || sample.addresses > untrustedProxyMaxAddresses {
		return nil
	}
	if sample.clientHeaderRequests*2 <= sample.requests {
		return nil
	}
	return &protectionUntrustedProxy{
		Reason:               "Most recent requests came from a few addresses that sent a client address header which is not trusted, so logs, country rules and flood limits see the proxy address, not the visitor.",
		Hint:                 "if those addresses are your proxy or load balancer, add them to trusted_proxies and choose the client_ip_header it sets",
		WindowMinutes:        untrustedProxyWindowMinutes,
		Requests:             sample.requests,
		SourceAddresses:      sample.addresses,
		ClientHeaderRequests: sample.clientHeaderRequests,
	}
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
		if e = rows.Scan(&id, &sample.requests, &sample.addresses, &sample.clientHeaderRequests); e != nil {
			return nil, e
		}
		if notice := untrustedProxyNotice(sample); notice != nil {
			out[id] = notice
		}
	}
	return out, rows.Err()
}
