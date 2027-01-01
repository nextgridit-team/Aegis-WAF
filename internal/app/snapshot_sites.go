package app

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"net/url"

	"github.com/jackc/pgx/v5"
)

func init() {
	registerSnapshotSection(20, "sites", (*App).loadSnapshotSites)
}

// loadSnapshotSites loads the enabled applications and builds their routes and
// reverse proxies into the candidate snapshot.
func (a *App) loadSnapshotSites(ctx context.Context, tx pgx.Tx, next *snapshot) error {
	rows, e := tx.Query(ctx, "SELECT s.id,s.name,s.hostnames,s.technologies,s.upstream,s.certificate_id,s.redirect_https,s.preserve_host,s.enabled,s.traffic_profile,s.stream_window_bytes,s.block_title,s.block_contact,s.block_reference,s.upstream_tls,coalesce(h.settings,'{}'::jsonb) FROM sites s LEFT JOIN proxy_headers h ON h.site_id=s.id WHERE s.enabled AND NOT s.recovery_pending")
	if e != nil {
		return e
	}
	defer rows.Close()
	for rows.Next() {
		if e := a.addSnapshotSite(rows, next); e != nil { //nolint:contextcheck // newSiteProxy keeps its request-path signature; threading the snapshot build context into it is a separate refactor
			return e
		}
	}
	return rows.Err()
}

func (a *App) addSnapshotSite(rows pgx.Rows, next *snapshot) error {
	var s Site
	var rawHeaders, rawTLS []byte
	if e := rows.Scan(&s.ID, &s.Name, &s.Hostnames, &s.Technologies, &s.Upstream, &s.CertificateID, &s.RedirectHTTPS, &s.PreserveHost, &s.Enabled, &s.TrafficProfile, &s.StreamWindowBytes, &s.BlockTitle, &s.BlockContact, &s.BlockReference, &rawTLS, &rawHeaders); e != nil {
		return e
	}
	r, e := a.snapshotRoute(&s, rawTLS, rawHeaders, next.certificates)
	if e != nil {
		return e
	}
	for _, h := range s.Hostnames {
		next.routes[h] = r
	}
	return nil
}

func (a *App) snapshotRoute(s *Site, rawTLS, rawHeaders []byte, certs map[int64]*tls.Certificate) (*route, error) {
	upstreamTLS, e := decodeUpstreamTLS(rawTLS)
	if e != nil {
		return nil, e
	}
	s.UpstreamTLS = upstreamTLS
	if e = normalizeSiteTraffic(s); e != nil {
		return nil, e
	}
	target, e := url.Parse(s.Upstream)
	if e != nil {
		return nil, e
	}
	r := &route{site: *s}
	if s.CertificateID != nil {
		r.cert = certs[*s.CertificateID]
	}
	var headers HeaderSettings
	if e = json.Unmarshal(rawHeaders, &headers); e != nil {
		return nil, e
	}
	headers, e = normalizeHeaders(headers)
	if e != nil {
		return nil, e
	}
	r.site.Headers = &headers
	r.proxy = newSiteProxy(target, *s, headers, a)
	return r, nil
}
