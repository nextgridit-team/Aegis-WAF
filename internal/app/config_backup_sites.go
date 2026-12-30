package app

import (
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// importSites imports sites in bundle order. A site whose imported
// certificate cannot handshake (no sealed key material) is forced to plain
// HTTP and reported, so a restore never 308s visitors into a dead TLS
// endpoint. A site missing a security dependency — a certificate private key
// or an access gate it relied on — is restored disabled with a recovery
// pending checklist instead (#410).
func (s *importScope) importSites() error {
	for _, item := range s.bundle.Sites {
		if _, _, e := s.importSite(item); e != nil {
			return e
		}
	}
	return nil
}

// importSite imports one site: assemble, normalize, settle the certificate,
// upsert the row, then rewrite its hostnames, per-site settings and recovery
// state.
func (s *importScope) importSite(item exportSite) (Site, bool, error) {
	site, e := s.buildImportedSite(item)
	if e != nil {
		return Site{}, false, e
	}
	if e = normalizeImportedSite(&site); e != nil {
		return Site{}, false, e
	}
	forcedHTTPSOff, e := s.applyImportedCertificate(&site, item.Certificate)
	if e != nil {
		return Site{}, false, e
	}
	id, action, e := s.upsertImportedSite(site)
	if e != nil {
		return Site{}, false, e
	}
	s.sites[site.Name] = id
	if e = s.storeSiteHostnames(id, site.Hostnames); e != nil {
		return Site{}, false, e
	}
	if e = s.storeImportedSiteSettings(item, site, id); e != nil {
		return Site{}, false, e
	}
	deps, e := s.importRecoveryDependencies(id, item)
	if e != nil {
		return Site{}, false, e
	}
	if e = s.restoreSiteAccessExceptions(item, id); e != nil {
		return Site{}, false, e
	}
	if e = s.storeSiteRecovery(id, deps, item.Enabled); e != nil {
		return Site{}, false, e
	}
	if len(deps) > 0 {
		site.Enabled = false
		s.report.recordRecovery(site.Name, deps)
	}
	detail := []string{}
	if forcedHTTPSOff {
		detail = append(detail, "HTTPS redirect disabled: the imported certificate carries no key material; re-key or renew it before enabling the redirect")
	}
	if len(deps) > 0 {
		detail = append(detail, "restored disabled (recovery pending): missing "+recoverySummary(deps)+"; restore each dependency or explicitly waive it before enabling")
	}
	s.report.record("sites", action, site.Name, strings.Join(detail, "; "))
	return site, forcedHTTPSOff, nil
}

// importRecoveryDependencies lists the security dependencies the restored
// site cannot satisfy on this deployment yet: a certificate whose row has no
// sealed private key, and an access gate the source application required that
// this deployment does not have configured.
func (s *importScope) importRecoveryDependencies(siteID int64, item exportSite) ([]recoveryDependency, error) {
	deps := []recoveryDependency{}
	var certID *int64
	if e := s.tx.QueryRow(s.ctx, "SELECT certificate_id FROM sites WHERE id=$1", siteID).Scan(&certID); e != nil {
		return nil, e
	}
	if certID != nil {
		hasKey, origin, e := certificateState(s.ctx, s.tx, *certID)
		if e != nil {
			return nil, e
		}
		if !hasKey {
			action := "Upload the certificate's private key, then enable this application; or waive this dependency to serve plain HTTP."
			if origin == "acme" {
				action = "Register an ACME account on this deployment and reissue the certificate, then enable this application; or waive this dependency to serve plain HTTP."
			}
			deps = append(deps, recoveryDependency{
				Kind:   recoveryKindCertificateKey,
				Detail: "certificate '" + item.Certificate + "' has no private key on this deployment",
				Action: action,
			})
		}
	}
	if item.AccessRequired {
		ok, e := siteAccessGateSatisfied(s.ctx, s.tx, siteID)
		if e != nil {
			return nil, e
		}
		if !ok {
			deps = append(deps, recoveryDependency{
				Kind:   recoveryKindAccessGate,
				Detail: "the access gate this application required is not configured on this deployment",
				Action: "Configure an identity provider and the application's access gate, then enable this application; or waive this dependency to serve without a gate.",
			})
		}
	}
	return deps, nil
}

// storeSiteRecovery writes the restored site's recovery state. Missing
// dependencies keep the site disabled; an empty list clears state left by an
// earlier import of the same bundle. The enable flag remembers that the
// bundle wanted this application enabled, so a later waiver enables it while
// an application exported disabled stays disabled.
func (s *importScope) storeSiteRecovery(siteID int64, deps []recoveryDependency, wantEnabled bool) error {
	if deps == nil {
		deps = []recoveryDependency{}
	}
	raw, e := json.Marshal(deps)
	if e != nil {
		return e
	}
	pending := len(deps) > 0
	_, e = s.tx.Exec(s.ctx, "UPDATE sites SET recovery_pending=$2,recovery_dependencies=$3,recovery_enable=$4,enabled=CASE WHEN $2 THEN false ELSE enabled END WHERE id=$1", siteID, pending, raw, pending && wantEnabled)
	return e
}

// buildImportedSite assembles a Site from the exported item, decoding the
// optional JSON sections and remapping address references onto target IDs.
// It performs no database access.
func (s *importScope) buildImportedSite(item exportSite) (Site, error) {
	name, e := importedSiteName(item)
	if e != nil {
		return Site{}, e
	}
	site := Site{
		Name: name, Hostnames: item.Hostnames, Technologies: item.Technologies, Upstream: item.Upstream,
		RedirectHTTPS: item.RedirectHTTPS, PreserveHost: item.PreserveHost, Enabled: item.Enabled,
		TrafficProfile: item.TrafficProfile, StreamWindowBytes: item.StreamWindow,
		BlockTitle: item.BlockTitle, BlockContact: item.BlockContact, BlockReference: item.BlockReference,
	}
	if e = s.decodeImportedUpstreamTLS(&site, item); e != nil {
		return Site{}, e
	}
	if e = s.linkImportedSiteCertificate(&site, item); e != nil {
		return Site{}, e
	}
	if e = s.decodeImportedProtection(&site, item); e != nil {
		return Site{}, e
	}
	if e = s.decodeImportedHeaders(&site, item); e != nil {
		return Site{}, e
	}
	return site, nil
}

// importedSiteName applies the site API's name check and returns the trimmed
// name.
func importedSiteName(item exportSite) (string, error) {
	if len(strings.TrimSpace(item.Name)) == 0 || len(item.Name) > 120 {
		return "", invalid("site name must be 1–120 characters")
	}
	return strings.TrimSpace(item.Name), nil
}

// decodeImportedUpstreamTLS restores the optional upstream TLS section.
func (s *importScope) decodeImportedUpstreamTLS(site *Site, item exportSite) error {
	if !present(item.UpstreamTLS) {
		return nil
	}
	settings, e := decodeUpstreamTLS(item.UpstreamTLS)
	if e != nil {
		return invalid("site '" + site.Name + "': invalid upstream TLS settings")
	}
	site.UpstreamTLS = settings
	return nil
}

// linkImportedSiteCertificate resolves the site's exported certificate name
// against the certificates this bundle imported.
func (s *importScope) linkImportedSiteCertificate(site *Site, item exportSite) error {
	if item.Certificate == "" {
		return nil
	}
	id, ok := s.certs[item.Certificate]
	if !ok {
		return invalid("site '" + site.Name + "' references certificate '" + item.Certificate + "' that the bundle does not contain")
	}
	site.CertificateID = &id
	return nil
}

// decodeImportedProtection restores the optional protection section,
// remapping its exported address references onto target IDs.
func (s *importScope) decodeImportedProtection(site *Site, item exportSite) error {
	if !present(item.Protection) {
		return nil
	}
	var protection ProtectionSettings
	if e := json.Unmarshal(item.Protection, &protection); e != nil {
		return invalid("site '" + site.Name + "': invalid protection settings")
	}
	for _, selection := range []*addressSelection{&protection.TrustedAddresses, &protection.FloodExemptAddresses, &protection.BotExemptAddresses} {
		if e := remapSelectionIDs(selection, s.objects, s.groups); e != nil {
			return e
		}
	}
	site.Protection = &protection
	return nil
}

// decodeImportedHeaders restores the optional header section.
func (s *importScope) decodeImportedHeaders(site *Site, item exportSite) error {
	if !present(item.Headers) {
		return nil
	}
	var headers HeaderSettings
	if e := json.Unmarshal(item.Headers, &headers); e != nil {
		return invalid("site '" + site.Name + "': invalid header settings")
	}
	site.Headers = &headers
	return nil
}

// normalizeImportedSite runs the normalizers and validations the dashboard
// applies in saveSite, so an import can never be looser than the API.
func normalizeImportedSite(site *Site) error {
	if e := normalizeSiteTraffic(site); e != nil {
		return e
	}
	if site.Technologies != nil {
		normalized, e := normalizeTechnologyLabels(site.Technologies)
		if e != nil {
			return invalid("site '" + site.Name + "': " + e.Error())
		}
		site.Technologies = normalized
	}
	if site.Headers != nil {
		normalized, e := normalizeHeaders(*site.Headers)
		if e != nil {
			return e
		}
		site.Headers = &normalized
	}
	if site.Protection != nil {
		compiled, e := compileProtection(*site.Protection)
		if e != nil {
			return e
		}
		site.Protection = &compiled.ProtectionSettings
	}
	hostnames, e := domains(site.Hostnames)
	if e != nil {
		return invalid(e.Error())
	}
	site.Hostnames = hostnames
	if e = validateUpstream(site.Upstream); e != nil {
		return invalid(e.Error())
	}
	if site.RedirectHTTPS && site.CertificateID == nil {
		return invalid("attach a valid certificate before enabling HTTPS redirect")
	}
	return nil
}

// applyImportedCertificate settles what the imported certificate means for
// HTTPS. It reports whether the redirect was forced off because the chain
// carries no sealed key material.
func (s *importScope) applyImportedCertificate(site *Site, certName string) (bool, error) {
	forcedHTTPSOff, e := s.forceHTTPSWithoutKey(site)
	if e != nil {
		return false, e
	}
	if site.CertificateID == nil {
		return forcedHTTPSOff, nil
	}
	if e = s.verifyImportedChain(site, certName); e != nil {
		return false, e
	}
	return forcedHTTPSOff, nil
}

// forceHTTPSWithoutKey turns off HTTPS redirect when the referenced
// certificate lacks key material: an imported chain alone cannot complete a
// handshake, so keeping redirect_https would 308 visitors into a dead TLS
// endpoint. The site serves plain HTTP until the certificate is re-keyed or
// renewed.
func (s *importScope) forceHTTPSWithoutKey(site *Site) (bool, error) {
	if !site.RedirectHTTPS || site.CertificateID == nil {
		return false, nil
	}
	// Mirror buildSnapshot's skip condition (key_cipher OR key_id missing):
	// either missing means the SNI cannot handshake.
	var keyCipher sql.NullString
	var keyID sql.NullString
	if e := s.tx.QueryRow(s.ctx, "SELECT key_cipher,key_id FROM certificates WHERE id=$1", *site.CertificateID).Scan(&keyCipher, &keyID); e != nil {
		return false, e
	}
	if !keyCipher.Valid || keyCipher.String == "" || !keyID.Valid || keyID.String == "" {
		site.RedirectHTTPS = false
		return true, nil
	}
	return false, nil
}

// verifyImportedChain checks the referenced certificate's public chain
// parses, is currently valid and covers the site's hostnames — the same
// checks saveSite runs on an uploaded certificate.
func (s *importScope) verifyImportedChain(site *Site, certName string) error {
	var chain string
	if e := s.tx.QueryRow(s.ctx, "SELECT chain_pem FROM certificates WHERE id=$1", *site.CertificateID).Scan(&chain); e != nil {
		return e
	}
	leaf, e := pemLeaf(chain)
	if e != nil || leaf == nil {
		return invalid("certificate '" + certName + "' has no parseable public chain")
	}
	if time.Now().Before(leaf.NotBefore) || !time.Now().Before(leaf.NotAfter) {
		return invalid("certificate '" + certName + "' is not currently valid; renew on the source deployment and export again before importing")
	}
	if e = covers(leaf, site.Hostnames); e != nil {
		return invalid(e.Error())
	}
	return nil
}

// upsertImportedSite writes the site row, matching on the site name like
// saveSite does, and returns the target site ID and the report action.
func (s *importScope) upsertImportedSite(site Site) (int64, string, error) {
	var id int64
	action := "update"
	e := s.tx.QueryRow(s.ctx, "SELECT id FROM sites WHERE name=$1", site.Name).Scan(&id)
	switch {
	case e == nil:
		if _, e = s.tx.Exec(s.ctx, "UPDATE sites SET name=$2,hostnames=$3,technologies=CASE WHEN $15::text[] IS NULL THEN technologies ELSE $15::text[] END,upstream=$4,certificate_id=$5,redirect_https=$6,preserve_host=$7,enabled=$8,traffic_profile=$9,stream_window_bytes=$10,upstream_tls=$11,block_title=$12,block_contact=$13,block_reference=$14 WHERE id=$1", id, site.Name, site.Hostnames, site.Upstream, site.CertificateID, site.RedirectHTTPS, site.PreserveHost, site.Enabled, site.TrafficProfile, site.StreamWindowBytes, marshalUpstreamTLS(site.UpstreamTLS), site.BlockTitle, site.BlockContact, site.BlockReference, site.Technologies); e != nil {
			return 0, "", e
		}
	case errors.Is(e, pgx.ErrNoRows):
		action = "create"
		if e = s.tx.QueryRow(s.ctx, "INSERT INTO sites(name,hostnames,technologies,upstream,certificate_id,redirect_https,preserve_host,enabled,traffic_profile,stream_window_bytes,upstream_tls,block_title,block_contact,block_reference) VALUES($1,$2,coalesce($3::text[],'{}'),$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14) RETURNING id", site.Name, site.Hostnames, site.Technologies, site.Upstream, site.CertificateID, site.RedirectHTTPS, site.PreserveHost, site.Enabled, site.TrafficProfile, site.StreamWindowBytes, marshalUpstreamTLS(site.UpstreamTLS), site.BlockTitle, site.BlockContact, site.BlockReference).Scan(&id); e != nil {
			return 0, "", e
		}
	default:
		return 0, "", e
	}
	return id, action, nil
}

// storeSiteHostnames rewrites the site_hosts rows for the imported site. A
// hostname already assigned to another site fails the import with the same
// conflict the dashboard API reports.
func (s *importScope) storeSiteHostnames(id int64, hostnames []string) error {
	for _, hostname := range hostnames {
		var exists bool
		if e := s.tx.QueryRow(s.ctx, "SELECT EXISTS(SELECT 1 FROM site_hosts WHERE hostname=$1 AND site_id<>$2)", hostname, id).Scan(&exists); e != nil {
			return e
		}
		if exists {
			return apiError{409, "hostname is already assigned to another site"}
		}
	}
	if _, e := s.tx.Exec(s.ctx, "DELETE FROM site_hosts WHERE site_id=$1", id); e != nil {
		return e
	}
	for _, hostname := range hostnames {
		if _, e := s.tx.Exec(s.ctx, "INSERT INTO site_hosts(hostname,site_id) VALUES($1,$2)", hostname, id); e != nil {
			return e
		}
	}
	return nil
}

// importSiteRefusal names the application in a refusal raised while importing
// it, so an operator sees which site of the bundle was refused. The code,
// field, received value and hint stay those the dashboard save reports.
func importSiteRefusal(e error, siteName string) error {
	var re *refusalError
	if !errors.As(e, &re) {
		return e
	}
	out := *re
	out.message = "site '" + siteName + "': " + re.message
	return &out
}

// storeImportedSiteSettings persists the optional per-site JSON sections —
// protection, headers, traffic — re-marshaled from the validated structs so
// the import cannot persist keys the dashboard API itself refuses to write.
func (s *importScope) storeImportedSiteSettings(item exportSite, site Site, id int64) error {
	if present(item.Protection) {
		raw, e := json.Marshal(site.Protection)
		if e != nil {
			return e
		}
		if _, e = s.tx.Exec(s.ctx, "INSERT INTO protection_settings(site_id,settings) VALUES($1,$2) ON CONFLICT(site_id) DO UPDATE SET settings=excluded.settings", id, raw); e != nil {
			return e
		}
	}
	if present(item.Headers) {
		if e := validateSiteIdentityHeaderConflicts(s.ctx, s.tx, id, *site.Headers); e != nil {
			return importSiteRefusal(e, site.Name)
		}
		raw, e := json.Marshal(site.Headers)
		if e != nil {
			return e
		}
		if e = storeHeaderSettings(s.ctx, s.tx, id, raw); e != nil {
			return e
		}
	}
	if present(item.Traffic) {
		if e := s.storeImportedTraffic(item.Traffic, site.Name, id); e != nil {
			return e
		}
	}
	// Field declarations are per-application state (#301): they ride
	// with the site they belong to, normalized by the same rules the
	// application-declarations API applies.
	if present(item.Declarations) {
		if e := s.storeImportedDeclarations(item.Declarations, site.Name, id); e != nil {
			return e
		}
	}
	return nil
}

// storeImportedDeclarations validates and persists the site's field
// declarations, normalized by the same rules the application-declarations
// API applies.
func (s *importScope) storeImportedDeclarations(raw json.RawMessage, siteName string, id int64) error {
	var declarations []fieldDeclaration
	if e := json.Unmarshal(raw, &declarations); e != nil {
		return invalid("site '" + siteName + "': invalid field declarations")
	}
	normalized, e := normalizeFieldDeclarations(declarations)
	if e != nil {
		return invalid("site '" + siteName + "': " + e.Error())
	}
	stored, e := json.Marshal(normalized)
	if e != nil {
		return e
	}
	if _, e = s.tx.Exec(s.ctx, "INSERT INTO application_declarations(site_id,declarations) VALUES($1,$2) ON CONFLICT(site_id) DO UPDATE SET declarations=excluded.declarations,revision=application_declarations.revision+1", id, stored); e != nil {
		return e
	}
	return nil
}

// storeImportedTraffic validates and persists the per-site traffic settings.
func (s *importScope) storeImportedTraffic(rawTraffic json.RawMessage, siteName string, id int64) error {
	var settings TrafficSettings
	if e := json.Unmarshal(rawTraffic, &settings); e != nil {
		return invalid("site '" + siteName + "': invalid traffic settings")
	}
	if e := validateTrafficSettings(settings); e != nil {
		return invalid(e.Error())
	}
	stored, e := json.Marshal(settings)
	if e != nil {
		return e
	}
	if _, e = s.tx.Exec(s.ctx, "INSERT INTO traffic_settings(site_id,settings) VALUES($1,$2) ON CONFLICT(site_id) DO UPDATE SET settings=excluded.settings", id, stored); e != nil {
		return e
	}
	return nil
}
