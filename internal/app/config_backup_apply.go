package app

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// applyBundle validates and writes the bundle inside the caller's
// transaction. Sections run in dependency order and every write goes through
// the same validators the dashboard API uses, so a malformed bundle fails with
// the API's own errors instead of reaching the load path.
func (a *App) applyBundle(ctx context.Context, tx pgx.Tx, bundle *configBundle, actor string) (*importReport, error) { //nolint:cyclop // legacy code moved as-is from main by this split; tracked in #292
	report := &importReport{Changes: []importChange{}, Summary: map[string][3]int{}}
	objects, groups, e := importAddresses(ctx, tx, bundle, report)
	if e != nil {
		return nil, e
	}
	certs, e := importCertificates(ctx, tx, bundle, report)
	if e != nil {
		return nil, e
	}
	if e = importSignatureSets(ctx, tx, bundle, report); e != nil {
		return nil, e
	}
	sites, e := importSites(ctx, tx, bundle, report, certs, objects, groups)
	if e != nil {
		return nil, e
	}
	rules, e := importRules(ctx, tx, bundle, report, sites)
	if e != nil {
		return nil, e
	}
	if e = importPolicies(ctx, tx, bundle, report, sites, rules, objects, groups, actor); e != nil {
		return nil, e
	}
	if e = importRuleFeeds(ctx, tx, bundle, report, sites); e != nil {
		return nil, e
	}
	if e = importAlertRules(ctx, tx, bundle, report, sites); e != nil {
		return nil, e
	}
	if e = importSettings(ctx, tx, bundle, report); e != nil {
		return nil, e
	}
	if e = checkPolicyAssignments(ctx, tx, a.managedEngineLimit()); e != nil {
		return nil, e
	}
	if e = validateAddressConsumers(ctx, tx); e != nil {
		return nil, e
	}
	return report, nil
}

func importAddresses(ctx context.Context, tx pgx.Tx, bundle *configBundle, report *importReport) (map[int64]int64, map[int64]int64, error) { //nolint:cyclop,funlen // legacy code moved as-is from main by this split; tracked in #292
	objects := map[int64]int64{}
	names := map[string]int64{}
	for _, item := range bundle.AddressObjects {
		value, e := normalizeAddressValue(item.Value)
		if e != nil {
			return nil, nil, e
		}
		name := strings.TrimSpace(item.Name)
		if len(name) < 1 || len(name) > 120 || len(item.Description) > 2000 {
			return nil, nil, invalid("provide an address object name of 1–120 bytes and description up to 2000 bytes")
		}
		var id int64
		var currentValue string
		var currentLocal bool
		e = tx.QueryRow(ctx, "SELECT id,value,is_local FROM address_objects WHERE lower(name)=lower($1)", name).Scan(&id, &currentValue, &currentLocal)
		switch {
		case e == nil:
			objects[item.ID] = id
			names[name] = id
			if currentValue == value && currentLocal == item.IsLocal {
				report.record("address_objects", "skip", name, "")
				continue
			}
			if _, e = tx.Exec(ctx, "UPDATE address_objects SET value=$2,is_local=$3,description=$4,updated_at=now() WHERE id=$1", id, value, item.IsLocal, item.Description); e != nil {
				return nil, nil, e
			}
			report.record("address_objects", "update", name, "")
		case errors.Is(e, pgx.ErrNoRows):
			// The dashboard API caps the address inventory at 1024 objects
			// (128 groups); a crafted bundle cannot exceed those caps either.
			var count int
			if e = tx.QueryRow(ctx, "SELECT count(*) FROM address_objects").Scan(&count); e != nil {
				return nil, nil, e
			}
			if count >= 1024 {
				return nil, nil, invalid("address inventory capacity reached")
			}
			if e = tx.QueryRow(ctx, "INSERT INTO address_objects(name,description,value,is_local) VALUES($1,$2,$3,$4) RETURNING id", name, item.Description, value, item.IsLocal).Scan(&id); e != nil {
				return nil, nil, e
			}
			objects[item.ID] = id
			names[name] = id
			report.record("address_objects", "create", name, "")
		default:
			return nil, nil, e
		}
	}
	groups := map[int64]int64{}
	for _, item := range bundle.AddressGroups {
		name := strings.TrimSpace(item.Name)
		if len(name) < 1 || len(name) > 120 || len(item.Description) > 2000 {
			return nil, nil, invalid("provide an address group name of 1–120 bytes and description up to 2000 bytes")
		}
		if len(item.Objects) < 1 || len(item.Objects) > 128 {
			return nil, nil, invalid("groups require 1–128 objects")
		}
		ids := []int64{}
		seen := map[string]bool{}
		for _, object := range item.Objects {
			id, ok := names[object]
			if !ok {
				return nil, nil, invalid("address group references object '" + object + "' that the bundle does not contain")
			}
			if seen[object] {
				return nil, nil, invalid("select each valid address object once")
			}
			seen[object] = true
			ids = append(ids, id)
		}
		var groupID int64
		e := tx.QueryRow(ctx, "SELECT id FROM address_groups WHERE lower(name)=lower($1)", name).Scan(&groupID)
		switch {
		case e == nil:
			groups[item.ID] = groupID
			if _, e = tx.Exec(ctx, "UPDATE address_groups SET description=$2,object_ids=$3,updated_at=now() WHERE id=$1", groupID, item.Description, ids); e != nil {
				return nil, nil, e
			}
			report.record("address_groups", "update", name, "")
		case errors.Is(e, pgx.ErrNoRows):
			var groupCount int
			if e = tx.QueryRow(ctx, "SELECT count(*) FROM address_groups").Scan(&groupCount); e != nil {
				return nil, nil, e
			}
			if groupCount >= 128 {
				return nil, nil, invalid("address inventory capacity reached")
			}
			if e = tx.QueryRow(ctx, "INSERT INTO address_groups(name,description,object_ids) VALUES($1,$2,$3) RETURNING id", name, item.Description, ids).Scan(&groupID); e != nil {
				return nil, nil, e
			}
			groups[item.ID] = groupID
			report.record("address_groups", "create", name, "")
		default:
			return nil, nil, e
		}
	}
	return objects, groups, nil
}

func importCertificates(ctx context.Context, tx pgx.Tx, bundle *configBundle, report *importReport) (map[string]int64, error) { //nolint:cyclop // legacy code moved as-is from main by this split; tracked in #292
	certs := map[string]int64{}
	for _, item := range bundle.Certificates {
		name := strings.TrimSpace(item.Name)
		if len(name) < 1 || len(name) > 120 {
			return nil, invalid("certificate names must be 1–120 bytes")
		}
		if item.Origin != "upload" && item.Origin != "acme" {
			return nil, invalid("certificate origin must be upload or acme")
		}
		if item.ChallengeType != "http-01" && item.ChallengeType != "dns-01" {
			return nil, invalid("certificate challenge type must be http-01 or dns-01")
		}
		if item.RenewBeforeDays != nil && (*item.RenewBeforeDays < 1 || *item.RenewBeforeDays > 365) {
			return nil, invalid("certificate renewal window must be 1–365 days")
		}
		if _, e := domains(item.Domains); e != nil {
			return nil, invalid(e.Error())
		}
		leaf, leafErr := pemLeaf(item.ChainPEM)
		if leafErr != nil || leaf == nil {
			return nil, invalid("certificate '" + name + "' has no parseable public chain")
		}
		var id int64
		var chain string
		e := tx.QueryRow(ctx, "SELECT id,chain_pem FROM certificates WHERE name=$1", name).Scan(&id, &chain)
		switch {
		case e == nil:
			certs[name] = id
			if chain == item.ChainPEM {
				report.record("certificates", "skip", name, "public material only; private keys are never exported")
			} else {
				// Never clobber a certificate the deployment already holds:
				// its row may carry a sealed private key that matches the
				// local chain, and overwriting the chain would break TLS.
				report.record("certificates", "skip", name, "kept this deployment's certificate; the bundle's public chain differs")
			}
		case errors.Is(e, pgx.ErrNoRows):
			if e = tx.QueryRow(ctx, "INSERT INTO certificates(name,origin,domains,chain_pem,issuer,not_before,not_after,challenge_type,renew_before_days) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9) RETURNING id", name, item.Origin, item.Domains, item.ChainPEM, item.Issuer, item.NotBefore, item.NotAfter, item.ChallengeType, item.RenewBeforeDays).Scan(&id); e != nil {
				return nil, e
			}
			certs[name] = id
			report.record("certificates", "create", name, "public chain only; re-upload the private key or renew via ACME to serve TLS")
		default:
			return nil, e
		}
	}
	return certs, nil
}

func importSignatureSets(ctx context.Context, tx pgx.Tx, bundle *configBundle, report *importReport) error {
	for _, item := range bundle.SignatureSets {
		var digest string
		e := tx.QueryRow(ctx, "SELECT digest FROM signature_sets WHERE id=$1", item.ID).Scan(&digest)
		if errors.Is(e, pgx.ErrNoRows) {
			return invalid("managed signature set '" + item.ID + "' (" + item.Name + " " + item.Version + ") is not loaded on this deployment; install it before importing this bundle")
		}
		if e != nil {
			return e
		}
		if digest != item.Digest {
			return invalid("managed signature set '" + item.ID + "' has digest " + digest + " but the bundle expects " + item.Digest + "; install the matching set version before importing")
		}
		report.record("signature_sets", "skip", item.ID, "reference verified against the loaded set")
	}
	return nil
}

func importSites(ctx context.Context, tx pgx.Tx, bundle *configBundle, report *importReport, certs map[string]int64, objects, groups map[int64]int64) (map[string]int64, error) { //nolint:cyclop,funlen,revive // legacy code moved as-is from main by this split; tracked in #292
	sites := map[string]int64{}
	forcedPlain := []string{}
	for _, item := range bundle.Sites {
		if len(strings.TrimSpace(item.Name)) == 0 || len(item.Name) > 120 {
			return nil, invalid("site name must be 1–120 characters")
		}
		site := Site{
			Name: strings.TrimSpace(item.Name), Hostnames: item.Hostnames, Upstream: item.Upstream,
			RedirectHTTPS: item.RedirectHTTPS, PreserveHost: item.PreserveHost, Enabled: item.Enabled,
			TrafficProfile: item.TrafficProfile, StreamWindowBytes: item.StreamWindow,
			BlockTitle: item.BlockTitle, BlockContact: item.BlockContact, BlockReference: item.BlockReference,
		}
		if present(item.UpstreamTLS) {
			settings, e := decodeUpstreamTLS(item.UpstreamTLS)
			if e != nil {
				return nil, invalid("site '" + site.Name + "': invalid upstream TLS settings")
			}
			site.UpstreamTLS = settings
		}
		if item.Certificate != "" {
			id, ok := certs[item.Certificate]
			if !ok {
				return nil, invalid("site '" + site.Name + "' references certificate '" + item.Certificate + "' that the bundle does not contain")
			}
			site.CertificateID = &id
		}
		if present(item.Protection) {
			var protection ProtectionSettings
			if e := json.Unmarshal(item.Protection, &protection); e != nil {
				return nil, invalid("site '" + site.Name + "': invalid protection settings")
			}
			for _, selection := range []*addressSelection{&protection.TrustedAddresses, &protection.FloodExemptAddresses, &protection.BotExemptAddresses} {
				if e := remapSelectionIDs(selection, objects, groups); e != nil {
					return nil, e
				}
			}
			site.Protection = &protection
		}
		if present(item.Headers) {
			var headers HeaderSettings
			if e := json.Unmarshal(item.Headers, &headers); e != nil {
				return nil, invalid("site '" + site.Name + "': invalid header settings")
			}
			site.Headers = &headers
		}
		// The checks below mirror saveSite: the same normalizers and
		// validations the dashboard applies run here so an import can never
		// be looser than the API.
		if e := normalizeSiteTraffic(&site); e != nil {
			return nil, e
		}
		if site.Headers != nil {
			normalized, e := normalizeHeaders(*site.Headers)
			if e != nil {
				return nil, e
			}
			site.Headers = &normalized
		}
		if site.Protection != nil {
			compiled, e := compileProtection(*site.Protection)
			if e != nil {
				return nil, e
			}
			site.Protection = &compiled.ProtectionSettings
		}
		hostnames, e := domains(site.Hostnames)
		if e != nil {
			return nil, invalid(e.Error())
		}
		site.Hostnames = hostnames
		if e = validateUpstream(site.Upstream); e != nil {
			return nil, invalid(e.Error())
		}
		if site.RedirectHTTPS && site.CertificateID == nil {
			return nil, invalid("attach a valid certificate before enabling HTTPS redirect")
		}
		// An imported certificate carries only its public chain; without the
		// sealed key material its SNI cannot complete a handshake, so a site
		// that keeps redirect_https would 308 visitors into a dead TLS
		// endpoint. Force the redirect off and say so in the import report —
		// the site serves plain HTTP until the cert is re-keyed or renewed.
		if site.RedirectHTTPS && site.CertificateID != nil {
			// Mirror buildSnapshot's skip condition (key_cipher OR key_id
			// missing): either missing means the SNI cannot handshake.
			var keyCipher sql.NullString
			var keyID sql.NullString
			if e = tx.QueryRow(ctx, "SELECT key_cipher,key_id FROM certificates WHERE id=$1", *site.CertificateID).Scan(&keyCipher, &keyID); e != nil {
				return nil, e
			}
			if !keyCipher.Valid || keyCipher.String == "" || !keyID.Valid || keyID.String == "" {
				site.RedirectHTTPS = false
				forcedPlain = append(forcedPlain, site.Name)
			}
		}
		if site.CertificateID != nil {
			var chain string
			if e = tx.QueryRow(ctx, "SELECT chain_pem FROM certificates WHERE id=$1", *site.CertificateID).Scan(&chain); e != nil {
				return nil, e
			}
			leaf, _ := pemLeaf(chain) //nolint:errcheck // legacy code moved as-is from main by this split; tracked in #292
			if leaf == nil {
				return nil, invalid("certificate '" + item.Certificate + "' has no parseable public chain")
			}
			if time.Now().Before(leaf.NotBefore) || !time.Now().Before(leaf.NotAfter) {
				return nil, invalid("certificate '" + item.Certificate + "' is not currently valid; renew on the source deployment and export again before importing")
			}
			if e = covers(leaf, site.Hostnames); e != nil {
				return nil, invalid(e.Error())
			}
		}
		var id int64
		e = tx.QueryRow(ctx, "SELECT id FROM sites WHERE name=$1", site.Name).Scan(&id)
		switch {
		case e == nil:
			if _, e = tx.Exec(ctx, "UPDATE sites SET name=$2,hostnames=$3,upstream=$4,certificate_id=$5,redirect_https=$6,preserve_host=$7,enabled=$8,traffic_profile=$9,stream_window_bytes=$10,upstream_tls=$11,block_title=$12,block_contact=$13,block_reference=$14 WHERE id=$1", id, site.Name, site.Hostnames, site.Upstream, site.CertificateID, site.RedirectHTTPS, site.PreserveHost, site.Enabled, site.TrafficProfile, site.StreamWindowBytes, marshalUpstreamTLS(site.UpstreamTLS), site.BlockTitle, site.BlockContact, site.BlockReference); e != nil {
				return nil, e
			}
			report.record("sites", "update", site.Name, "")
		case errors.Is(e, pgx.ErrNoRows):
			if e = tx.QueryRow(ctx, "INSERT INTO sites(name,hostnames,upstream,certificate_id,redirect_https,preserve_host,enabled,traffic_profile,stream_window_bytes,upstream_tls,block_title,block_contact,block_reference) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13) RETURNING id", site.Name, site.Hostnames, site.Upstream, site.CertificateID, site.RedirectHTTPS, site.PreserveHost, site.Enabled, site.TrafficProfile, site.StreamWindowBytes, marshalUpstreamTLS(site.UpstreamTLS), site.BlockTitle, site.BlockContact, site.BlockReference).Scan(&id); e != nil {
				return nil, e
			}
			report.record("sites", "create", site.Name, "")
		default:
			return nil, e
		}
		sites[site.Name] = id
		for _, hostname := range site.Hostnames {
			var exists bool
			if e = tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM site_hosts WHERE hostname=$1 AND site_id<>$2)", hostname, id).Scan(&exists); e != nil {
				return nil, e
			}
			if exists {
				return nil, apiError{409, "hostname is already assigned to another site"}
			}
		}
		if _, e = tx.Exec(ctx, "DELETE FROM site_hosts WHERE site_id=$1", id); e != nil {
			return nil, e
		}
		for _, hostname := range site.Hostnames {
			if _, e = tx.Exec(ctx, "INSERT INTO site_hosts(hostname,site_id) VALUES($1,$2)", hostname, id); e != nil {
				return nil, e
			}
		}
		if present(item.Protection) {
			raw, _ := json.Marshal(site.Protection) //nolint:errcheck,errchkjson // legacy code moved as-is from main by this split; tracked in #292
			if _, e = tx.Exec(ctx, "INSERT INTO protection_settings(site_id,settings) VALUES($1,$2) ON CONFLICT(site_id) DO UPDATE SET settings=excluded.settings", id, raw); e != nil {
				return nil, e
			}
		}
		if present(item.Headers) {
			raw, _ := json.Marshal(site.Headers) //nolint:errcheck,errchkjson // legacy code moved as-is from main by this split; tracked in #292
			if e = storeHeaderSettings(ctx, tx, id, raw); e != nil {
				return nil, e
			}
		}
		if present(item.Traffic) {
			var settings TrafficSettings
			if e = json.Unmarshal(item.Traffic, &settings); e != nil {
				return nil, invalid("site '" + site.Name + "': invalid traffic settings")
			}
			if e = validateTrafficSettings(settings); e != nil {
				return nil, invalid(e.Error())
			}
			// Store the re-marshaled validated struct so the import cannot
			// persist keys the dashboard API itself refuses to write.
			stored, _ := json.Marshal(settings) //nolint:errcheck,errchkjson // legacy code moved as-is from main by this split; tracked in #292
			if _, e = tx.Exec(ctx, "INSERT INTO traffic_settings(site_id,settings) VALUES($1,$2) ON CONFLICT(site_id) DO UPDATE SET settings=excluded.settings", id, stored); e != nil {
				return nil, e
			}
		}
		// Field declarations are per-application state (#301): they ride
		// with the site they belong to, normalized by the same rules the
		// application-declarations API applies.
		if present(item.Declarations) {
			var declarations []fieldDeclaration
			if e = json.Unmarshal(item.Declarations, &declarations); e != nil {
				return nil, invalid("site '" + site.Name + "': invalid field declarations")
			}
			normalized, e := normalizeFieldDeclarations(declarations)
			if e != nil {
				return nil, invalid("site '" + site.Name + "': " + e.Error())
			}
			stored, e := json.Marshal(normalized)
			if e != nil {
				return nil, e
			}
			if _, e = tx.Exec(ctx, "INSERT INTO application_declarations(site_id,declarations) VALUES($1,$2) ON CONFLICT(site_id) DO UPDATE SET declarations=excluded.declarations,revision=application_declarations.revision+1", id, stored); e != nil {
				return nil, e
			}
		}
	}
	for _, name := range forcedPlain {
		report.record("sites", "update", name, "HTTPS redirect disabled: the imported certificate carries no key material; re-key or renew it before enabling the redirect")
	}
	return sites, nil
}

func importRules(ctx context.Context, tx pgx.Tx, bundle *configBundle, report *importReport, sites map[string]int64) (map[int64]int64, error) { //nolint:cyclop,funlen // legacy code moved as-is from main by this split; tracked in #292
	rules := map[int64]int64{}
	for index := range bundle.Rules {
		item := &bundle.Rules[index]
		site, ok := sites[item.Site]
		if !ok {
			return nil, invalid("rule references application '" + item.Site + "' that the bundle does not contain")
		}
		var spec RuleSpec
		if e := json.Unmarshal(item.Spec, &spec); e != nil {
			return nil, invalid("rule for '" + item.Site + "': invalid rule spec")
		}
		if len(spec.EvidenceIDs) > 0 {
			report.warn("rule '" + spec.Name + "': evidence references are runtime state and were not imported")
			spec.EvidenceIDs = nil
		}
		spec.Scope.SiteID = site
		if _, e := compileRule(spec); e != nil {
			return nil, invalid(e.Error())
		}
		data, _ := json.Marshal(spec) //nolint:errcheck,errchkjson // legacy code moved as-is from main by this split; tracked in #292
		canonical := func(raw []byte) string {
			var other RuleSpec
			if json.Unmarshal(raw, &other) != nil {
				return string(raw)
			}
			other.Scope.SiteID = 0
			other.EvidenceIDs = nil
			out, _ := json.Marshal(other) //nolint:errcheck,errchkjson // legacy code moved as-is from main by this split; tracked in #292
			return string(out)
		}
		current, e := tx.Query(ctx, "SELECT id,spec,enabled,expires_at FROM rules WHERE site_id=$1", site)
		if e != nil {
			return nil, e
		}
		matchID, matchAction := int64(0), ""
		for current.Next() {
			var rowID int64
			var raw []byte
			var enabled bool
			var expires *time.Time
			if e = current.Scan(&rowID, &raw, &enabled, &expires); e != nil {
				current.Close()
				return nil, e
			}
			if canonical(raw) != canonical(data) {
				continue
			}
			matchID = rowID
			if enabled == item.Enabled && sameExpiry(expires, item.ExpiresAt) {
				matchAction = "skip"
			} else {
				matchAction = "update"
			}
			break
		}
		current.Close()
		if e = current.Err(); e != nil {
			return nil, e
		}
		if matchID != 0 {
			rules[item.ID] = matchID
			if matchAction == "skip" {
				report.record("rules", "skip", spec.Name, "")
				continue
			}
			if _, e = tx.Exec(ctx, "UPDATE rules SET spec=$2,enabled=$3,expires_at=$4,revision=revision+1,updated_at=now() WHERE id=$1", matchID, data, item.Enabled, item.ExpiresAt); e != nil {
				return nil, e
			}
			report.record("rules", "update", spec.Name, "")
			continue
		}
		if e = checkRuleSite(ctx, tx, site, 0); e != nil {
			return nil, e
		}
		var newID int64
		if e = tx.QueryRow(ctx, "INSERT INTO rules(site_id,spec,enabled,expires_at) VALUES($1,$2,$3,$4) RETURNING id", site, data, item.Enabled, item.ExpiresAt).Scan(&newID); e != nil {
			return nil, e
		}
		rules[item.ID] = newID
		report.record("rules", "create", spec.Name, "")
	}
	return rules, nil
}

func sameExpiry(a, b *time.Time) bool {
	if a == nil || b == nil {
		return a == b
	}
	return a.Equal(*b)
}

// remapSelectionIDs rewrites exported address references to the IDs this
// import created. Unresolvable references fail the import: policy and
// protection settings must never point at objects the target lacks.
func remapSelectionIDs(selection *addressSelection, objects, groups map[int64]int64) error {
	for index, id := range selection.ObjectIDs {
		mapped, ok := objects[id]
		if !ok {
			return invalid("settings reference an address object that the bundle does not contain")
		}
		selection.ObjectIDs[index] = mapped
	}
	for index, id := range selection.GroupIDs {
		mapped, ok := groups[id]
		if !ok {
			return invalid("settings reference an address group that the bundle does not contain")
		}
		selection.GroupIDs[index] = mapped
	}
	return nil
}

// remapPolicySpec rewrites exported rule and address references inside a
// policy spec to the IDs this import created. Feed-derived rules keep their
// embedded snapshots and catalogue provenance; their IDs re-link on the next
// feed sync. Historical revisions whose references no longer resolve are
// skipped by the caller with a warning; the current spec must resolve fully.
func remapPolicySpec(raw []byte, rules, objects, groups map[int64]int64) (json.RawMessage, bool, error) {
	var spec policySpec
	if e := json.Unmarshal(raw, &spec); e != nil {
		return nil, false, invalid("policy spec is not valid")
	}
	for g := range spec.Groups {
		for index := range spec.Groups[g].Rules {
			rule := &spec.Groups[g].Rules[index]
			if rule.Feed != nil {
				continue
			}
			mapped, ok := rules[rule.RuleID]
			if !ok {
				return nil, false, invalid("policy group references rule " + strconv.FormatInt(rule.RuleID, 10) + " which the bundle does not contain")
			}
			rule.RuleID = mapped
		}
	}
	for _, selection := range []*addressSelection{&spec.NetworkAccess.BlockAddresses, &spec.NetworkAccess.AllowAddresses} {
		if e := remapSelectionIDs(selection, objects, groups); e != nil {
			return nil, false, e
		}
	}
	out, e := json.Marshal(spec)
	if e != nil {
		return nil, false, e
	}
	return out, true, nil
}

func importPolicies(ctx context.Context, tx pgx.Tx, bundle *configBundle, report *importReport, sites map[string]int64, rules, objects, groups map[int64]int64, actor string) error { //nolint:cyclop,funlen,revive,unparam // legacy code moved as-is from main by this split; tracked in #292
	for _, item := range bundle.Policies {
		raw, _, e := remapPolicySpec(item.Spec, rules, objects, groups)
		if e != nil {
			return e
		}
		var spec policySpec
		if e = json.Unmarshal(raw, &spec); e != nil {
			return e
		}
		// The validation below mirrors the load path and savePolicy: an
		// imported spec must satisfy every check a dashboard-saved policy
		// satisfies, or the import is rejected whole.
		if e = validatePolicySpec(spec); e != nil {
			return e
		}
		managed, e := normalizeManagedSignatures(spec.ManagedSignatures)
		if e != nil {
			return e
		}
		if managed.Mode != "off" {
			if _, e = readSignatureSet(ctx, tx, managed.SetID); e != nil {
				return e
			}
		}
		network, e := compileNetworkAccess(spec.NetworkAccess, spec.Mode)
		if e != nil {
			return e
		}
		if network.Settings.GeoMode != "off" {
			var available bool
			if e = tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM geo_database WHERE id)").Scan(&available); e != nil {
				return e
			}
			if !available {
				return invalid("download a country database before enabling Geo blocking")
			}
		}
		if _, e = policyProtection(nil, spec, 0); e != nil {
			return e
		}
		// Locate the target policy: built-in keys take precedence (the
		// baseline policy updates in place), then the spec name.
		var id int64
		if item.BuiltIn != "" {
			e = tx.QueryRow(ctx, "SELECT policy_id FROM built_in_policies WHERE key=$1", item.BuiltIn).Scan(&id)
			if e != nil && !errors.Is(e, pgx.ErrNoRows) {
				return e
			}
		}
		action := "create"
		if id == 0 {
			if e = tx.QueryRow(ctx, "SELECT id FROM policies WHERE spec->>'name'=$1 ORDER BY id LIMIT 1", spec.Name).Scan(&id); e != nil && !errors.Is(e, pgx.ErrNoRows) {
				return e
			}
			if id != 0 {
				action = "update"
			}
		} else {
			action = "update"
		}
		if action == "create" {
			var count int
			if e = tx.QueryRow(ctx, "SELECT count(*) FROM policies p WHERE NOT EXISTS(SELECT 1 FROM built_in_policies b WHERE b.policy_id=p.id)").Scan(&count); e != nil {
				return e
			}
			if count >= 50 {
				return apiError{409, "at most 50 custom policies are supported"}
			}
			if e = tx.QueryRow(ctx, "INSERT INTO policies(spec,revision) VALUES($1,$2) RETURNING id", raw, item.Revision).Scan(&id); e != nil {
				return e
			}
			if item.BuiltIn != "" {
				if _, e = tx.Exec(ctx, "INSERT INTO built_in_policies(key,policy_id) VALUES($1,$2) ON CONFLICT(key) DO NOTHING", item.BuiltIn, id); e != nil {
					return e
				}
			}
		} else {
			var revision int64
			if e = tx.QueryRow(ctx, "SELECT revision FROM policies WHERE id=$1 FOR UPDATE", id).Scan(&revision); e != nil {
				return e
			}
			next := item.Revision
			if revision > next {
				next = revision
			}
			if _, e = tx.Exec(ctx, "UPDATE policies SET spec=$2,revision=$3 WHERE id=$1", id, raw, next); e != nil {
				return e
			}
		}
		report.record("policies", action, spec.Name, "")
		// Assignments follow savePolicy's semantics: stacked scopes compose
		// at compile time, so a default assignment joins the site's default
		// scope instead of displacing the previous default, and same-scope
		// priorities no longer conflict (order is priority then policy id).
		// The final checkPolicyAssignments enforces the composition caps.
		if _, e = tx.Exec(ctx, "DELETE FROM policy_assignments WHERE policy_id=$1", id); e != nil {
			return e
		}
		for _, assignment := range item.Assignments {
			site, ok := sites[assignment.Site]
			if !ok {
				return invalid("policy assignment references application '" + assignment.Site + "' that the bundle does not contain")
			}
			if _, e = tx.Exec(ctx, "INSERT INTO policy_assignments(policy_id,site_id,source_cidrs,priority) VALUES($1,$2,$3,$4)", id, site, assignment.SourceCIDRs, assignment.Priority); e != nil {
				return e
			}
		}
		// Revision history: remap each stored revision; revisions whose
		// references no longer resolve are skipped with a warning so a
		// restore never ships a rollback target that cannot load.
		for _, revision := range item.Revisions {
			historyRaw, ok, e := remapPolicySpec(revision.Spec, rules, objects, groups)
			if e != nil {
				return e
			}
			if !ok {
				report.warn("policy '" + spec.Name + "': revision " + strconv.FormatInt(revision.Revision, 10) + " references removed configuration and was not imported")
				continue
			}
			if _, e = tx.Exec(ctx, "INSERT INTO policy_revisions(policy_id,revision,spec,actor,at) VALUES($1,$2,$3,$4,$5) ON CONFLICT(policy_id,revision) DO UPDATE SET spec=excluded.spec,actor=excluded.actor,at=excluded.at", id, revision.Revision, historyRaw, revision.Actor, revision.At); e != nil {
				return e
			}
		}
	}
	return nil
}

func importRuleFeeds(ctx context.Context, tx pgx.Tx, bundle *configBundle, report *importReport, sites map[string]int64) error { //nolint:cyclop // legacy code moved as-is from main by this split; tracked in #292
	for _, item := range bundle.RuleFeeds {
		name := strings.TrimSpace(item.Name)
		if len(name) < 1 || len(name) > 120 {
			return invalid("provide a feed name of 1–120 bytes")
		}
		if _, e := feedURL(item.URL); e != nil {
			return e
		}
		var site int64
		if item.Site != "" {
			id, ok := sites[item.Site]
			if !ok {
				return invalid("rule feed references application '" + item.Site + "' that the bundle does not contain")
			}
			site = id
		}
		var total int
		if e := tx.QueryRow(ctx, "SELECT count(*) FROM rule_feeds").Scan(&total); e != nil {
			return e
		}
		if total >= 20 {
			return apiError{409, "at most 20 rule feeds are supported"}
		}
		var id int64
		e := tx.QueryRow(ctx, "SELECT id FROM rule_feeds WHERE url=$1 AND coalesce(site_id,0)=$2", item.URL, site).Scan(&id)
		switch {
		case e == nil:
			report.record("rule_feeds", "skip", name, "catalogue content re-syncs from the source URL")
		case errors.Is(e, pgx.ErrNoRows):
			if site == 0 {
				var exists bool
				if e = tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM rule_feeds WHERE site_id IS NULL AND url=$1)", item.URL).Scan(&exists); e != nil {
					return e
				}
				if exists {
					return apiError{409, "this workspace source is already configured"}
				}
			}
			if e = tx.QueryRow(ctx, "INSERT INTO rule_feeds(name,url,site_id) VALUES($1,$2,nullif($3::bigint,0)) RETURNING id", name, item.URL, site).Scan(&id); e != nil {
				return e
			}
			if site == 0 && item.URL == communityFeedURL {
				if _, e = tx.Exec(ctx, "INSERT INTO built_in_rule_feeds(key,feed_id) VALUES('aegis-community',$1) ON CONFLICT(key) DO UPDATE SET feed_id=excluded.feed_id WHERE built_in_rule_feeds.feed_id IS NULL", id); e != nil {
					return e
				}
			}
			report.record("rule_feeds", "create", name, "catalogue content syncs from the source URL on schedule")
		default:
			return e
		}
		// A bundle carrying a built-in feed key links it when the target has
		// not already claimed that key with another feed.
		if item.BuiltIn != "" && item.BuiltIn != "aegis-community" {
			if _, e = tx.Exec(ctx, "INSERT INTO built_in_rule_feeds(key,feed_id) VALUES($1,$2) ON CONFLICT(key) DO UPDATE SET feed_id=excluded.feed_id WHERE built_in_rule_feeds.feed_id IS NULL", item.BuiltIn, id); e != nil {
				return e
			}
		}
	}
	return nil
}

func importAlertRules(ctx context.Context, tx pgx.Tx, bundle *configBundle, report *importReport, sites map[string]int64) error { //nolint:cyclop // legacy code moved as-is from main by this split; tracked in #292
	// Dashboard alert writes serialize on the same advisory lock the
	// alertChange path takes; an import must not interleave with a
	// concurrent dashboard save (cap races, last-writer-wins overwrites).
	if _, e := tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1)", int64(0x4145474953414c52)); e != nil {
		return e
	}
	for _, item := range bundle.AlertRules {
		rule := alertRule{
			Name: item.Name, Enabled: item.Enabled, Kind: item.Kind,
			Threshold: item.Threshold, WindowMinutes: item.WindowMinutes, CooldownMinutes: item.CooldownMinutes,
		}
		if item.Site != "" {
			site, ok := sites[item.Site]
			if !ok {
				return invalid("alert rule references application '" + item.Site + "' that the bundle does not contain")
			}
			rule.SiteID = site
		}
		channelIDs := []int64{}
		for _, channel := range item.Channels {
			var id int64
			e := tx.QueryRow(ctx, "SELECT id FROM notification_channels WHERE name=$1", channel).Scan(&id)
			if errors.Is(e, pgx.ErrNoRows) {
				report.warn("alert rule '" + item.Name + "': destination '" + channel + "' has no matching channel here (channel payloads are never exported); re-link it after creating the channel")
				continue
			}
			if e != nil {
				return e
			}
			channelIDs = append(channelIDs, id)
		}
		rule.ChannelIDs = channelIDs
		if e := normalizeAlertRule(&rule); e != nil {
			return e
		}
		raw, _ := json.Marshal(rule) //nolint:errcheck,errchkjson // legacy code moved as-is from main by this split; tracked in #292
		var id int64
		e := tx.QueryRow(ctx, "SELECT id FROM alert_rules WHERE spec->>'name'=$1 AND coalesce((spec->>'site_id')::bigint,0)=coalesce($2::bigint,0)", item.Name, rule.SiteID).Scan(&id)
		switch {
		case e == nil:
			if _, e = tx.Exec(ctx, "UPDATE alert_rules SET spec=$2,channel_ids=$3,revision=revision+1,created_at=now(),last_emitted=NULL,next_eval=now() WHERE id=$1", id, raw, channelIDs); e != nil {
				return e
			}
			report.record("alert_rules", "update", item.Name, "")
		case errors.Is(e, pgx.ErrNoRows):
			var count int
			if e = tx.QueryRow(ctx, "SELECT count(*) FROM alert_rules").Scan(&count); e != nil {
				return e
			}
			if count >= 64 {
				return invalid("alert rule limit reached (64)")
			}
			if e = tx.QueryRow(ctx, "INSERT INTO alert_rules(spec,channel_ids) VALUES($1,$2) RETURNING id", raw, channelIDs).Scan(&id); e != nil {
				return e
			}
			report.record("alert_rules", "create", item.Name, "")
		default:
			return e
		}
	}
	return nil
}

func importSettings(ctx context.Context, tx pgx.Tx, bundle *configBundle, report *importReport) error { //nolint:cyclop,funlen // legacy code moved as-is from main by this split; tracked in #292
	settings := bundle.Settings
	if settings == nil {
		return nil
	}
	if settings.LogRetentionHours != nil {
		retention := *settings.LogRetentionHours
		auditHours := 0
		if settings.AuditRetentionHours != nil {
			auditHours = *settings.AuditRetentionHours
		}
		if retention < 1 || retention > 8760 {
			return invalid("retention_hours must be 1–8760")
		}
		if auditHours < 0 || auditHours > 8760 {
			return invalid("audit_retention_hours must be 0–8760")
		}
		if auditHours == 0 {
			if e := tx.QueryRow(ctx, "SELECT audit_retention_hours FROM log_settings WHERE id FOR SHARE").Scan(&auditHours); e != nil {
				return e
			}
		}
		// The audit window is a forensic floor and may never fall below the
		// traffic-log window — the same rule PUT /api/log-settings enforces.
		if auditHours < retention {
			return invalid("audit_retention_hours must be at least the traffic-log retention window")
		}
		if _, e := tx.Exec(ctx, "UPDATE log_settings SET retention_hours=$1,audit_retention_hours=$2,revision=revision+1 WHERE id", retention, auditHours); e != nil {
			return e
		}
		report.record("settings", "update", "log_settings", "")
	}
	if present(settings.RateState) {
		var rate rateStateSettings
		if e := json.Unmarshal(settings.RateState, &rate); e != nil {
			return invalid("rate-state settings are not valid")
		}
		normalized, e := normalizeRateState(rate)
		if e != nil {
			return e
		}
		raw, _ := json.Marshal(normalized) //nolint:errcheck,errchkjson // legacy code moved as-is from main by this split; tracked in #292
		// Credentials are sealed under this deployment's key and never
		// exported: only the settings shape is restored.
		if _, e = tx.Exec(ctx, "UPDATE rate_state SET settings=$1,revision=revision+1 WHERE id", raw); e != nil {
			return e
		}
		report.record("settings", "update", "rate_state", "backend settings only; credentials stay on this deployment")
	}
	if settings.AIProvider != nil {
		provider := settings.AIProvider
		if provider.BaseURL != "" && !strings.HasPrefix(provider.BaseURL, "https://") && !strings.HasPrefix(provider.BaseURL, "http://") {
			return invalid("AI provider base URL must be http(s)")
		}
		if len(provider.Model) < 1 || len(provider.Model) > 200 {
			return invalid("AI provider model must be 1–200 bytes")
		}
		models, _ := json.Marshal(provider.Models) //nolint:errcheck,errchkjson // legacy code moved as-is from main by this split; tracked in #292
		// Mirror saveAIProvider's upsert: a fresh deployment has no seeded
		// ai_provider row, and a bare UPDATE would silently affect 0 rows while
		// the report claims success. The key never travels in the bundle; the
		// restored row is Configured without an API key until re-entered.
		if _, e := tx.Exec(ctx, "INSERT INTO ai_provider(id,base_url,key_cipher,key_id,model,models,checked_at,revision) VALUES(true,$1,NULL,'',$2,$3,NULL,1) ON CONFLICT(id) DO UPDATE SET base_url=excluded.base_url,model=excluded.model,models=excluded.models,revision=ai_provider.revision+1", provider.BaseURL, provider.Model, models); e != nil {
			return e
		}
		report.record("settings", "update", "ai_provider", "API key is never exported; re-enter it after restore")
	}
	if settings.AgentAccessEnabled != nil {
		if _, e := tx.Exec(ctx, "UPDATE agent_access SET enabled=$1 WHERE id", *settings.AgentAccessEnabled); e != nil {
			return e
		}
		report.record("settings", "update", "agent_access", "")
	}
	if settings.LocalPublicIP != "" {
		if _, e := netip.ParseAddr(settings.LocalPublicIP); e != nil {
			return invalid("local network public IP must be a valid address")
		}
		if _, e := tx.Exec(ctx, "UPDATE local_location SET public_ip=$1 WHERE id", settings.LocalPublicIP); e != nil {
			return e
		}
		report.record("settings", "update", "local_location", "")
	}
	for _, source := range settings.GeoSources {
		if source.Kind != "country" && source.Kind != "city" {
			return invalid("geo source kind must be country or city")
		}
		var updated int64
		tag, e := tx.Exec(ctx, "UPDATE geo_sources SET enabled=$2,auto_sync=$3 WHERE kind=$1", source.Kind, source.Enabled, source.AutoSync)
		if e != nil {
			return e
		}
		updated = tag.RowsAffected()
		if updated == 0 {
			if _, e := tx.Exec(ctx, "INSERT INTO geo_sources(kind,enabled,auto_sync,status,next_sync) VALUES($1,$2,$3,'queued',now())", source.Kind, source.Enabled, source.AutoSync); e != nil {
				return e
			}
		}
	}
	if len(settings.GeoSources) > 0 {
		report.record("settings", "update", "geo_sources", "")
	}
	return nil
}
