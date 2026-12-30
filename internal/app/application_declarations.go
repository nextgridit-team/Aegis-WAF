package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"sort"
	"strings"

	"github.com/jackc/pgx/v5"
)

// Application field declarations (issue #301). A declaration describes one
// field of one application — "this application's /kb/articles content field
// holds rich text" — so it belongs to the application, not to the policy
// several applications share. Each declaration names a path prefix, a
// location (a form or multipart argument, a JSON body path, or a query
// argument), the field name and a content type (#230). The policy keeps one
// switch: whether declarations are honoured at all, plus an optional
// allowlist of content types, so a strict policy can honour fewer types.
// Declarations are applied when a request is scored, not built into the
// engine, so applications with different declarations share one policy and
// one engine (#236).

// declarationLocations are the request placements a declaration can name.
// A form declaration covers urlencoded and multipart body arguments; a query
// declaration covers URL arguments; a json declaration covers a JSON body
// path, whose argument name the engine reports with a json. prefix.
var declarationLocations = []string{"form", "json", "query"}

// declarationContentTypes are the content types a declaration or a policy
// allowlist can name. The first entry stays rich-text so the minimal
// declaration default never changes (#301). Each type maps to a fixed rule
// family set in declarationWaivesRule (#230); operators cannot edit it.
var declarationContentTypes = []string{"rich-text", "shell", "sql", "code", "markdown", "theme-css"}

// themeCSSContentType is the declaration content type of a theme custom CSS
// field. It waives no rule through the fixed mapping of the other content
// types: the stylesheet confirmation of prose confirmation reads its
// import_hosts instead (css_stylesheet.go), so the value still has to be a
// plain stylesheet.
const themeCSSContentType = "theme-css"

// declarationImportHostLimit bounds the import hosts one declaration lists.
const declarationImportHostLimit = 16

// declarationLimit bounds the declarations one application can carry.
const declarationLimit = 32

// fieldDeclaration is one declared field of one application.
type fieldDeclaration struct {
	PathPrefix  string `json:"path_prefix"`
	Location    string `json:"location"`
	FieldName   string `json:"field_name"`
	ContentType string `json:"content_type"`
	// ImportHosts are the hosts a theme-css declaration allows the field's
	// remote @import targets to name; every other content type refuses them.
	ImportHosts []string `json:"import_hosts,omitempty"`
}

// applicationDeclarations is the stored per-application declaration set.
type applicationDeclarations struct {
	SiteID       int64              `json:"site_id"`
	Revision     int64              `json:"revision"`
	Declarations []fieldDeclaration `json:"declarations"`
}

// declarationLess orders declarations by every field, so identical sets sort
// identically and the engine key cannot depend on input order.
func declarationLess(a, b fieldDeclaration) bool {
	if a.PathPrefix != b.PathPrefix {
		return a.PathPrefix < b.PathPrefix
	}
	if a.Location != b.Location {
		return a.Location < b.Location
	}
	if a.FieldName != b.FieldName {
		return a.FieldName < b.FieldName
	}
	if a.ContentType != b.ContentType {
		return a.ContentType < b.ContentType
	}
	return strings.Join(a.ImportHosts, "\x00") < strings.Join(b.ImportHosts, "\x00")
}

// sameDeclaration reports whether two normalized declarations are equal; the
// host list is compared element-wise because it is a slice.
func sameDeclaration(a, b fieldDeclaration) bool {
	return a.PathPrefix == b.PathPrefix && a.Location == b.Location &&
		a.FieldName == b.FieldName && a.ContentType == b.ContentType &&
		slices.Equal(a.ImportHosts, b.ImportHosts)
}

// normalizeImportHosts validates and canonicalizes a theme-css declaration's
// import hosts: hostnames of letters, digits, dots and hyphens only, lower
// case, sorted and deduplicated. A percent escape, a port or an at-sign is
// refused instead of guessed.
func normalizeImportHosts(values []string) ([]string, error) {
	if len(values) > declarationImportHostLimit {
		return nil, refused("at most 16 import hosts per declaration", refusalProblem{Code: codeTooMany, Field: "import_hosts", Received: len(values), Limit: maxLimit(declarationImportHostLimit, "hosts"), Hint: "list at most 16 import hosts per declaration"})
	}
	out := make([]string, 0, len(values))
	for _, value := range values {
		host := asciiLower(value)
		if !declarationHostBytes(host) {
			return nil, refused("import hosts must be 1-253 bytes of letters, digits, dots and hyphens", refusalProblem{Code: codeInvalidValue, Field: "import_hosts", Received: value, Hint: "use a host of 1-253 letters, digits, dots and hyphens"})
		}
		if !slices.Contains(out, host) {
			out = append(out, host)
		}
	}
	sort.Strings(out)
	if len(out) == 0 {
		return nil, nil
	}
	return out, nil
}

// declarationHostBytes reports whether a byte run is a host name a
// declaration can list: 1-253 bytes of lower-case letters, digits, dots and
// hyphens, so a URL parser cannot read it two ways.
func declarationHostBytes(host string) bool {
	if len(host) == 0 || len(host) > 253 {
		return false
	}
	for i := 0; i < len(host); i++ {
		if !cssHostByte(host[i]) {
			return false
		}
	}
	return true
}

// normalizeFieldDeclaration validates and canonicalizes one declaration.
// The field name follows the same spelling as scoped exclusions, so a JSON
// path is written without the json. prefix the engine reports, and form,
// query and JSON names share one grammar.
func normalizeFieldDeclaration(v fieldDeclaration) (fieldDeclaration, error) {
	if v.PathPrefix == "" || len(v.PathPrefix) > 1024 || !strings.HasPrefix(v.PathPrefix, "/") {
		return v, refused("field declarations require a path prefix starting with / that fits 1024 bytes", refusalProblem{Code: codeInvalidValue, Field: "declarations.path_prefix", Received: v.PathPrefix, Limit: maxLimit(1024, "bytes"), Hint: "start path_prefix with / and fit 1024 bytes"})
	}
	if v.Location == "" {
		v.Location = "form"
	}
	if !slices.Contains(declarationLocations, v.Location) {
		return v, refused("field declaration location must be form, json or query", refusalProblem{Code: codeInvalidValue, Field: "declarations.location", Received: v.Location, Allowed: declarationLocations, Hint: "set location to form, json or query"})
	}
	if v.ContentType == "" {
		v.ContentType = declarationContentTypes[0]
	}
	if !slices.Contains(declarationContentTypes, v.ContentType) {
		return v, refused("field declaration content_type must be rich-text, shell, sql, code, markdown or theme-css", refusalProblem{Code: codeInvalidValue, Field: "declarations.content_type", Received: v.ContentType, Allowed: declarationContentTypes, Hint: "set content_type to one of the documented types"})
	}
	if len(v.ImportHosts) > 0 && v.ContentType != themeCSSContentType {
		return v, refused("import hosts require the theme-css content type", refusalProblem{Code: codeInvalidValue, Field: "declarations.import_hosts", Hint: "remove import_hosts or set content_type to theme-css"})
	}
	if v.ContentType == themeCSSContentType {
		hosts, e := normalizeImportHosts(v.ImportHosts)
		if e != nil {
			return v, e
		}
		v.ImportHosts = hosts
	}
	if !exceptionParameter.MatchString(v.FieldName) {
		return v, refused("field names must contain 1-64 letters, digits, dots, underscores or hyphens", refusalProblem{Code: codeInvalidValue, Field: "declarations.field_name", Received: v.FieldName, Hint: "use a field name of 1-64 letters, digits, dots, underscores or hyphens"})
	}
	return v, nil
}

// normalizeFieldDeclarations validates and canonicalizes an application's
// declaration set: entries are sorted and deduplicated, so two applications
// declaring the same fields hold identical rows.
func normalizeFieldDeclarations(values []fieldDeclaration) ([]fieldDeclaration, error) {
	if len(values) > declarationLimit {
		return nil, refused("at most 32 field declarations per application", refusalProblem{Code: codeTooMany, Field: "declarations", Received: len(values), Limit: maxLimit(declarationLimit, "declarations"), Hint: "keep at most 32 field declarations per application"})
	}
	out := make([]fieldDeclaration, 0, len(values))
	for _, value := range values {
		normalized, e := normalizeFieldDeclaration(value)
		if e != nil {
			return nil, e
		}
		out = append(out, normalized)
	}
	sort.Slice(out, func(i, j int) bool { return declarationLess(out[i], out[j]) })
	deduped := make([]fieldDeclaration, 0, len(out))
	for n, v := range out {
		if n > 0 && sameDeclaration(v, out[n-1]) {
			continue
		}
		deduped = append(deduped, v)
	}
	if len(deduped) == 0 {
		return nil, nil
	}
	return deduped, nil
}

// normalizeDeclarationSwitch defaults the policy's declarations switch to on.
func normalizeDeclarationSwitch(value string) (string, error) {
	switch value {
	case "":
		return "on", nil
	case "on", "off":
		return value, nil
	}
	return value, refused("declarations must be on or off", refusalProblem{Code: codeInvalidValue, Field: "spec.managed_signatures.declarations", Received: value, Allowed: []string{"on", "off"}, Hint: "set declarations to on or off"})
}

// normalizeDeclarationContentTypes validates a policy's declaration
// content-type allowlist: a known type, deduplicated and sorted; empty means
// every type is honoured.
func normalizeDeclarationContentTypes(values []string) ([]string, error) {
	out := make([]string, 0, len(values))
	for _, value := range values {
		if !slices.Contains(declarationContentTypes, value) {
			return nil, refused("declaration content types must be rich-text, shell, sql, code, markdown or theme-css", refusalProblem{Code: codeInvalidValue, Field: "spec.managed_signatures.declaration_content_types", Received: value, Allowed: declarationContentTypes, Hint: "list only documented declaration content types"})
		}
		if !slices.Contains(out, value) {
			out = append(out, value)
		}
	}
	sort.Strings(out)
	if len(out) == 0 {
		return nil, nil
	}
	return out, nil
}

// readApplicationDeclarations loads one application's declarations. An
// application with no row keeps an empty set, like application access.
func readApplicationDeclarations(ctx context.Context, q rowQuerier, id int64) (applicationDeclarations, error) {
	out := applicationDeclarations{SiteID: id, Declarations: []fieldDeclaration{}}
	var raw []byte
	e := q.QueryRow(ctx, "SELECT a.declarations,coalesce(a.revision,0) FROM sites s LEFT JOIN application_declarations a ON a.site_id=s.id WHERE s.id=$1", id).Scan(&raw, &out.Revision)
	if errors.Is(e, pgx.ErrNoRows) {
		return out, refusedAt(404, "application not found", refusalProblem{Code: codeNotFound, Field: "id", Received: id, Hint: "list applications to find a current application id"})
	}
	if e != nil {
		return out, e
	}
	if len(raw) > 0 {
		if e = json.Unmarshal(raw, &out.Declarations); e != nil {
			return out, e
		}
		if out.Declarations, e = normalizeFieldDeclarations(out.Declarations); e != nil {
			return out, e
		}
	}
	return out, nil
}

// saveApplicationDeclarations replaces one application's declaration set.
// The revision guards concurrent edits, the change bumps it, and every save
// is audited, exactly like the application's other per-application settings.
func (a *App) saveApplicationDeclarations(w http.ResponseWriter, r *http.Request, actor identity) error {
	id, e := resourceID(r)
	if e != nil {
		return e
	}
	var input struct {
		Declarations []fieldDeclaration `json:"declarations"`
		Revision     int64              `json:"revision"`
	}
	if e = decode(w, r, &input); e != nil {
		return e
	}
	declarations, e := normalizeFieldDeclarations(input.Declarations)
	if e != nil {
		return e
	}
	ctx := r.Context()
	e = a.change(ctx, func(tx pgx.Tx) error {
		old, err := readApplicationDeclarations(ctx, tx, id)
		if err != nil {
			return err
		}
		if old.Revision != input.Revision {
			return refusedAt(409, "field declarations changed; reload before saving", refusalProblem{Code: codeConflict, Field: "revision", Received: input.Revision, Hint: fmt.Sprintf("field declarations are at revision %d; reload them and retry with that revision", old.Revision)})
		}
		raw, err := json.Marshal(declarations)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "INSERT INTO application_declarations(site_id,declarations) VALUES($1,$2) ON CONFLICT(site_id) DO UPDATE SET declarations=excluded.declarations,revision=application_declarations.revision+1", id, raw); err != nil {
			return err
		}
		return audit(ctx, tx, actor.Username, "application_declarations.saved", itoa(id))
	})
	if e != nil {
		return e
	}
	respond(w, 200, map[string]bool{"saved": true})
	return nil
}

// applicationDeclarationsAPI serves the per-application declaration routes.
func applicationDeclarationsAPI(a *App, m *http.ServeMux) {
	m.HandleFunc("GET /api/application-declarations", a.wrap(true, func(w http.ResponseWriter, r *http.Request, _ identity) error {
		return a.list(w, r, "SELECT s.id AS site_id,s.name,coalesce(a.revision,0) AS revision,coalesce(a.declarations,'[]'::jsonb) AS declarations FROM sites s LEFT JOIN application_declarations a ON a.site_id=s.id ORDER BY s.id")
	}))
	m.HandleFunc("GET /api/application-declarations/{id}", a.wrap(true, func(w http.ResponseWriter, r *http.Request, _ identity) error {
		id, e := resourceID(r)
		if e != nil {
			return e
		}
		declarations, e := readApplicationDeclarations(r.Context(), a.db, id)
		if e != nil {
			return e
		}
		respond(w, 200, declarations)
		return nil
	}))
	m.HandleFunc("PUT /api/application-declarations/{id}", a.wrap(true, a.saveApplicationDeclarations))
}

func init() { registerRoutes(applicationDeclarationsAPI) }

// loadApplicationDeclarations loads every application's declarations into
// the snapshot, normalized, so the request path reads them without touching
// the database.
func loadApplicationDeclarations(ctx context.Context, tx pgx.Tx, s *snapshot) error {
	s.siteDeclarations = map[int64][]fieldDeclaration{}
	rows, e := tx.Query(ctx, "SELECT site_id,declarations FROM application_declarations")
	if e != nil {
		return e
	}
	defer rows.Close()
	for rows.Next() {
		var site int64
		var raw []byte
		if e = rows.Scan(&site, &raw); e != nil {
			return e
		}
		var declarations []fieldDeclaration
		if e = json.Unmarshal(raw, &declarations); e != nil {
			return e
		}
		if s.siteDeclarations[site], e = normalizeFieldDeclarations(declarations); e != nil {
			return e
		}
	}
	return rows.Err()
}

// rejectPolicyRichTextFieldKeys refuses a policy save that still carries
// rich_text_fields, naming the route the declarations moved to (#301).
// A body that does not parse is not this check's concern: the policy spec
// validation owns that error.
func rejectPolicyRichTextFieldKeys(body []byte) error {
	var probe struct {
		Spec struct {
			ManagedSignatures map[string]json.RawMessage `json:"managed_signatures"`
		} `json:"spec"`
	}
	if json.Unmarshal(body, &probe) == nil {
		if _, ok := probe.Spec.ManagedSignatures["rich_text_fields"]; ok {
			return refused("field declarations moved to the application; save them with PUT /api/application-declarations/{id} instead", refusalProblem{Code: codeInvalidValue, Field: "declarations", Hint: "save the declaration set through PUT /api/application-declarations/{site_id}"})
		}
	}
	return nil
}

// effectiveDeclarationWaivers computes the field waiver set for one request:
// the policy must honour declarations, each declaration's content type must
// clear the policy's allowlist, and its path prefix must match before its
// field contributes. Computed per request, never compiled into the engine, so
// applications with different declarations share one engine. Unknown content
// types and unknown locations contribute nothing (fail closed).
func effectiveDeclarationWaivers(options managedSignatureOptions, declarations []fieldDeclaration, path string) declarationWaivers {
	var waivers declarationWaivers
	if options.Declarations == "off" {
		return waivers
	}
	match := matchPath(path)
	ordered := slices.Clone(declarations)
	sort.Slice(ordered, func(i, j int) bool { return declarationLess(ordered[i], ordered[j]) })
	for _, declaration := range ordered {
		if !declarationHonoured(options, declaration.ContentType) {
			continue
		}
		if !strings.HasPrefix(match, matchPath(declaration.PathPrefix)) {
			continue
		}
		waivers.add(declaration)
	}
	return waivers
}

// declarationHonoured reports whether the policy's switches let one content
// type's declarations contribute: declarations must not be off, the type must
// be known, and a non-empty allowlist must include it.
func declarationHonoured(options managedSignatureOptions, contentType string) bool {
	if options.Declarations == "off" || !slices.Contains(declarationContentTypes, contentType) {
		return false
	}
	return len(options.DeclarationContentTypes) == 0 || slices.Contains(options.DeclarationContentTypes, contentType)
}

// field declaration options (#405: moved from normalizeManagedSignatures;
// the body is unchanged, the option struct is now taken by pointer).
func normalizeDeclarationOptions(o *managedSignatureOptions) error {
	v, e := normalizeDeclarationSwitch(o.Declarations)
	if e != nil {
		return e
	}
	o.Declarations = v
	types, e := normalizeDeclarationContentTypes(o.DeclarationContentTypes)
	if e != nil {
		return e
	}
	o.DeclarationContentTypes = types
	return nil
}

func init() { registerOptionNormaliser(normalizeDeclarationOptions) }

func init() {
	registerSnapshotSection(170, "application declarations", appSnapshotSection(loadApplicationDeclarations))
}
