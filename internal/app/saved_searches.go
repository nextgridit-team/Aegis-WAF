package app

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// Saved investigation searches: named filter sets over the access-log listing
// filters. A saved search stores exactly the keys the listing route's parser
// knows (minus pagination), validated by that same parser — never a forked
// filter vocabulary — so applying one is indistinguishable from entering the
// filters by hand. Searches are private to the owner that saved them: an
// administrator's set never leaks to another administrator, and an agent key's
// set is its own. Applying resolves the stored set into a query string; it
// never returns traffic rows, so a read-only key can apply without holding the
// evidence scope the listing itself requires.

// savedSearchView is the wire shape of one saved search.
type savedSearchView struct {
	ID      int64             `json:"id"`
	Name    string            `json:"name"`
	Filters map[string]string `json:"filters"`
}

const (
	savedSearchNameMax  = 120
	savedSearchCountMax = 50
)

// savedSearchFilterKeys is the listing filter vocabulary minus limit and
// cursor: a saved search stores filters, not paging position.
var savedSearchFilterKeys = map[string]bool{
	"from": true, "to": true, "site_id": true, "client_ip": true, "blocked": true,
	"status": true, "rule_id": true, "request_id": true, "host": true,
	"policy_id": true, "path_class": true,
}

// savedSearchOwner namespaces saved searches so administrators and agent keys
// can never collide or read each other's sets. Administrators own
// "admin:<username>" (the prefix cannot appear in an agent owner), agent
// invocations own their existing "agent-key:<id>" audit identity.
func savedSearchOwner(i identity) string {
	if i.ID != 0 {
		return "admin:" + i.Username
	}
	return i.Username
}

// validateSavedSearchName trims and bounds a saved-search name. NUL is
// rejected here rather than left for PostgreSQL: text and jsonb columns
// cannot store it, so letting it through would surface as a database
// failure instead of a named client error.
func validateSavedSearchName(name string) (string, error) {
	name = strings.TrimSpace(name)
	if containsNUL(name) {
		return "", invalid("saved search names must not contain NUL bytes")
	}
	if name == "" || len(name) > savedSearchNameMax {
		return "", invalid(fmt.Sprintf("saved search name must be 1–%d bytes", savedSearchNameMax))
	}
	return name, nil
}

// validateSavedSearchFilters checks a filter object against the listing
// route's own parser: unknown keys are rejected by name (limit and cursor are
// pagination, not filters), values must be strings, booleans or whole numbers,
// and every value must survive the same strict parseAccessLogQuery the manual
// path applies. The returned map holds the canonical string values exactly as
// entering the filters manually would send them.
func validateSavedSearchFilters(raw json.RawMessage) (map[string]string, error) {
	if len(raw) == 0 {
		return nil, invalid("provide a filters object")
	}
	var filters map[string]any
	if e := json.Unmarshal(raw, &filters); e != nil {
		return nil, invalid("filters must be an object of filter keys and values")
	}
	values := url.Values{}
	for key, value := range filters {
		if !savedSearchFilterKeys[key] {
			return nil, invalid("unknown filter " + key)
		}
		switch typed := value.(type) {
		case string:
			if strings.TrimSpace(typed) == "" {
				continue // an empty filter means "not filtered", as in the form
			}
			if containsNUL(typed) {
				return nil, invalid("filter " + key + " must not contain NUL bytes")
			}
			values.Set(key, typed)
		case bool:
			values.Set(key, strconv.FormatBool(typed))
		case float64:
			if typed != math.Trunc(typed) || typed > 1e15 {
				return nil, invalid("filter " + key + " must be a whole number")
			}
			values.Set(key, strconv.FormatInt(int64(typed), 10))
		default:
			return nil, invalid("filter " + key + " must be a string, number or boolean")
		}
	}
	// Re-validate the whole set through the listing parser so a saved search
	// can never store a value the manual path would reject.
	if _, e := parseAccessLogQuery(newInternalAccessRequest(values)); e != nil {
		return nil, e
	}
	out := make(map[string]string, len(values))
	for key := range values {
		out[key] = values.Get(key)
	}
	return out, nil
}

// newInternalAccessRequest builds the request parseAccessLogQuery expects
// from a filter set, for save-time and apply-time validation.
func newInternalAccessRequest(values url.Values) *http.Request {
	return &http.Request{Method: http.MethodGet, URL: &url.URL{Path: "/api/access-logs", RawQuery: values.Encode()}}
}

func savedSearchAPI(a *App, m *http.ServeMux) {
	m.HandleFunc("GET /api/saved-searches", a.wrap(true, a.listSavedSearches))
	m.HandleFunc("POST /api/saved-searches", a.wrap(true, a.saveSavedSearch))
	m.HandleFunc("GET /api/saved-searches/{id}/apply", a.wrap(true, a.applySavedSearch))
	m.HandleFunc("PUT /api/saved-searches/{id}", a.wrap(true, a.renameSavedSearch))
	m.HandleFunc("DELETE /api/saved-searches/{id}", a.wrap(true, a.deleteSavedSearch))
}

func init() { registerRoutes(savedSearchAPI) }

func (a *App) listSavedSearches(w http.ResponseWriter, r *http.Request, i identity) error {
	var data []byte
	if e := a.db.QueryRow(r.Context(), "SELECT coalesce(jsonb_agg(x),'[]'::jsonb) FROM (SELECT id,name,filters,created_at,updated_at FROM saved_searches WHERE owner=$1 ORDER BY name,id) x", savedSearchOwner(i)).Scan(&data); e != nil {
		return e
	}
	respond(w, 200, json.RawMessage(data))
	return nil
}

func (a *App) saveSavedSearch(w http.ResponseWriter, r *http.Request, i identity) error {
	var input struct {
		Name    string          `json:"name"`
		Filters json.RawMessage `json:"filters"`
	}
	if e := decode(w, r, &input); e != nil {
		return e
	}
	name, e := validateSavedSearchName(input.Name)
	if e != nil {
		return e
	}
	filters, e := validateSavedSearchFilters(input.Filters)
	if e != nil {
		return e
	}
	owner := savedSearchOwner(i)
	tx, e := a.db.Begin(r.Context())
	if e != nil {
		return e
	}
	defer rollbackTx(r.Context(), tx, "saved search save")
	// Serialize an owner's saves for the transaction's lifetime: the count
	// cap and the duplicate check are check-then-insert, so without the
	// lock one owner racing itself could exceed the cap or slip a
	// case-variant duplicate between the check and the insert.
	if _, e = tx.Exec(r.Context(), "SELECT pg_advisory_xact_lock(700042, hashtext($1))", owner); e != nil {
		return e
	}
	var count int
	if e = tx.QueryRow(r.Context(), "SELECT count(*) FROM saved_searches WHERE owner=$1", owner).Scan(&count); e != nil {
		return e
	}
	if count >= savedSearchCountMax {
		return invalid(fmt.Sprintf("saved search limit reached (%d)", savedSearchCountMax))
	}
	var duplicate bool
	if e = tx.QueryRow(r.Context(), "SELECT EXISTS(SELECT 1 FROM saved_searches WHERE owner=$1 AND lower(name)=lower($2))", owner, name).Scan(&duplicate); e != nil {
		return e
	}
	if duplicate {
		return apiError{409, "a saved search with this name already exists"}
	}
	var id int64
	if e = tx.QueryRow(r.Context(), "INSERT INTO saved_searches(owner,name,filters) VALUES($1,$2,$3) RETURNING id", owner, name, filters).Scan(&id); e != nil {
		// The unique index on (owner, lower(name)) is the backstop for
		// writers that bypass the advisory lock.
		var pgErr *pgconn.PgError
		if errors.As(e, &pgErr) && pgErr.Code == "23505" {
			return apiError{409, "a saved search with this name already exists"}
		}
		return e
	}
	if e = audit(r.Context(), tx, i.Username, "saved_search.created", strconv.FormatInt(id, 10)); e != nil {
		return e
	}
	if e = tx.Commit(r.Context()); e != nil {
		return e
	}
	respond(w, 201, savedSearchView{ID: id, Name: name, Filters: filters})
	return nil
}

// applySavedSearch resolves a stored filter set into the exact query string
// the manual path would send. It returns no traffic rows: a caller with the
// evidence scope runs the listing (or export) with the returned query, which
// is validated again by the listing route itself.
func (a *App) applySavedSearch(w http.ResponseWriter, r *http.Request, i identity) error {
	query, e := strictQueryValues(r)
	if e != nil {
		return e
	}
	if len(query) != 0 {
		return invalid("apply accepts no query parameters; append pagination to the access-log listing with the returned query")
	}
	id, e := resourceID(r)
	if e != nil {
		return e
	}
	var name string
	var filters map[string]string
	if e = a.db.QueryRow(r.Context(), "SELECT name,filters FROM saved_searches WHERE id=$1 AND owner=$2", id, savedSearchOwner(i)).Scan(&name, &filters); e != nil {
		if errors.Is(e, pgx.ErrNoRows) {
			return apiError{404, "saved search not found"}
		}
		return e
	}
	values := url.Values{}
	for key, value := range filters {
		// Storage cannot hold NUL (Postgres rejects it in text and jsonb)
		// and the save path rejects it, but the listing parser accepts it,
		// so re-check: this loop must never emit a value the listing
		// route would turn into a database error, whatever path wrote the
		// row.
		if containsNUL(value) {
			return invalid("filter " + key + " must not contain NUL bytes")
		}
		values.Set(key, value)
	}
	// Stored rows are re-validated through the listing parser so an edited or
	// aged filter set fails loudly instead of silently widening the view.
	if _, e = parseAccessLogQuery(newInternalAccessRequest(values)); e != nil {
		return e
	}
	respond(w, 200, struct {
		savedSearchView
		Query string `json:"query"`
	}{savedSearchView{ID: id, Name: name, Filters: filters}, values.Encode()})
	return nil
}

func (a *App) renameSavedSearch(w http.ResponseWriter, r *http.Request, i identity) error {
	id, e := resourceID(r)
	if e != nil {
		return e
	}
	var input struct {
		Name string `json:"name"`
	}
	if e = decode(w, r, &input); e != nil {
		return e
	}
	name, e := validateSavedSearchName(input.Name)
	if e != nil {
		return e
	}
	owner := savedSearchOwner(i)
	tx, e := a.db.Begin(r.Context())
	if e != nil {
		return e
	}
	defer rollbackTx(r.Context(), tx, "saved search rename")
	// Same lock as saveSavedSearch: the duplicate check is check-then-update.
	if _, e = tx.Exec(r.Context(), "SELECT pg_advisory_xact_lock(700042, hashtext($1))", owner); e != nil {
		return e
	}
	var duplicate bool
	if e = tx.QueryRow(r.Context(), "SELECT EXISTS(SELECT 1 FROM saved_searches WHERE owner=$1 AND lower(name)=lower($2) AND id<>$3)", owner, name, id).Scan(&duplicate); e != nil {
		return e
	}
	if duplicate {
		return apiError{409, "a saved search with this name already exists"}
	}
	var filters map[string]string
	if e = tx.QueryRow(r.Context(), "UPDATE saved_searches SET name=$3,updated_at=now() WHERE id=$1 AND owner=$2 RETURNING filters", id, owner, name).Scan(&filters); e != nil {
		var pgErr *pgconn.PgError
		if errors.As(e, &pgErr) && pgErr.Code == "23505" {
			return apiError{409, "a saved search with this name already exists"}
		}
		if errors.Is(e, pgx.ErrNoRows) {
			return apiError{404, "saved search not found"}
		}
		return e
	}
	if e = audit(r.Context(), tx, i.Username, "saved_search.renamed", strconv.FormatInt(id, 10)); e != nil {
		return e
	}
	if e = tx.Commit(r.Context()); e != nil {
		return e
	}
	respond(w, 200, savedSearchView{ID: id, Name: name, Filters: filters})
	return nil
}

func (a *App) deleteSavedSearch(w http.ResponseWriter, r *http.Request, i identity) error {
	id, e := resourceID(r)
	if e != nil {
		return e
	}
	tx, e := a.db.Begin(r.Context())
	if e != nil {
		return e
	}
	defer rollbackTx(r.Context(), tx, "saved search delete")
	tag, e := tx.Exec(r.Context(), "DELETE FROM saved_searches WHERE id=$1 AND owner=$2", id, savedSearchOwner(i))
	if e != nil {
		return e
	}
	if tag.RowsAffected() == 0 {
		return apiError{404, "saved search not found"}
	}
	if e = audit(r.Context(), tx, i.Username, "saved_search.deleted", strconv.FormatInt(id, 10)); e != nil {
		return e
	}
	if e = tx.Commit(r.Context()); e != nil {
		return e
	}
	respond(w, 200, map[string]bool{"deleted": true})
	return nil
}
