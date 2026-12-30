package app

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"

	"github.com/jackc/pgx/v5"
)

// Bulk address import keeps the single-entry address validation and the
// existing inventory bounds: one call is limited to the 1,024-object
// inventory, and its numbered groups hold at most 128 members each within
// the 128-group inventory. The name bound leaves room for the largest group
// number suffix (" 128") inside the 120-byte group name limit.
const (
	addressImportMaxEntries = 1024
	addressImportGroupSize  = 128
	addressImportMaxGroups  = 128
	addressImportMaxObjects = 1024
	addressImportNameMax    = 116
)

// errAddressImportDryRun rolls back a dry-run transaction after the plan was
// built, so the handler can answer the plan without writing anything.
var errAddressImportDryRun = errors.New("address import dry run")

// addressImportInput is the POST /api/address-objects/import payload. name is
// the base name of the numbered groups; addresses are validated with the
// single-object rules; dry_run answers the plan without writing.
type addressImportInput struct {
	Name      string   `json:"name"`
	Addresses []string `json:"addresses"`
	DryRun    bool     `json:"dry_run"`
}

type addressImportObject struct {
	ID       int64
	Name     string
	Value    string
	Existing bool
}

type addressImportGroup struct {
	ID       int64
	Name     string
	Members  []string
	Existing bool
}

type addressImportPlan struct {
	dryRun     bool
	entries    int
	unique     int
	duplicates int
	objects    []addressImportObject
	groups     []addressImportGroup
}

type addressImportObjectView struct {
	ID       int64  `json:"id,omitempty"`
	Name     string `json:"name"`
	Value    string `json:"value"`
	Existing bool   `json:"existing"`
}

type addressImportGroupView struct {
	ID       int64    `json:"id,omitempty"`
	Name     string   `json:"name"`
	Members  []string `json:"members"`
	Existing bool     `json:"existing"`
}

type addressImportResult struct {
	DryRun         bool                      `json:"dry_run"`
	Entries        int                       `json:"entries"`
	Unique         int                       `json:"unique"`
	Duplicates     int                       `json:"duplicates"`
	ObjectsCreated int                       `json:"objects_created"`
	ObjectsReused  int                       `json:"objects_reused"`
	GroupsCreated  int                       `json:"groups_created"`
	GroupsReused   int                       `json:"groups_reused"`
	Objects        []addressImportObjectView `json:"objects"`
	Groups         []addressImportGroupView  `json:"groups"`
}

type addressImportCatalog struct {
	objectByValue   map[string]int64
	objectNamesByID map[int64]string
	objectNames     map[string]bool
	objectCount     int
	groupCount      int
}

type addressImportExistingGroup struct {
	ID        int64
	Name      string
	ObjectIDs []int64
}

func addressImportAPI(a *App, m *http.ServeMux) {
	m.HandleFunc("POST /api/address-objects/import", a.wrap(true, a.importAddressObjects))
}

func init() { registerRoutes(addressImportAPI) }

func (a *App) importAddressObjects(w http.ResponseWriter, r *http.Request, i identity) error {
	var input addressImportInput
	if e := decode(w, r, &input); e != nil {
		return e
	}
	input.Name = strings.TrimSpace(input.Name)
	values, problems := addressImportInputProblems(input)
	if len(problems) > 0 {
		return refused(addressImportRefusalMessage(len(input.Addresses), problems), problems...)
	}
	var result addressImportResult
	e := a.change(r.Context(), func(tx pgx.Tx) error { //nolint:contextcheck // a.change's transaction callback has no context parameter; it uses the request context directly
		plan, e := planAddressImport(r.Context(), tx, input, values)
		if e != nil {
			return e
		}
		if input.DryRun {
			result = plan.result()
			return errAddressImportDryRun
		}
		if e := applyAddressImport(r.Context(), tx, &plan); e != nil {
			return e
		}
		result = plan.result()
		resource := fmt.Sprintf("objects=%d groups=%d", result.ObjectsCreated, result.GroupsCreated)
		return audit(r.Context(), tx, i.Username, "address.objects.import", resource)
	})
	if errors.Is(e, errAddressImportDryRun) {
		respond(w, 200, result)
		return nil
	}
	if e != nil {
		return e
	}
	respond(w, 200, result)
	return nil
}

func addressImportInputProblems(input addressImportInput) ([]string, []refusalProblem) {
	problems := addressImportNameProblems(input.Name)
	count := len(input.Addresses)
	if count == 0 {
		return nil, append(problems, refusalProblem{Code: codeMissingField, Field: "addresses", Hint: "provide 1–1024 addresses or networks"})
	}
	if count > addressImportMaxEntries {
		return nil, append(problems, refusalProblem{Code: codeTooMany, Field: "addresses", Received: count, Limit: maxLimit(addressImportMaxEntries, "entries"), Hint: "split the list into calls of at most 1024 entries"})
	}
	values, entryProblems := normalizeAddressImportEntries(input.Addresses)
	return values, append(problems, entryProblems...)
}

func addressImportNameProblems(name string) []refusalProblem {
	if name == "" {
		return []refusalProblem{{Code: codeMissingField, Field: "name", Hint: "give the import a name of 1–116 bytes"}}
	}
	if len(name) > addressImportNameMax {
		return []refusalProblem{{Code: codeTooLarge, Field: "name", Received: len(name), Limit: maxLimit(addressImportNameMax, "bytes"), Hint: "shorten the name to at most 116 bytes so numbered group names stay within 120 bytes"}}
	}
	return nil
}

func normalizeAddressImportEntries(entries []string) ([]string, []refusalProblem) {
	values := make([]string, 0, len(entries))
	seen := map[string]bool{}
	problems := []refusalProblem{}
	for index, raw := range entries {
		value, e := normalizeAddressValue(raw)
		if e != nil {
			problems = append(problems, addressImportEntryProblem(index, raw, e))
			continue
		}
		if seen[value] {
			continue
		}
		seen[value] = true
		values = append(values, value)
	}
	return values, problems
}

func addressImportEntryProblem(index int, raw string, e error) refusalProblem {
	problem := refusalProblem{Code: codeInvalidValue, Field: fmt.Sprintf("addresses[%d]", index), Received: raw, Hint: e.Error()}
	var refusalErr *refusalError
	if !errors.As(e, &refusalErr) {
		return problem
	}
	problem.Code = refusalErr.refusal.Code
	if hint := refusalErr.refusal.Hint; hint != "" && hint != refusalErr.message {
		problem.Hint = refusalErr.message + "; " + hint
	}
	return problem
}

func addressImportRefusalMessage(total int, problems []refusalProblem) string {
	invalid := 0
	for _, problem := range problems {
		if strings.HasPrefix(problem.Field, "addresses[") {
			invalid++
		}
	}
	if invalid > 0 {
		return fmt.Sprintf("address import refused: %d of %d entries are invalid", invalid, total)
	}
	return "address import refused: correct the listed fields"
}

func planAddressImport(ctx context.Context, tx pgx.Tx, input addressImportInput, values []string) (addressImportPlan, error) {
	catalog, e := loadAddressImportCatalog(ctx, tx)
	if e != nil {
		return addressImportPlan{}, e
	}
	objects := planAddressImportObjects(values, catalog)
	created := 0
	for _, object := range objects {
		if !object.Existing {
			created++
		}
	}
	if catalog.objectCount+created > addressImportMaxObjects {
		return addressImportPlan{}, refused("address inventory capacity reached", refusalProblem{Code: codeTooMany, Field: "addresses", Received: catalog.objectCount + created, Limit: maxLimit(addressImportMaxObjects, "entries"), Hint: "delete an unused address entry before adding another"})
	}
	groups, groupsCreated, e := planAddressImportGroups(ctx, tx, input.Name, objects)
	if e != nil {
		return addressImportPlan{}, e
	}
	if catalog.groupCount+groupsCreated > addressImportMaxGroups {
		return addressImportPlan{}, refused("address group inventory capacity reached", refusalProblem{Code: codeTooMany, Field: "addresses", Received: catalog.groupCount + groupsCreated, Limit: maxLimit(addressImportMaxGroups, "entries"), Hint: "delete an unused address group before importing this list"})
	}
	return addressImportPlan{
		dryRun:     input.DryRun,
		entries:    len(input.Addresses),
		unique:     len(values),
		duplicates: len(input.Addresses) - len(values),
		objects:    objects,
		groups:     groups,
	}, nil
}

func loadAddressImportCatalog(ctx context.Context, tx pgx.Tx) (addressImportCatalog, error) {
	catalog := addressImportCatalog{
		objectByValue:   map[string]int64{},
		objectNamesByID: map[int64]string{},
		objectNames:     map[string]bool{},
	}
	rows, e := tx.Query(ctx, "SELECT id,name,value,lower(name) FROM address_objects ORDER BY id")
	if e != nil {
		return catalog, e
	}
	for rows.Next() {
		var id int64
		var name, value, lowerName string
		if e = rows.Scan(&id, &name, &value, &lowerName); e != nil {
			rows.Close()
			return catalog, e
		}
		catalog.objectCount++
		catalog.objectNames[lowerName] = true
		if _, exists := catalog.objectByValue[value]; !exists {
			catalog.objectByValue[value] = id
			catalog.objectNamesByID[id] = name
		}
	}
	e = rows.Err()
	rows.Close()
	if e != nil {
		return catalog, e
	}
	if e = tx.QueryRow(ctx, "SELECT count(*) FROM address_groups").Scan(&catalog.groupCount); e != nil {
		return catalog, e
	}
	return catalog, nil
}

func planAddressImportObjects(values []string, catalog addressImportCatalog) []addressImportObject {
	objects := make([]addressImportObject, 0, len(values))
	for _, value := range values {
		if id, exists := catalog.objectByValue[value]; exists {
			objects = append(objects, addressImportObject{ID: id, Name: catalog.objectNamesByID[id], Value: value, Existing: true})
			continue
		}
		name := takeAddressImportObjectName(value, catalog.objectNames)
		objects = append(objects, addressImportObject{Name: name, Value: value})
	}
	return objects
}

// takeAddressImportObjectName uses the normalized address as the object name
// and appends a numeric suffix when another object already holds that name.
// The suffix loop is bounded by the number of taken names.
func takeAddressImportObjectName(value string, taken map[string]bool) string {
	name := value
	for suffix := 2; taken[strings.ToLower(name)]; suffix++ {
		name = fmt.Sprintf("%s (%d)", value, suffix)
	}
	taken[strings.ToLower(name)] = true
	return name
}

func planAddressImportGroups(ctx context.Context, tx pgx.Tx, base string, objects []addressImportObject) ([]addressImportGroup, int, error) {
	groups := []addressImportGroup{}
	conflicts := []refusalProblem{}
	created := 0
	number := 1
	for start := 0; start < len(objects); start += addressImportGroupSize {
		end := start + addressImportGroupSize
		if end > len(objects) {
			end = len(objects)
		}
		group, isNew, conflict, e := planAddressImportGroup(ctx, tx, base, number, objects[start:end])
		if e != nil {
			return nil, 0, e
		}
		if conflict != nil {
			conflicts = append(conflicts, *conflict)
		} else {
			groups = append(groups, group)
			if isNew {
				created++
			}
		}
		number++
	}
	if len(conflicts) > 0 {
		return nil, 0, refusedAt(409, "import name conflicts with existing address groups", conflicts...)
	}
	return groups, created, nil
}

func planAddressImportGroup(ctx context.Context, tx pgx.Tx, base string, number int, chunk []addressImportObject) (addressImportGroup, bool, *refusalProblem, error) {
	name := fmt.Sprintf("%s %d", base, number)
	members := make([]string, len(chunk))
	for i, object := range chunk {
		members[i] = object.Value
	}
	existing, found, e := findAddressImportGroup(ctx, tx, name)
	if e != nil {
		return addressImportGroup{}, false, nil, e
	}
	if !found {
		return addressImportGroup{Name: name, Members: members}, true, nil, nil
	}
	if addressImportGroupMatches(chunk, existing.ObjectIDs) {
		return addressImportGroup{ID: existing.ID, Name: existing.Name, Members: members, Existing: true}, false, nil, nil
	}
	problem := refusalProblem{Code: codeConflict, Field: "name", Received: base, Hint: fmt.Sprintf("address group %q already exists with different members; choose a different import name", existing.Name)}
	return addressImportGroup{}, false, &problem, nil
}

func findAddressImportGroup(ctx context.Context, tx pgx.Tx, name string) (addressImportExistingGroup, bool, error) {
	group := addressImportExistingGroup{}
	e := tx.QueryRow(ctx, "SELECT id,name,object_ids FROM address_groups WHERE lower(name)=lower($1) ORDER BY id LIMIT 1", name).Scan(&group.ID, &group.Name, &group.ObjectIDs)
	if errors.Is(e, pgx.ErrNoRows) {
		return group, false, nil
	}
	if e != nil {
		return group, false, e
	}
	return group, true, nil
}

func addressImportGroupMatches(chunk []addressImportObject, existing []int64) bool {
	if len(chunk) != len(existing) {
		return false
	}
	want := make(map[int64]bool, len(chunk))
	for _, object := range chunk {
		if !object.Existing {
			return false
		}
		want[object.ID] = true
	}
	if len(want) != len(existing) {
		return false
	}
	seen := map[int64]bool{}
	for _, id := range existing {
		if seen[id] || !want[id] {
			return false
		}
		seen[id] = true
	}
	return len(seen) == len(want)
}

func applyAddressImport(ctx context.Context, tx pgx.Tx, plan *addressImportPlan) error {
	for i := range plan.objects {
		object := &plan.objects[i]
		if object.Existing {
			continue
		}
		if e := tx.QueryRow(ctx, "INSERT INTO address_objects(name,value) VALUES($1,$2) RETURNING id", object.Name, object.Value).Scan(&object.ID); e != nil {
			return e
		}
	}
	objectIDs := make(map[string]int64, len(plan.objects))
	for _, object := range plan.objects {
		objectIDs[object.Value] = object.ID
	}
	for i := range plan.groups {
		group := &plan.groups[i]
		if group.Existing {
			continue
		}
		ids := make([]int64, len(group.Members))
		for j, member := range group.Members {
			ids[j] = objectIDs[member]
		}
		sort.Slice(ids, func(a, b int) bool { return ids[a] < ids[b] })
		if e := tx.QueryRow(ctx, "INSERT INTO address_groups(name,object_ids) VALUES($1,$2) RETURNING id", group.Name, ids).Scan(&group.ID); e != nil {
			return e
		}
	}
	return validateAddressConsumers(ctx, tx)
}

func (p addressImportPlan) result() addressImportResult {
	result := addressImportResult{
		DryRun:     p.dryRun,
		Entries:    p.entries,
		Unique:     p.unique,
		Duplicates: p.duplicates,
		Objects:    make([]addressImportObjectView, 0, len(p.objects)),
		Groups:     make([]addressImportGroupView, 0, len(p.groups)),
	}
	for _, object := range p.objects {
		view := addressImportObjectView(object)
		if object.Existing {
			result.ObjectsReused++
		} else {
			result.ObjectsCreated++
		}
		result.Objects = append(result.Objects, view)
	}
	for _, group := range p.groups {
		view := addressImportGroupView(group)
		if group.Existing {
			result.GroupsReused++
		} else {
			result.GroupsCreated++
		}
		result.Groups = append(result.Groups, view)
	}
	return result
}
