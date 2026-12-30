package app

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func TestAddressImportInputProblems(t *testing.T) {
	t.Parallel()
	empty := addressImportInput{}
	if _, problems := addressImportInputProblems(empty); len(problems) != 2 || problems[0].Field != "name" || problems[1].Field != "addresses" {
		t.Fatalf("empty input problems = %+v", problems)
	}
	tooMany := addressImportInput{Name: "Feed", Addresses: make([]string, 1025)}
	_, problems := addressImportInputProblems(tooMany)
	if len(problems) != 1 || problems[0].Code != codeTooMany || problems[0].Field != "addresses" || problems[0].Limit == nil || problems[0].Limit.Maximum != 1024 || problems[0].Limit.Unit != "entries" {
		t.Fatalf("1025-entry problems = %+v", problems)
	}
	long := addressImportInput{Name: strings.Repeat("a", 117), Addresses: []string{"192.0.2.1"}}
	_, problems = addressImportInputProblems(long)
	if len(problems) != 1 || problems[0].Code != codeTooLarge || problems[0].Field != "name" || problems[0].Limit == nil || problems[0].Limit.Maximum != 116 || problems[0].Limit.Unit != "bytes" {
		t.Fatalf("long name problems = %+v", problems)
	}
	mixed := addressImportInput{Name: "Feed", Addresses: []string{
		"192.0.2.1",
		"not-an-address",
		"0.0.0.0/0",
		" 192.0.2.1 ",
		"192.0.2.1/24",
		"::ffff:192.168.0.0/64",
	}}
	values, problems := addressImportInputProblems(mixed)
	if fmt.Sprint(values) != "[192.0.2.1 192.0.2.0/24]" {
		t.Fatalf("normalized values = %v", values)
	}
	if len(problems) != 3 {
		t.Fatalf("entry problems = %+v", problems)
	}
	if problems[0].Field != "addresses[1]" || problems[1].Field != "addresses[2]" || problems[2].Field != "addresses[5]" {
		t.Fatalf("entry problem fields = %+v", problems)
	}
	if !strings.Contains(problems[0].Hint, "provide one IPv4/IPv6 address") {
		t.Fatalf("malformed reason = %q", problems[0].Hint)
	}
	if !strings.Contains(problems[1].Hint, "all-address /0 objects are not supported") || !strings.Contains(problems[1].Hint, "use a specific IPv4 or IPv6 address or subnet") {
		t.Fatalf("/0 reason = %q", problems[1].Hint)
	}
	if !strings.Contains(problems[2].Hint, "mapped IPv4 subnet is too broad") {
		t.Fatalf("mapped subnet reason = %q", problems[2].Hint)
	}
	if problems[1].Code != codeInvalidValue || problems[1].Received != "0.0.0.0/0" {
		t.Fatalf("/0 problem = %+v", problems[1])
	}
}

func TestAddressImportObjectNameSuffix(t *testing.T) {
	t.Parallel()
	taken := map[string]bool{"192.0.2.1": true, "192.0.2.1 (2)": true}
	if got := takeAddressImportObjectName("192.0.2.1", taken); got != "192.0.2.1 (3)" {
		t.Fatalf("suffixed name = %q", got)
	}
	if !taken["192.0.2.1 (3)"] {
		t.Fatal("chosen name was not recorded as taken")
	}
	if got := takeAddressImportObjectName("198.51.100.1", taken); got != "198.51.100.1" {
		t.Fatalf("free name = %q", got)
	}
}

func BenchmarkAddressImportParseAndPlan(b *testing.B) {
	addresses := make([]string, addressImportMaxEntries)
	for i := range addresses {
		addresses[i] = fmt.Sprintf("2001:db8::%x", i+1)
	}
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		values, problems := normalizeAddressImportEntries(addresses)
		if len(problems) != 0 || len(values) != len(addresses) {
			b.Fatalf("normalized %d values with %d problems", len(values), len(problems))
		}
		catalog := addressImportCatalog{objectByValue: map[string]int64{}, objectNamesByID: map[int64]string{}, objectNames: map[string]bool{}}
		if objects := planAddressImportObjects(values, catalog); len(objects) != len(addresses) {
			b.Fatalf("planned %d objects", len(objects))
		}
	}
}

func addressImportFixture(t *testing.T) (*App, testAPI) {
	t.Helper()
	cfg, a, s := adminFixture(t)
	c := adminClient(t, s)
	c.call("POST", "/api/setup", map[string]string{"username": "owner-admin", "password": adminOwnerPW, "secret": cfg.BootstrapSecret}, 201)
	c.csrf = adminScopeCSRF(t, adminLogin(t, c, "owner-admin", adminOwnerPW))
	return a, c
}

func decodeAddressImportResult(t *testing.T, data []byte) addressImportResult {
	t.Helper()
	var result addressImportResult
	if e := json.Unmarshal(data, &result); e != nil {
		t.Fatalf("import response: %v: %s", e, data)
	}
	return result
}

func addressImportRefusalPosts(t *testing.T, c testAPI, body map[string]any, wantStatus int) []refusalProblem {
	t.Helper()
	data := c.call("POST", "/api/address-objects/import", body, wantStatus)
	var answer struct {
		Error    string           `json:"error"`
		Code     string           `json:"code"`
		Field    string           `json:"field"`
		Received any              `json:"received"`
		Hint     string           `json:"hint"`
		Limit    *refusalLimit    `json:"limit"`
		Problems []refusalProblem `json:"problems"`
	}
	if e := json.Unmarshal(data, &answer); e != nil {
		t.Fatalf("refusal response: %v: %s", e, data)
	}
	if answer.Problems == nil {
		answer.Problems = []refusalProblem{{Code: answer.Code, Field: answer.Field, Received: answer.Received, Hint: answer.Hint, Limit: answer.Limit}}
	}
	if answer.Error == "" {
		t.Fatalf("refusal response has no error sentence: %s", data)
	}
	return answer.Problems
}

func addressImportLimitMaximum(t *testing.T, problem refusalProblem) int {
	t.Helper()
	if problem.Limit == nil {
		t.Fatalf("problem has no limit: %+v", problem)
	}
	switch value := problem.Limit.Maximum.(type) {
	case float64:
		return int(value)
	case int:
		return value
	default:
		t.Fatalf("unexpected limit maximum %v", problem.Limit.Maximum)
		return 0
	}
}

func TestAddressObjectsImportDryRunAndRefusals(t *testing.T) {
	t.Parallel()
	a, c := addressImportFixture(t)
	var result addressImportResult
	data := c.call("POST", "/api/address-objects/import", map[string]any{
		"name": "Feed 2026", "addresses": []string{"192.0.2.1", "198.51.100.0/24", "192.0.2.1"}, "dry_run": true,
	}, 200)
	result = decodeAddressImportResult(t, data)
	if !result.DryRun || result.Entries != 3 || result.Unique != 2 || result.Duplicates != 1 {
		t.Fatalf("dry run counts = %+v", result)
	}
	if result.ObjectsCreated != 2 || result.ObjectsReused != 0 || result.GroupsCreated != 1 || result.GroupsReused != 0 {
		t.Fatalf("dry run creation counts = %+v", result)
	}
	if len(result.Objects) != 2 || result.Objects[0].Value != "192.0.2.1" || result.Objects[0].Name != "192.0.2.1" || result.Objects[0].Existing || result.Objects[0].ID != 0 {
		t.Fatalf("dry run objects = %+v", result.Objects)
	}
	if len(result.Groups) != 1 || result.Groups[0].Name != "Feed 2026 1" || result.Groups[0].Existing || result.Groups[0].ID != 0 || fmt.Sprint(result.Groups[0].Members) != "[192.0.2.1 198.51.100.0/24]" {
		t.Fatalf("dry run groups = %+v", result.Groups)
	}
	var objects, groups int
	if e := a.db.QueryRow(t.Context(), "SELECT (SELECT count(*) FROM address_objects), (SELECT count(*) FROM address_groups)").Scan(&objects, &groups); e != nil {
		t.Fatal(e)
	}
	if objects != 0 || groups != 0 {
		t.Fatalf("dry run wrote %d objects and %d groups", objects, groups)
	}
	if n := adminAuditCount(t, a, "address.objects.import"); n != 0 {
		t.Fatalf("dry run wrote %d audit rows", n)
	}

	problems := addressImportRefusalPosts(t, c, map[string]any{
		"name": "Feed 2026", "addresses": []string{"192.0.2.1", "not-an-address", "0.0.0.0/0", "::/0", ""},
	}, 400)
	if len(problems) != 4 {
		t.Fatalf("invalid line problems = %+v", problems)
	}
	for i, wantField := range []string{"addresses[1]", "addresses[2]", "addresses[3]", "addresses[4]"} {
		if problems[i].Field != wantField || problems[i].Hint == "" || problems[i].Code != codeInvalidValue {
			t.Fatalf("problem %d = %+v", i, problems[i])
		}
	}
	if !strings.Contains(problems[0].Hint, "provide one IPv4/IPv6 address") {
		t.Fatalf("malformed reason = %q", problems[0].Hint)
	}
	if !strings.Contains(problems[1].Hint, "all-address /0 objects are not supported") || !strings.Contains(problems[2].Hint, "all-address /0 objects are not supported") {
		t.Fatalf("zero-network reasons = %+v", problems)
	}
	if problems[3].Hint == "" {
		t.Fatalf("empty line has no reason: %+v", problems[3])
	}
	if e := a.db.QueryRow(t.Context(), "SELECT count(*) FROM address_objects").Scan(&objects); e != nil {
		t.Fatal(e)
	}
	if objects != 0 {
		t.Fatalf("refused import created %d objects", objects)
	}

	problems = addressImportRefusalPosts(t, c, map[string]any{
		"name": strings.Repeat("a", 117), "addresses": []string{"192.0.2.1"},
	}, 400)
	if len(problems) != 1 || problems[0].Code != codeTooLarge || problems[0].Field != "name" || addressImportLimitMaximum(t, problems[0]) != 116 {
		t.Fatalf("long name problems = %+v", problems)
	}
	entries := make([]string, 1025)
	for i := range entries {
		entries[i] = "192.0.2.1"
	}
	problems = addressImportRefusalPosts(t, c, map[string]any{"name": "Too many", "addresses": entries}, 400)
	if len(problems) != 1 || problems[0].Code != codeTooMany || problems[0].Field != "addresses" || addressImportLimitMaximum(t, problems[0]) != 1024 || problems[0].Limit.Unit != "entries" {
		t.Fatalf("too many entries problems = %+v", problems)
	}
}

func TestAddressObjectsImportApplyAndReuse(t *testing.T) {
	t.Parallel()
	a, c := addressImportFixture(t)
	existingID := mustID(t, c.call("POST", "/api/address-objects", map[string]any{"name": "Existing host", "value": "192.0.2.50"}, 200))
	c.call("POST", "/api/address-objects", map[string]any{"name": "192.0.2.1", "value": "192.0.2.250"}, 200)
	addresses := []string{"192.0.2.1", "192.0.2.50", " 192.0.2.1 "}
	for i := 1; i <= 128; i++ {
		addresses = append(addresses, fmt.Sprintf("198.51.100.%d", i))
	}
	result := decodeAddressImportResult(t, c.call("POST", "/api/address-objects/import", map[string]any{
		"name": "List", "addresses": addresses,
	}, 200))
	if result.DryRun || result.Entries != 131 || result.Unique != 130 || result.Duplicates != 1 {
		t.Fatalf("apply counts = %+v", result)
	}
	if result.ObjectsCreated != 129 || result.ObjectsReused != 1 || result.GroupsCreated != 2 || result.GroupsReused != 0 {
		t.Fatalf("apply creation counts = %+v", result)
	}
	if len(result.Objects) != 130 || result.Objects[0].Name != "192.0.2.1 (2)" || result.Objects[0].Existing || result.Objects[0].ID == 0 {
		t.Fatalf("name-collision object = %+v", result.Objects[0])
	}
	if result.Objects[1].Name != "Existing host" || result.Objects[1].ID != existingID || !result.Objects[1].Existing {
		t.Fatalf("reused object = %+v", result.Objects[1])
	}
	if len(result.Groups) != 2 || result.Groups[0].Name != "List 1" || len(result.Groups[0].Members) != 128 || result.Groups[0].Existing || result.Groups[0].ID == 0 {
		t.Fatalf("first group = %+v", result.Groups[0])
	}
	if result.Groups[1].Name != "List 2" || len(result.Groups[1].Members) != 2 || fmt.Sprint(result.Groups[1].Members) != "[198.51.100.127 198.51.100.128]" {
		t.Fatalf("second group = %+v", result.Groups[1])
	}
	var ids []int64
	if e := a.db.QueryRow(t.Context(), "SELECT object_ids FROM address_groups WHERE id=$1", result.Groups[0].ID).Scan(&ids); e != nil {
		t.Fatal(e)
	}
	found := false
	for _, id := range ids {
		if id == existingID {
			found = true
		}
	}
	if len(ids) != 128 || !found {
		t.Fatalf("stored first group ids = %d, reused member present = %v", len(ids), found)
	}
	if n := adminAuditCount(t, a, "address.objects.import"); n != 1 {
		t.Fatalf("audit rows = %d", n)
	}

	replay := decodeAddressImportResult(t, c.call("POST", "/api/address-objects/import", map[string]any{
		"name": "List", "addresses": addresses,
	}, 200))
	if replay.ObjectsCreated != 0 || replay.ObjectsReused != 130 || replay.GroupsCreated != 0 || replay.GroupsReused != 2 {
		t.Fatalf("replay counts = %+v", replay)
	}
	if replay.Groups[0].ID != result.Groups[0].ID || replay.Groups[1].ID != result.Groups[1].ID {
		t.Fatalf("replay group ids = %+v", replay.Groups)
	}

	problems := addressImportRefusalPosts(t, c, map[string]any{
		"name": "List", "addresses": []string{"198.51.100.200"},
	}, 409)
	if len(problems) == 0 || problems[0].Code != codeConflict || problems[0].Field != "name" || !strings.Contains(problems[0].Hint, "already exists with different members") {
		t.Fatalf("name conflict problems = %+v", problems)
	}
	var objects, groups int
	if e := a.db.QueryRow(t.Context(), "SELECT (SELECT count(*) FROM address_objects), (SELECT count(*) FROM address_groups)").Scan(&objects, &groups); e != nil {
		t.Fatal(e)
	}
	if objects != 131 || groups != 2 {
		t.Fatalf("conflict changed inventory: %d objects, %d groups", objects, groups)
	}
}

func TestAddressObjectsImportCapacity(t *testing.T) {
	t.Parallel()
	t.Run("objects full", func(t *testing.T) {
		a, c := addressImportFixture(t)
		if _, e := a.db.Exec(t.Context(), "INSERT INTO address_objects(name,value) SELECT 'Bulk '||n, '2001:db8:1::'||to_hex(n) FROM generate_series(1,1024) n"); e != nil {
			t.Fatal(e)
		}
		problems := addressImportRefusalPosts(t, c, map[string]any{"name": "Overflow", "addresses": []string{"198.51.100.1"}}, 400)
		if len(problems) != 1 || problems[0].Code != codeTooMany || addressImportLimitMaximum(t, problems[0]) != 1024 || problems[0].Field != "addresses" {
			t.Fatalf("object capacity problems = %+v", problems)
		}
		var count int
		if e := a.db.QueryRow(t.Context(), "SELECT count(*) FROM address_objects").Scan(&count); e != nil {
			t.Fatal(e)
		}
		if count != 1024 {
			t.Fatalf("object count = %d", count)
		}
	})
	t.Run("groups full", func(t *testing.T) {
		a, c := addressImportFixture(t)
		var anchor int64
		if e := a.db.QueryRow(t.Context(), "INSERT INTO address_objects(name,value) VALUES('Anchor','192.0.2.10') RETURNING id").Scan(&anchor); e != nil {
			t.Fatal(e)
		}
		if _, e := a.db.Exec(t.Context(), "INSERT INTO address_groups(name,object_ids) SELECT 'Full '||n, ARRAY[$1::bigint] FROM generate_series(1,128) n", anchor); e != nil {
			t.Fatal(e)
		}
		problems := addressImportRefusalPosts(t, c, map[string]any{"name": "Overflow", "addresses": []string{"198.51.100.1"}}, 400)
		if len(problems) != 1 || problems[0].Code != codeTooMany || addressImportLimitMaximum(t, problems[0]) != 128 || problems[0].Field != "addresses" {
			t.Fatalf("group capacity problems = %+v", problems)
		}
		var objects, groups int
		if e := a.db.QueryRow(t.Context(), "SELECT (SELECT count(*) FROM address_objects), (SELECT count(*) FROM address_groups)").Scan(&objects, &groups); e != nil {
			t.Fatal(e)
		}
		if objects != 1 || groups != 128 {
			t.Fatalf("capacity refusal changed inventory: %d objects, %d groups", objects, groups)
		}
	})
}

func TestAddressObjectsImportMaximumList(t *testing.T) {
	t.Parallel()
	a, c := addressImportFixture(t)
	addresses := make([]string, addressImportMaxEntries)
	for i := range addresses {
		addresses[i] = fmt.Sprintf("2001:db8::%x", i+1)
	}
	result := decodeAddressImportResult(t, c.call("POST", "/api/address-objects/import", map[string]any{
		"name": "Maximum", "addresses": addresses,
	}, 200))
	if result.ObjectsCreated != 1024 || result.ObjectsReused != 0 || result.GroupsCreated != 8 || result.GroupsReused != 0 {
		t.Fatalf("maximum import counts = %+v", result)
	}
	if len(result.Objects) != 1024 || len(result.Groups) != 8 || result.Groups[7].Name != "Maximum 8" || len(result.Groups[7].Members) != 128 {
		t.Fatalf("maximum import lists: %d objects, %d groups", len(result.Objects), len(result.Groups))
	}
	rows, e := a.db.Query(t.Context(), "SELECT object_ids FROM address_groups ORDER BY id")
	if e != nil {
		t.Fatal(e)
	}
	defer rows.Close()
	sizes := []int{}
	for rows.Next() {
		var ids []int64
		if e = rows.Scan(&ids); e != nil {
			t.Fatal(e)
		}
		sizes = append(sizes, len(ids))
	}
	if e = rows.Err(); e != nil {
		t.Fatal(e)
	}
	if len(sizes) != 8 {
		t.Fatalf("stored groups = %d", len(sizes))
	}
	for i, size := range sizes {
		if size != 128 {
			t.Fatalf("group %d stored %d members", i, size)
		}
	}
}
