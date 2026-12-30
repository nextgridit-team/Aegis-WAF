package app

import (
	"context"
	"strings"
	"testing"
)

func seedCloudflareBlocklistCapacity(t *testing.T, a *App) {
	t.Helper()
	ctx := context.Background()
	for _, statement := range []string{
		"INSERT INTO address_objects(id,name,value) SELECT n,'Blocked host '||n::text,'10.'||((n>>16)&255)::text||'.'||((n>>8)&255)::text||'.'||(n&255)::text FROM generate_series(1,10080) n",
		"SELECT setval(pg_get_serial_sequence('address_objects','id'),10080)",
		"INSERT INTO address_groups(id,name,object_ids) SELECT g,'Blocked group '||g::text,ARRAY(SELECT n::bigint FROM generate_series((g-1)*112+1,CASE WHEN g<90 THEN g*112 ELSE (g-1)*112+31 END) n) FROM generate_series(1,90) g",
		"SELECT setval(pg_get_serial_sequence('address_groups','id'),90)",
		"INSERT INTO cloudflare_connections(id,token_cipher,key_id,account_id,revision,block_group_ids) VALUES(true,'\\x00'::bytea,'test-key','account-1',1,ARRAY(SELECT g::bigint FROM generate_series(1,90) g))",
	} {
		if _, e := a.db.Exec(ctx, statement); e != nil {
			t.Fatalf("seed statement failed: %v", e)
		}
	}
}

func cloudflareGroupObjectIDs(first, last int64) []int64 {
	ids := make([]int64, 0, last-first+1)
	for id := first; id <= last; id++ {
		ids = append(ids, id)
	}
	return ids
}

func TestCloudflareEdgeBlocklistRefusesAddressGrowthPastEntryCap(t *testing.T) {
	t.Parallel()
	f := newCloudflareFixture(t)
	seedCloudflareBlocklistCapacity(t, f.a)
	if _, e := f.a.db.Exec(context.Background(), "INSERT INTO cloudflare_applications(site_id) VALUES($1)", f.portal); e != nil {
		t.Fatal(e)
	}
	f.api.call("PUT", "/api/address-groups/90", map[string]any{"name": "Blocked group 90", "object_ids": cloudflareGroupObjectIDs(9969, 10000)}, 200)
	if e := f.a.refresh(context.Background()); e != nil {
		t.Fatalf("refresh at the entry cap: %v", e)
	}
	data := f.api.call("PUT", "/api/address-groups/90", map[string]any{"name": "Blocked group 90", "object_ids": cloudflareGroupObjectIDs(9969, 10080)}, 409)
	if !strings.Contains(string(data), "10000") {
		t.Fatalf("growth refusal = %s", data)
	}
	var count int
	if e := f.a.db.QueryRow(context.Background(), "SELECT cardinality(object_ids) FROM address_groups WHERE id=90").Scan(&count); e != nil || count != 32 {
		t.Fatalf("group size after refusal = %d err=%v, want 32", count, e)
	}
	if e := f.a.refresh(context.Background()); e != nil {
		t.Fatalf("refresh after refused growth: %v", e)
	}
}
