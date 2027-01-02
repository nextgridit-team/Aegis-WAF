package app

import (
	"context"
	"crypto/md5"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func updateCheckTestConn(t *testing.T, cfg Config) *pgx.Conn {
	t.Helper()
	conn, e := pgx.Connect(context.Background(), cfg.DatabaseURL)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() {
		if e := conn.Close(context.Background()); e != nil {
			t.Logf("close test connection: %v", e)
		}
	})
	return conn
}

func updateCheckTestExec(t *testing.T, conn *pgx.Conn, sql string, args ...any) {
	t.Helper()
	if _, e := conn.Exec(context.Background(), sql, args...); e != nil {
		t.Fatalf("%s: %v", sql, e)
	}
}

func updateCheckTestID(t *testing.T, conn *pgx.Conn, sql string, args ...any) int64 {
	t.Helper()
	var id int64
	if e := conn.QueryRow(context.Background(), sql, args...).Scan(&id); e != nil {
		t.Fatalf("%s: %v", sql, e)
	}
	return id
}

// updateCheckDatabaseFingerprint hashes every table's rows and every sequence's
// position, so a check that changes either is caught.
func updateCheckDatabaseFingerprint(t *testing.T, conn *pgx.Conn) string {
	t.Helper()
	ctx := context.Background()
	rows, e := conn.Query(ctx, "SELECT table_name FROM information_schema.tables WHERE table_schema='public' AND table_type='BASE TABLE' ORDER BY table_name")
	if e != nil {
		t.Fatal(e)
	}
	tables := []string{}
	for rows.Next() {
		var name string
		if e = rows.Scan(&name); e != nil {
			rows.Close()
			t.Fatal(e)
		}
		tables = append(tables, name)
	}
	rows.Close()
	if e = rows.Err(); e != nil {
		t.Fatal(e)
	}
	var out strings.Builder
	for _, name := range tables {
		quoted := pgx.Identifier{"public", name}.Sanitize()
		var count int64
		var digest string
		query := "SELECT count(*), coalesce(md5(string_agg(row_to_json(t)::text, E'\\n' ORDER BY row_to_json(t)::text)), '') FROM " + quoted + " t"
		if e = conn.QueryRow(ctx, query).Scan(&count, &digest); e != nil {
			t.Fatal(e)
		}
		fmt.Fprintf(&out, "table %s rows=%d md5=%s\n", name, count, digest)
	}
	seqs, e := conn.Query(ctx, "SELECT n.nspname, c.relname FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE c.relkind='S' AND n.nspname='public' ORDER BY 1,2")
	if e != nil {
		t.Fatal(e)
	}
	names := []string{}
	for seqs.Next() {
		var ns, name string
		if e = seqs.Scan(&ns, &name); e != nil {
			seqs.Close()
			t.Fatal(e)
		}
		names = append(names, pgx.Identifier{ns, name}.Sanitize())
	}
	seqs.Close()
	if e = seqs.Err(); e != nil {
		t.Fatal(e)
	}
	for _, quoted := range names {
		var last int64
		var called bool
		if e = conn.QueryRow(ctx, "SELECT last_value, is_called FROM "+quoted).Scan(&last, &called); e != nil {
			t.Fatal(e)
		}
		fmt.Fprintf(&out, "sequence %s last=%d called=%t\n", quoted, last, called)
	}
	sum := md5.Sum([]byte(out.String()))
	return hex.EncodeToString(sum[:]) + "\n" + out.String()
}

func updateCheckBaselinePolicyID(t *testing.T, conn *pgx.Conn) int64 {
	t.Helper()
	return updateCheckTestID(t, conn, "SELECT policy_id FROM built_in_policies WHERE key='baseline-protection' AND policy_id IS NOT NULL")
}

func TestUpdateCheckOrdinaryInstallationIsFine(t *testing.T) {
	cfg := testDB(t)
	conn := updateCheckTestConn(t, cfg)
	before := updateCheckDatabaseFingerprint(t, conn)
	report, e := CheckUpdate(context.Background(), cfg)
	if e != nil {
		t.Fatal(e)
	}
	after := updateCheckDatabaseFingerprint(t, conn)
	if before != after {
		t.Fatalf("the database changed during the check:\nbefore:\n%s\nafter:\n%s", before, after)
	}
	rendered := RenderUpdateCheck(report)
	if report.Result != UpdateCheckFine {
		t.Fatalf("result = %q, want fine:\n%s", report.Result, rendered)
	}
	if report.CurrentSchema == 0 || report.CurrentSchema != report.TargetSchema || len(report.PendingSteps) != 0 {
		t.Fatalf("schema = current %d target %d pending %v", report.CurrentSchema, report.TargetSchema, report.PendingSteps)
	}
	if len(report.PolicyChanges) != 0 || len(report.UnknownSettings) != 0 || len(report.Problems) != 0 {
		t.Fatalf("unexpected findings:\n%s", rendered)
	}
	for _, want := range []string{"Result: fine", "Database steps:", "Expected time:", "Policies that would change: none."} {
		if !strings.Contains(rendered, want) {
			t.Fatalf("report missing %q:\n%s", want, rendered)
		}
	}
}

func TestUpdateCheckPolicyThatWouldChangeIsReported(t *testing.T) {
	cfg := testDB(t)
	conn := updateCheckTestConn(t, cfg)
	baseline := updateCheckBaselinePolicyID(t, conn)
	updateCheckTestExec(t, conn, `UPDATE policies
SET spec = jsonb_set(spec #- '{community_mitigations,selection}', '{community_mitigations,update_mode}', '"follow"')
WHERE id=$1`, baseline)
	before := updateCheckDatabaseFingerprint(t, conn)
	report, e := CheckUpdate(context.Background(), cfg)
	if e != nil {
		t.Fatal(e)
	}
	after := updateCheckDatabaseFingerprint(t, conn)
	if before != after {
		t.Fatalf("the database changed during the check:\nbefore:\n%s\nafter:\n%s", before, after)
	}
	rendered := RenderUpdateCheck(report)
	if report.Result != UpdateCheckLookFirst {
		t.Fatalf("result = %q, want look at this first:\n%s", report.Result, rendered)
	}
	if len(report.PolicyChanges) == 0 {
		t.Fatalf("policy change not reported:\n%s", rendered)
	}
	for _, change := range report.PolicyChanges {
		if change.ID != baseline {
			continue
		}
		for _, setting := range change.Settings {
			if setting.Path == "community_mitigations.selection" && setting.Before == "(not set)" && setting.After != "(not set)" {
				return
			}
		}
	}
	t.Fatalf("selection change not reported for policy %d:\n%s", baseline, rendered)
}

func TestUpdateCheckBrokenReferenceStopsTheUpdate(t *testing.T) {
	cfg := testDB(t)
	conn := updateCheckTestConn(t, cfg)
	siteID := updateCheckTestID(t, conn, `INSERT INTO sites(name,hostnames,upstream,enabled) VALUES('Broken application','{broken.example.com}','http://192.0.2.10:8080',true) RETURNING id`)
	policyID := updateCheckTestID(t, conn, `INSERT INTO policies(spec)
SELECT jsonb_set(jsonb_set(spec,'{name}','"Broken reference policy"'),'{network_access,block_addresses}','{"group_ids":[999999],"object_ids":[]}')
FROM policies WHERE id=(SELECT policy_id FROM built_in_policies WHERE key='baseline-protection') RETURNING id`)
	updateCheckTestExec(t, conn, `INSERT INTO policy_assignments(policy_id,site_id,source_cidrs,priority) VALUES($1,$2,'{}',10000)`, policyID, siteID)
	before := updateCheckDatabaseFingerprint(t, conn)
	report, e := CheckUpdate(context.Background(), cfg)
	if e != nil {
		t.Fatal(e)
	}
	after := updateCheckDatabaseFingerprint(t, conn)
	if before != after {
		t.Fatalf("the database changed during the check:\nbefore:\n%s\nafter:\n%s", before, after)
	}
	rendered := RenderUpdateCheck(report)
	if report.Result != UpdateCheckDoNotUpdate {
		t.Fatalf("result = %q, want do not update:\n%s", report.Result, rendered)
	}
	if !strings.Contains(rendered, "address group does not exist") {
		t.Fatalf("broken reference not named in the report:\n%s", rendered)
	}
	for _, hidden := range []string{"broken.example.com", "192.0.2.10"} {
		if strings.Contains(rendered, hidden) {
			t.Fatalf("report leaked %q:\n%s", hidden, rendered)
		}
	}
}

func updateCheckApplySchema49(t *testing.T, conn *pgx.Conn) {
	t.Helper()
	raw, e := os.ReadFile("testdata/schema-49.sql")
	if e != nil {
		t.Fatal(e)
	}
	updateCheckTestExec(t, conn, string(raw))
}

func updateCheckSchema49BaselineSpec() policySpec {
	return policySpec{
		Name: "Baseline protection", Description: "Fixture baseline", Mode: "block",
		RequestsPerSecond: 20, Burst: 60, SiteRequestsPerSecond: 1000, SiteBurst: 2000,
		Groups: []policyGroup{},
		ManagedSignatures: managedSignatureOptions{
			Mode: "off", Paranoia: 1, Threshold: 5, BodyLimit: 1 << 20, DetectionPack: true, Exclusions: []int{},
		},
		Community: &policyCommunity{Enabled: false, Mode: "inherit", UpdateMode: "pinned", Rules: []policyRule{}},
	}
}

func updateCheckSchema49Seed(t *testing.T, conn *pgx.Conn, policies ...policySpec) []int64 {
	t.Helper()
	feedID := updateCheckTestID(t, conn, `INSERT INTO rule_feeds(name,url,site_id,manifest_revision,manifest_digest) VALUES('Aegis community mitigations',$1,NULL,1,'seed') RETURNING id`, communityFeedURL)
	updateCheckTestExec(t, conn, `INSERT INTO built_in_rule_feeds(key,feed_id) VALUES('aegis-community',$1)`, feedID)
	ids := []int64{}
	for index, spec := range policies {
		raw, e := json.Marshal(spec)
		if e != nil {
			t.Fatal(e)
		}
		id := updateCheckTestID(t, conn, `INSERT INTO policies(spec) VALUES($1) RETURNING id`, raw)
		updateCheckTestExec(t, conn, `INSERT INTO policy_revisions(policy_id,revision,spec,actor) VALUES($1,1,$2,'system')`, id, raw)
		if index == 0 {
			updateCheckTestExec(t, conn, `INSERT INTO built_in_policies(key,policy_id) VALUES('baseline-protection',$1),('baseline-protection-observe',$1)`, id)
		}
		ids = append(ids, id)
	}
	return ids
}

func TestUpdateCheckSchema49OrdinaryInstallationIsFine(t *testing.T) {
	cfg := emptyTestDB(t)
	conn := updateCheckTestConn(t, cfg)
	updateCheckApplySchema49(t, conn)
	updateCheckSchema49Seed(t, conn, updateCheckSchema49BaselineSpec())
	before := updateCheckDatabaseFingerprint(t, conn)
	report, e := CheckUpdate(context.Background(), cfg)
	if e != nil {
		t.Fatal(e)
	}
	after := updateCheckDatabaseFingerprint(t, conn)
	if before != after {
		t.Fatalf("the database changed during the check:\nbefore:\n%s\nafter:\n%s", before, after)
	}
	rendered := RenderUpdateCheck(report)
	if report.Result != UpdateCheckFine {
		t.Fatalf("result = %q, want fine:\n%s", report.Result, rendered)
	}
	if report.CurrentSchema != 49 || report.TargetSchema != 75 || len(report.PendingSteps) != 26 || report.PendingSteps[0] != 50 || report.PendingSteps[25] != 75 {
		t.Fatalf("schema steps = current %d target %d pending %v", report.CurrentSchema, report.TargetSchema, report.PendingSteps)
	}
	if len(report.PolicyChanges) != 0 || len(report.Problems) != 0 {
		t.Fatalf("unexpected findings:\n%s", rendered)
	}
	if !strings.Contains(rendered, "49 -> 75") || !strings.Contains(rendered, "Expected time:") {
		t.Fatalf("report missing schema steps or time:\n%s", rendered)
	}
}

func TestUpdateCheckSchema49PolicyThatWouldChangeIsReported(t *testing.T) {
	cfg := emptyTestDB(t)
	conn := updateCheckTestConn(t, cfg)
	updateCheckApplySchema49(t, conn)
	legacy := updateCheckSchema49BaselineSpec()
	legacy.Name = "Legacy follower"
	legacy.Mode = "observe"
	legacy.Community = &policyCommunity{Enabled: false, Mode: "inherit", UpdateMode: "follow", Rules: []policyRule{}}
	ids := updateCheckSchema49Seed(t, conn, updateCheckSchema49BaselineSpec(), legacy)
	before := updateCheckDatabaseFingerprint(t, conn)
	report, e := CheckUpdate(context.Background(), cfg)
	if e != nil {
		t.Fatal(e)
	}
	after := updateCheckDatabaseFingerprint(t, conn)
	if before != after {
		t.Fatalf("the database changed during the check:\nbefore:\n%s\nafter:\n%s", before, after)
	}
	rendered := RenderUpdateCheck(report)
	if report.Result != UpdateCheckLookFirst {
		t.Fatalf("result = %q, want look at this first:\n%s", report.Result, rendered)
	}
	found := false
	for _, change := range report.PolicyChanges {
		if change.ID != ids[1] {
			continue
		}
		for _, setting := range change.Settings {
			if setting.Path == "community_mitigations.selection" && setting.Before == "(not set)" && setting.After == "all" {
				found = true
			}
		}
	}
	if !found {
		t.Fatalf("legacy follower selection change not reported:\n%s", rendered)
	}
}

func TestUpdateCheckSchema49BrokenReferenceStopsTheUpdate(t *testing.T) {
	cfg := emptyTestDB(t)
	conn := updateCheckTestConn(t, cfg)
	updateCheckApplySchema49(t, conn)
	broken := updateCheckSchema49BaselineSpec()
	broken.Name = "Broken reference policy"
	broken.NetworkAccess = networkAccessSettings{BlockAddresses: addressSelection{GroupIDs: []int64{999999}, ObjectIDs: []int64{}}}
	updateCheckSchema49Seed(t, conn, updateCheckSchema49BaselineSpec(), broken)
	policyID := updateCheckTestID(t, conn, `SELECT id FROM policies WHERE spec->>'name'='Broken reference policy'`)
	siteID := updateCheckTestID(t, conn, `INSERT INTO sites(name,hostnames,upstream,enabled) VALUES('Broken application','{broken.example.com}','http://192.0.2.10:8080',true) RETURNING id`)
	updateCheckTestExec(t, conn, `INSERT INTO policy_assignments(policy_id,site_id,source_cidrs,priority) VALUES($1,$2,'{}',10000)`, policyID, siteID)
	before := updateCheckDatabaseFingerprint(t, conn)
	report, e := CheckUpdate(context.Background(), cfg)
	if e != nil {
		t.Fatal(e)
	}
	after := updateCheckDatabaseFingerprint(t, conn)
	if before != after {
		t.Fatalf("the database changed during the check:\nbefore:\n%s\nafter:\n%s", before, after)
	}
	rendered := RenderUpdateCheck(report)
	if report.Result != UpdateCheckDoNotUpdate {
		t.Fatalf("result = %q, want do not update:\n%s", report.Result, rendered)
	}
	if !strings.Contains(rendered, "address group does not exist") {
		t.Fatalf("broken reference not named in the report:\n%s", rendered)
	}
	for _, hidden := range []string{"broken.example.com", "192.0.2.10"} {
		if strings.Contains(rendered, hidden) {
			t.Fatalf("report leaked %q:\n%s", hidden, rendered)
		}
	}
}

func TestUpdateCheckMissingRightsStopsTheUpdate(t *testing.T) {
	cfg := testDB(t)
	admin := updateCheckTestConn(t, cfg)
	role := fmt.Sprintf("aegis_check_ro_%d", time.Now().UnixNano())
	quotedRole := pgx.Identifier{role}.Sanitize()
	password := "update-check-test-password"
	updateCheckTestExec(t, admin, "CREATE ROLE "+quotedRole+" LOGIN PASSWORD '"+password+"'")
	t.Cleanup(func() {
		if _, e := admin.Exec(context.Background(), "DROP OWNED BY "+quotedRole); e != nil {
			t.Logf("drop role grants: %v", e)
		}
		if _, e := admin.Exec(context.Background(), "DROP ROLE IF EXISTS "+quotedRole); e != nil {
			t.Logf("drop test role: %v", e)
		}
	})
	updateCheckTestExec(t, admin, "GRANT USAGE ON SCHEMA public TO "+quotedRole)
	updateCheckTestExec(t, admin, "GRANT SELECT ON ALL TABLES IN SCHEMA public TO "+quotedRole)
	parsed, e := url.Parse(cfg.DatabaseURL)
	if e != nil {
		t.Fatal(e)
	}
	parsed.User = url.UserPassword(role, password)
	limited := cfg
	limited.DatabaseURL = parsed.String()
	before := updateCheckDatabaseFingerprint(t, admin)
	report, e := CheckUpdate(context.Background(), limited)
	if e != nil {
		t.Fatal(e)
	}
	after := updateCheckDatabaseFingerprint(t, admin)
	if before != after {
		t.Fatalf("the database changed during the check:\nbefore:\n%s\nafter:\n%s", before, after)
	}
	rendered := RenderUpdateCheck(report)
	if report.Result != UpdateCheckDoNotUpdate || !strings.Contains(rendered, "missing database rights") {
		t.Fatalf("missing rights not reported:\n%s", rendered)
	}
}

func TestUpdateCheckBackfillFailureStopsTheUpdate(t *testing.T) {
	cfg := testDB(t)
	conn := updateCheckTestConn(t, cfg)
	baseline := updateCheckBaselinePolicyID(t, conn)
	updateCheckTestExec(t, conn, `INSERT INTO audit_events(actor,action,resource) VALUES('test','policy.feed_selection_migrated',$1)`, fmt.Sprintf("%d", baseline))
	updateCheckTestExec(t, conn, `CREATE FUNCTION update_check_fail_backfill() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'notice decisions unavailable'; END $$; CREATE TRIGGER update_check_fail_backfill BEFORE INSERT ON policy_notice_decisions FOR EACH ROW EXECUTE FUNCTION update_check_fail_backfill()`)
	before := updateCheckDatabaseFingerprint(t, conn)
	report, e := CheckUpdate(context.Background(), cfg)
	if e != nil {
		t.Fatal(e)
	}
	after := updateCheckDatabaseFingerprint(t, conn)
	if before != after {
		t.Fatalf("the database changed during the check:\nbefore:\n%s\nafter:\n%s", before, after)
	}
	rendered := RenderUpdateCheck(report)
	if report.Result != UpdateCheckDoNotUpdate || !strings.Contains(rendered, "the start-up database steps failed") {
		t.Fatalf("backfill failure not reported:\n%s", rendered)
	}
}

func TestUpdateCheckReportsFreeSpaceWhenPathIsReadable(t *testing.T) {
	cfg := testDB(t)
	cfg.DatabaseVolumePath = t.TempDir()
	report, e := CheckUpdate(context.Background(), cfg)
	if e != nil {
		t.Fatal(e)
	}
	if !strings.Contains(report.FreeSpaceLine, "free of") || !strings.Contains(report.FreeSpaceLine, "needed") {
		t.Fatalf("free space line = %q", report.FreeSpaceLine)
	}
	if report.Result != UpdateCheckFine {
		t.Fatalf("result = %q with free space reported:\n%s", report.Result, RenderUpdateCheck(report))
	}
}

func updateCheckTemplateFullCommunityRules(t *testing.T, conn *pgx.Conn) []policyRule {
	t.Helper()
	rows, e := conn.Query(context.Background(), `SELECT id,spec,metadata,feed_id,entry_id,revision,digest FROM rule_catalog WHERE available ORDER BY id LIMIT 100`)
	if e != nil {
		t.Fatal(e)
	}
	defer rows.Close()
	rules := []policyRule{}
	for rows.Next() {
		var id, feedID int64
		var revision int
		var entry, digest string
		var rawSpec, rawMeta []byte
		if e = rows.Scan(&id, &rawSpec, &rawMeta, &feedID, &entry, &revision, &digest); e != nil {
			t.Fatal(e)
		}
		var spec RuleSpec
		var meta catalogueMetadata
		if e = json.Unmarshal(rawSpec, &spec); e != nil {
			t.Fatal(e)
		}
		if e = json.Unmarshal(rawMeta, &meta); e != nil {
			t.Fatal(e)
		}
		feed := &policyFeedRule{FeedID: feedID, EntryID: entry, Revision: revision, Digest: digest, Pack: meta.Pack, CVEs: meta.CVEs, Technology: meta.Technology, TechnologyScoped: meta.TechnologyScoped}
		rules = append(rules, policyRule{RuleID: id, Spec: spec, Feed: feed})
	}
	if e = rows.Err(); e != nil {
		t.Fatal(e)
	}
	return rules
}

func TestUpdateCheckFollowSyncRuleChangeIsReported(t *testing.T) {
	cfg := testDB(t)
	conn := updateCheckTestConn(t, cfg)
	rules := updateCheckTemplateFullCommunityRules(t, conn)
	if len(rules) < 60 {
		t.Fatalf("template community rules = %d, want at least 60", len(rules))
	}
	baseline := updateCheckBaselinePolicyID(t, conn)
	var raw []byte
	if e := conn.QueryRow(context.Background(), "SELECT spec FROM policies WHERE id=$1", baseline).Scan(&raw); e != nil {
		t.Fatal(e)
	}
	var spec policySpec
	if e := json.Unmarshal(raw, &spec); e != nil {
		t.Fatal(e)
	}
	spec.Name = "Recommended follower"
	spec.Community = &policyCommunity{Enabled: true, Mode: "inherit", UpdateMode: "follow", Selection: "recommended", Rules: rules}
	policyRaw, e := json.Marshal(spec)
	if e != nil {
		t.Fatal(e)
	}
	policyID := updateCheckTestID(t, conn, `INSERT INTO policies(spec) VALUES($1) RETURNING id`, policyRaw)
	before := updateCheckDatabaseFingerprint(t, conn)
	report, e := CheckUpdate(context.Background(), cfg)
	if e != nil {
		t.Fatal(e)
	}
	after := updateCheckDatabaseFingerprint(t, conn)
	if before != after {
		t.Fatalf("the database changed during the check:\nbefore:\n%s\nafter:\n%s", before, after)
	}
	rendered := RenderUpdateCheck(report)
	if report.Result != UpdateCheckLookFirst {
		t.Fatalf("result = %q, want look at this first:\n%s", report.Result, rendered)
	}
	for _, change := range report.PolicyChanges {
		if change.ID != policyID {
			continue
		}
		if change.RulesBefore != len(rules) || change.RulesAfter >= change.RulesBefore {
			t.Fatalf("rule change not reported: before=%d after=%d\n%s", change.RulesBefore, change.RulesAfter, rendered)
		}
		if len(change.RemovedRuleIDs) != change.RulesBefore-change.RulesAfter {
			t.Fatalf("removed rule ids = %d, want %d\n%s", len(change.RemovedRuleIDs), change.RulesBefore-change.RulesAfter, rendered)
		}
		return
	}
	t.Fatalf("follower policy change not reported:\n%s", rendered)
}

func TestUpdateCheckEmptyDatabaseReportsNewInstallation(t *testing.T) {
	cfg := emptyTestDB(t)
	conn := updateCheckTestConn(t, cfg)
	before := updateCheckDatabaseFingerprint(t, conn)
	report, e := CheckUpdate(context.Background(), cfg)
	if e != nil {
		t.Fatal(e)
	}
	after := updateCheckDatabaseFingerprint(t, conn)
	if before != after {
		t.Fatalf("the empty database changed during the check:\nbefore:\n%s\nafter:\n%s", before, after)
	}
	rendered := RenderUpdateCheck(report)
	if report.Result != UpdateCheckLookFirst || !report.NewDatabase || report.TargetSchema != 75 || len(report.PendingSteps) != 75 {
		t.Fatalf("empty database check = result %q new %t target %d pending %d:\n%s", report.Result, report.NewDatabase, report.TargetSchema, len(report.PendingSteps), rendered)
	}
	if len(report.PolicyChanges) != 2 || !report.PolicyChanges[0].AddedPolicy {
		t.Fatalf("new baseline policies not reported:\n%s", rendered)
	}
	if !strings.Contains(rendered, "new database") {
		t.Fatalf("new database not named:\n%s", rendered)
	}
}

func TestUpdateCheckSchema49StartupFailureLeavesDatabaseUnchanged(t *testing.T) {
	cfg := emptyTestDB(t)
	conn := updateCheckTestConn(t, cfg)
	updateCheckApplySchema49(t, conn)
	valid := updateCheckSchema49BaselineSpec()
	valid.Name = "Seed follower"
	valid.Community = &policyCommunity{Enabled: false, Mode: "inherit", UpdateMode: "", Rules: []policyRule{}}
	broken := updateCheckSchema49BaselineSpec()
	broken.Name = "Broken community policy"
	broken.Community = &policyCommunity{Enabled: true, Mode: "inherit", UpdateMode: "", Rules: []policyRule{{RuleID: 12345}}}
	updateCheckSchema49Seed(t, conn, updateCheckSchema49BaselineSpec(), valid, broken)
	before := updateCheckDatabaseFingerprint(t, conn)
	report, e := CheckUpdate(context.Background(), cfg)
	if e != nil {
		t.Fatal(e)
	}
	after := updateCheckDatabaseFingerprint(t, conn)
	if before != after {
		t.Fatalf("the database changed during a failed start-up trial:\nbefore:\n%s\nafter:\n%s", before, after)
	}
	rendered := RenderUpdateCheck(report)
	if report.Result != UpdateCheckDoNotUpdate || !strings.Contains(rendered, "start-up database steps failed") {
		t.Fatalf("start-up failure not reported:\n%s", rendered)
	}
}
