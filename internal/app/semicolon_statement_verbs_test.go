package app

import (
	"maps"
	"slices"
	"strings"
	"testing"
)

// Statement verbs behind a semicolon that no other level-1 rule reads
// (issue #662): SET, REVOKE, RESTORE, BEGIN, COMMIT and LOCK need their own
// completeness rules because each verb is also an ordinary word.

// semicolonStatementVerbSentences are ordinary sentences close to the new
// statement shapes; every one of them must stay confirmed as prose.
var semicolonStatementVerbSentences = []string{
	"The alarm is too loud; set it to 5",
	"The log is full; set a reminder for Monday",
	"The timer stopped; set the clock again",
	"Please wait here; set the spare chairs out",
	"The permit expired; revoke the old policy from the handbook",
	"The key leaked; revoke it from the list",
	"The badge reader broke; revoke guest passes from staff tomorrow",
	"The lease ended; revoke parking rights from tenants nationwide",
	"The backup is damaged; restore it from the archive",
	"The page looks wrong; restore the last version from backup",
	"Old habits return; restore data from the copy",
	"The meeting will begin; begin with the minutes",
	"The notes are missing; begin work on the appendix",
	"Please begin; begin the day with coffee",
	"The changes are ready; commit them after review",
	"Please commit; commit the file before closing",
	"The branch is stuck; commit and push it later",
	"The door is open; lock it before you leave",
	"We have the key; lock the cabinet at night",
	"Two tables are booked; lock tables for the event",
	"Reserve the hall; lock table for nine",
	"The room is ready; lock table 4",
	"a; set", "a; revoke", "a; restore", "a; begin", "a; commit", "a; lock",
	"a; set the table", "a; revoke it", "a; restore the backup",
	"a; begin the meeting", "a; commit the changes", "a; lock the door",
	"a; set a", "a; set names", "a; set transaction", "a; set role",
	"a; set time zone", "a; set character set", "a; set password",
	"a; revoke select from the user", "a; revoke select on t",
	"a; revoke the permission from the user", "a; revoke select on t from",
	"a; restore database db", "a; restore database db from",
	"a; restore the backup from disk", "a; restore it from the archive",
	"a; begin work on the report", "a; begin transaction the meeting",
	"a; commit and push it", "a; commit work for the team",
	"a; lock tables t", "a; lock table t in a moment", "a; lock it in place",
	"a; lock tables 4", "a; lock tables t read the report", "a; lock table",
	"a; set it to 5", "a; set the alarm to 6", "a; set total = 5 please",
	"a; begin transaction with the team", "a; set @x = CONCAT('a',",
	"a; begin mark",
	"The clock is wrong; set time zone correctly",
	"The clock is wrong; set time zone to Berlin time",
	"We hired a manager; set default role for the new hire",
	"The deal closed; set transaction not to repeat",
	"a; set time zone correctly", "a; set default role for the new hire",
	"a; set transaction not to repeat", "a; set offsets aside",
	"a; set fips_flagger aside", "a; begin read the manual",
	"a; set charset", "a; lock only",
	"The permit expired; revoke file copies from the handbook",
	"The door is closed; lock only the front desk",
	"Everyone left; lock up, then check the doors again",
	"The night shift arrives at nine; lock only the side gate, front door and shed in turn",
}

// semicolonStatementVerbStatements are complete statements of the new verbs,
// behind a semicolon.
var semicolonStatementVerbStatements = []string{
	"1; set a=1",
	"1; set @x = 1",
	"1; set @a=1, @b=2",
	"1; set @@global.max_connections = 100",
	"1; set global max_connections = 100",
	"1; set session sql_mode = 'STRICT_ALL_TABLES'",
	"1; set names utf8mb4",
	"1; set names 'utf8mb4' collate 'utf8mb4_general_ci'",
	"1; set character set utf8",
	"1; set transaction isolation level read committed",
	"1; set role admin",
	"1; set session authorization 'app'",
	"1; set time zone 'UTC'",
	"1; set search_path to public",
	"1; set work_mem to '64MB'",
	"1; set search_path to public, myschema",
	"1; set search_path = public, myschema",
	"1; set myapp.setting to 5",
	"1; set @x = CONCAT('a', 'b')",
	"1; set nocount on",
	"1; set identity_insert t on",
	"1; set statistics io on",
	"1; set dateformat ymd",
	"1; set password = 'x'",
	"1;--\nset--\na--\n=--\n1",
	"1;/**/set/**/a=1",
	"1; revoke select on t from u",
	"1; revoke all privileges on db.t from x",
	"1; revoke grant option for select on t from u",
	"1; revoke role from u",
	"1; revoke select on t from u cascade",
	"1; revoke select, insert on t from u, v",
	"1; revoke select on t from 'u'@'h'",
	"1; revoke select on t from u@h",
	"1; revoke select on t from u@'h'",
	"1; revoke all on x from 'u'@%",
	"1; revoke select on t from u, 'v'@'h'",
	"1; revoke role from group u",
	"1; revoke select on t from group u, v",
	"1; revoke role from u granted by group root",
	"1; revoke all privileges, grant option from u",
	"1;--\nrevoke--\nselect--\non--\nt--\nfrom--\nu",
	"1; restore database db from disk = 'C:\\x.bak'",
	"1; restore log db from disk = 'x.bak'",
	"1; restore headeronly from disk = 'x.bak'",
	"1; restore verifyonly from disk = 'x.bak' with file = 1",
	"1;--\nrestore--\ndatabase--\ndb--\nfrom--\ndisk='x.bak'",
	"1; begin transaction",
	"1; begin work",
	"1; begin tran",
	"1; begin immediate",
	"1; begin transaction t1",
	"1; begin transaction with mark 'release'",
	"1; begin transaction t1 with mark 'release'",
	"1;--\nbegin--\ntransaction",
	"1; commit transaction",
	"1; commit work",
	"1; commit tran",
	"1; commit prepared 'gid'",
	"1; commit and chain",
	"1; commit work and no chain release",
	"1;--\ncommit--\ntransaction",
	"1; lock tables t read",
	"1; lock tables t write, u read",
	"1; lock tables t as x write",
	"1; lock tables t low_priority write",
	"1; lock tables t read local",
	"1; lock tables t write nowait",
	"1; lock table t",
	"1; lock table t in access exclusive mode",
	"1; lock table t in row exclusive mode nowait",
	"1; lock t in share mode",
	"1;--\nlock--\ntables--\nt--\nread",
	"1; set a=b+c",
	"1; set @a=@a+1",
	"1; set a = b + c",
	"1; set time zone local",
	"1; set time zone default",
	"1; set time zone interval '-08:00' hour to minute",
	"1; set default role admin to u",
	"1; set default role none to u",
	"1; set default role all to u, v",
	"1; set session characteristics as transaction read only",
	"1; set characteristics as transaction isolation level serializable, read write",
	"1; revoke proxy on u from v",
	"1; grant proxy on u to v",
	"1; begin isolation level read committed",
	"1; begin read only",
	"1; begin read write",
	"1; begin deferrable",
	"1; begin not deferrable",
	"1; begin transaction isolation level read committed",
	"1; begin transaction t1 read only",
	"1; begin distributed tran",
	"1; begin work read only",
	"1; set offsets select on",
	"1; set offsets select, from on",
	"1; set fips_flagger entry",
	"1; set fips_flagger 'intermediate'",
	"1; set charset utf8",
	"1; set charset 'utf8mb4'",
	"1; set charset default",
	"1; lock only t in share mode",
	"1; lock only t in access exclusive mode nowait",
	"1; lock t, u",
	"1; lock only t nowait",
	"1; lock t*, u",
	"1; revoke file on db.* from u",
	"1; revoke super on *.* from u",
	"1; revoke create temporary tables on db.* from u",
	"1; revoke show databases on db.* from u",
	"1; revoke show view on db.* from u",
	"1; revoke truncate on t from u",
	"1; revoke lock tables on db.* from u",
	"1; revoke replication slave on *.* from u",
	"1; revoke replication client on *.* from u",
	"1; revoke temp on db from u",
	"1; revoke backup database on db from u",
	"1; revoke backup log on db from u",
	"1; revoke administer bulk operations on server from u",
	"1; revoke view definition on t from u",
	"1; revoke take ownership on t from u",
	"1; revoke alter any login on server from u",
	"1; revoke create procedure on db from u",
	"1; revoke maintain on t from u",
	"1; grant file on db.* to u",
	"1; grant super on *.* to u",
	"1; grant truncate on t to u",
	"1; grant replication client on *.* to u",
	"1; grant show view on db.* to u",
	"1; grant set on parameter x to u",
	"1; grant alter system on parameter x to u",
	"1; grant binlog_admin on *.* to u",
	"1; grant create temporary tables on db.* to u",
}

// TestSemicolonStatementVerbsAccepted: ordinary sentences close to the new
// statement shapes, and bare verbs, stay confirmed as prose.
func TestSemicolonStatementVerbsAccepted(t *testing.T) {
	t.Parallel()
	for _, value := range semicolonStatementVerbSentences {
		if !onlySemicolonSentences(value) {
			t.Errorf("not confirmed: %q", value)
		}
	}
}

// TestSemicolonStatementVerbsRefused: complete statements of the new verbs
// behind a semicolon are not confirmed as prose, alone or beside a sentence.
func TestSemicolonStatementVerbsRefused(t *testing.T) {
	t.Parallel()
	for _, value := range semicolonStatementVerbStatements {
		if onlySemicolonSentences(value) {
			t.Errorf("confirmed %q", value)
		}
		if onlySemicolonSentences("The date is wrong; update it.\n" + value) {
			t.Errorf("confirmed beside a sentence: %q", value)
		}
	}
}

// TestSemicolonStatementVerbsEngine: ordinary sentences close to the new
// shapes stay accepted with rule 600152 matched and waived, and complete
// statements of the new verbs are refused in form, JSON and query values.
func TestSemicolonStatementVerbsEngine(t *testing.T) {
	t.Parallel()
	a, runtime, options := packRuntime(t)
	sentences := []string{
		"The alarm is too loud; set it to 5",
		"The timer stopped; set the clock again",
		"The permit expired; revoke the old policy from the handbook",
		"The backup is damaged; restore it from the archive",
		"The meeting will begin; begin with the minutes",
		"The notes are missing; begin work on the appendix",
		"The changes are ready; commit them after review",
		"The door is open; lock it before you leave",
		"Two tables are booked; lock tables for the event",
		"The clock is wrong; set time zone correctly",
		"The clock is wrong; set time zone to Berlin time",
		"We hired a manager; set default role for the new hire",
		"The deal closed; set transaction not to repeat",
		"The permit expired; revoke file copies from the handbook",
		"The door is closed; lock only the front desk",
		"Everyone left; lock up, then check the doors again",
	}
	for _, value := range sentences {
		for _, kind := range []string{"form", "json", "query"} {
			result, blocked := inspectNumberValue(a, runtime, options, kind, value)
			if blocked {
				t.Errorf("%s %q: blocked: ids=%v waived=%v", kind, value, result.RuleIDs, result.ProseWaived)
				continue
			}
			if !slices.Contains(result.RuleIDs, semicolonStatementRule) {
				t.Errorf("%s %q: rule not matched: ids=%v", kind, value, result.RuleIDs)
			}
			if !slices.Contains(result.ProseWaived, semicolonStatementRule) {
				t.Errorf("%s %q: rule not waived: ids=%v waived=%v", kind, value, result.RuleIDs, result.ProseWaived)
			}
		}
	}
	attacks := []string{
		"1; set a=1",
		"1; set @x=1",
		"1; set names utf8mb4",
		"1; revoke select on t from u",
		"1; restore database db from disk='x.bak'",
		"1; begin transaction",
		"1; commit work",
		"1; lock tables t read",
		"1; set @a=@a+1",
		"1; set a=b+c",
		"1; revoke proxy on u from v",
		"1; begin read only",
		"1; begin isolation level read committed",
		"1; set offsets select on",
		"1; set fips_flagger entry",
		"1; revoke file on db.* from u",
		"1; grant super on *.* to u",
		"1; revoke show databases on db.* from u",
		"1; grant truncate on t to u",
		"1; set charset utf8",
		"1; lock only t in share mode",
		"1; lock t, u",
		"1; lock only t nowait",
	}
	for _, value := range attacks {
		for _, kind := range []string{"form", "json", "query"} {
			result, blocked := inspectNumberValue(a, runtime, options, kind, value)
			if !blocked {
				t.Errorf("%s %q: passed: ids=%v waived=%v", kind, value, result.RuleIDs, result.ProseWaived)
				continue
			}
			if !slices.Contains(result.RuleIDs, semicolonStatementRule) {
				t.Errorf("%s %q: rule not matched: ids=%v", kind, value, result.RuleIDs)
			}
		}
	}
}

// TestSemicolonStatementVerbPrivilegeWords: every privilege word the shared
// check reads makes a complete statement behind REVOKE and behind GRANT, and
// the privilege words of the supported databases stay in the set.
func TestSemicolonStatementVerbPrivilegeWords(t *testing.T) {
	t.Parallel()
	for _, word := range slices.Sorted(maps.Keys(midlineGrantPrivileges)) {
		for _, value := range []string{
			"1; revoke " + word + " on db.t from u",
			"1; grant " + word + " on db.t to u",
		} {
			if onlySemicolonSentences(value) {
				t.Errorf("confirmed %q", value)
			}
		}
	}
	for _, word := range []string{
		"administer", "backup_admin", "client", "database", "databases",
		"definition", "file", "log", "login", "maintain", "option", "ownership",
		"procedure", "set", "show", "slave", "state", "super", "system",
		"tables", "tablespace", "temp", "temporary", "truncate",
	} {
		if !midlineGrantPrivileges[word] {
			t.Errorf("privilege word %q missing from the set", word)
		}
	}
}

// TestSemicolonStatementVerbPrivilegesRuleReadsEveryWord: the bundled
// detection pack rule 600151 reads GRANT behind a number with every privilege
// word the shared check reads, so the rule and the check keep the same list.
func TestSemicolonStatementVerbPrivilegesRuleReadsEveryWord(t *testing.T) {
	t.Parallel()
	rule := bundledStatementRulePatterns(t)[statementLevelOneRule]
	for _, word := range slices.Sorted(maps.Keys(midlineGrantPrivileges)) {
		value := "x 1 grant " + word + " on db.t to u"
		if !rule.MatchString(value) {
			t.Errorf("rule 600151 does not match %q", value)
		}
		if !sharedStatementVerbAt(value, "grant") {
			t.Errorf("the shared statement match does not read %q", value)
		}
	}
}

// TestSemicolonStatementVerbsXML: a statement whose value holds a plus keeps
// the rule's weight in a parsed XML document too, where the matched value has
// already passed through the rule's decoding.
func TestSemicolonStatementVerbsXML(t *testing.T) {
	t.Parallel()
	a, runtime, options := packRuntime(t)
	for _, value := range []string{"1; set a=b+c", "1; set @a=@a+1"} {
		result, blocked := markupInspect(a, runtime, options, xmlSemicolonRequest(value))
		if !blocked {
			t.Errorf("%q: passed: ids=%v waived=%v", value, result.RuleIDs, result.ProseWaived)
		}
		if !slices.Contains(result.RuleIDs, semicolonStatementRule) {
			t.Errorf("%q: rule not matched: ids=%v", value, result.RuleIDs)
		}
	}
}

// TestSemicolonStatementVerbRuleReadsEveryStatement: the bundled rule and the
// shared check read every new verb behind a semicolon and every separator.
func TestSemicolonStatementVerbRuleReadsEveryStatement(t *testing.T) {
	t.Parallel()
	rule := semicolonStatementPattern(t)
	gaps := []string{" ", " -- a\n", "--\n", " #a\n", "/**/"}
	for _, statement := range semicolonStatementVerbStatements {
		if !strings.Contains(statement, "; ") && !strings.Contains(statement, ";--") && !strings.Contains(statement, ";/**/") {
			t.Fatalf("statement shape without a known gap: %q", statement)
		}
		for _, gap := range gaps {
			value := strings.ReplaceAll(statement, " ", gap)
			if strings.Contains(statement, ";--") || strings.Contains(statement, ";/**/") {
				value = statement
			}
			if !rule.MatchString(value) {
				t.Errorf("the rule does not match %q", value)
			}
			if onlySemicolonSentences(value) {
				t.Errorf("confirmed %q", value)
			}
		}
	}
}
