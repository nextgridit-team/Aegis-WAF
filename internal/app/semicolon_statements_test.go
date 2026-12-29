package app

import (
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// Statements behind a semicolon (issue #602), part of structured text
// confirmation. The tests here mirror semicolon_verbs_test.go for the
// detection pack rule that reads a statement verb behind a semicolon.

// TestSemicolonStatements: values with a verb behind a semicolon are ordinary
// sentences when no text behind a semicolon begins a complete statement.
func TestSemicolonStatements(t *testing.T) {
	t.Parallel()
	for _, value := range []string{
		"The date is wrong; update it.", "Too old; drop it", "Two are empty; delete them!",
		"Good idea; create it?", "(if it is wrong; update it)", "Wrong; update it. The rest is fine",
		"Wrong;\nupdate it\nThanks", "Too old;drop it", "Too old; drop it; create another one",
		"Wrong; update it on Monday", "Wrong; update it when you can", "Too long; alter it by 2 cm",
		"Wrong; rename it to Moss", "Fine; load that again", "Missing; insert these please",
		"The hall is too small; select another room.", "The key is lost; insert the spare one.",
		"Wrong; alter the hem", "Old; update or drop it.",
		"New; create and edit the list", "Wrong; update\nit", "Wrong; select it; confirm",
		"Please log in; use the new password", "We agree; grant them a wish", "A+B is wrong; update+it.",
		"Héllo; update it.", "Check this; update it; then close the file", "a; update",
		"a; grant", "a; exec", "a; use", "a; waitfor", "a; select your plan", "1; grant\u00a0it",
		"The board met; grant temporary badges at the door", "Per the policy; grant show tickets to volunteers",
		"They decided; grant set menus to large groups",
	} {
		if !onlySemicolonSentences(value) {
			t.Errorf("not confirmed: %q", value)
		}
	}
	for name, value := range map[string]string{
		"no semicolon": "update it", "no verb": "a; b",
		"grant": "1; grant all on x to y", "grant privileges": "1; grant all privileges on db.t to x",
		"grant file": "1; grant file on db.* to u", "grant super": "1; grant super on *.* to u",
		"grant temporary tables":  "1; grant create temporary tables on db.* to u",
		"grant show databases":    "1; grant show databases on *.* to u",
		"grant replication slave": "1; grant replication slave on *.* to u",
		"grant truncate":          "1; grant truncate on t to u",
		"grant take ownership":    "1; grant take ownership on x to y",
		"grant grantees":          "1; grant all on db.* to u, v",
		"grant quoted host":       "1; grant all on x to 'u'@'h'",
		"grant unquoted host":     "1; grant all on x to u@h",
		"grant grantor clause":    "1; grant all on x to y as z",
		"grant identified":        "1; grant all on *.* to u identified by 'pw'",
		"grant server permission": "1; grant connect sql to login1",
		"grant change tracking":   "1; grant view change tracking on table::t to u",
		"grant grant option":      "1; grant grant option on db.* to u",
		"grant telemetry log":     "1; grant telemetry_log_admin on *.* to u",
		"grant password words":    "1; grant application password admin to u",
		"grant require clause":    "1; grant all on x to u require ssl",
		"grant require issuer":    "1; grant all on x to u require x509 issuer 'cn'",
		"grant granted by":        "1; grant all on x to u granted by root",
		"grant granted by group":  "1; grant all on x to u granted by group root",
		"grant role option":       "1; grant role to u with inherit true",
		"grant role option list":  "1; grant role to u with admin option, inherit false",
		"grant to group":          "1; grant role to group u",
		"grant behind a quote":    "x'); grant all on x to y", "grant attached": "1;grant all on x to y",
		"grant behind a line comment":      "1; -- a\ngrant -- a\nall -- a\non -- a\nx -- a\nto -- a\ny",
		"grant behind a bare line comment": "1;--\ngrant--\nall--\non--\nx--\nto--\ny",
		"grant behind a hash comment":      "1; #a\ngrant #a\nall #a\non #a\nx #a\nto #a\ny",
		"grant behind block comments":      "1;/**/grant/**/all/**/on/**/x/**/to/**/y",
		"grant behind a comment only":      "1; -- note\ngrant all on x to y",
		"alter with line comments":         "1;--\nalter--\ntable--\nusers--\nadd--\nx--\nint",
		"create with line comments":        "1;--\ncreate--\ntable--\nm--\n(id--\nint)",
		"truncate with hash comments":      "1; #a\ntruncate #a\ntable #a\nusers",
		"exec with block comments":         "1;/**/exec/**/sp_who",
		"exec with line comments":          "1;--\nexec--\nsp_who",
		"waitfor with block comments":      "1;/**/waitfor/**/delay/**/'0:0:5'",
		"use":                              "1; use master", "shutdown": "1; shutdown",
		"select star": "1; select * from t", "select with line comments": "1;--\nselect--\n*--\nfrom--\nt",
		"grant with a non-ASCII name": "1; grant all on x to yö",
		"second statement":            "1; grant all on x to y; update the docs",
		"behind a sentence":           "The date is wrong; grant all on x to y",
		"behind two sentences":        "a; update it. b; grant all on x to y",
		"encoded semicolon":           "1%3b grant all on x to y", "encoded text": "a; update it. See %0a",
		"plus signs": "1;+grant+all+on+x+to+y", "invalid UTF-8": "a; update it. See \xff",
	} {
		if onlySemicolonSentences(value) {
			t.Errorf("%s: confirmed %q", name, value)
		}
		if name == "no semicolon" || name == "no verb" || name == "no-break space" {
			continue
		}
		if onlySemicolonSentences("The date is wrong; update it.\n" + value) {
			t.Errorf("%s: confirmed beside a sentence", name)
		}
	}
	filler := strings.Repeat(" a", statementMaxBytes/2-10)
	if !onlySemicolonSentences("a; update it."+filler) || onlySemicolonSentences("a; update it."+filler+strings.Repeat(" ", 20)) {
		t.Error("the size is not bounded")
	}
}

// TestSemicolonStatementsPassWithEvidence: sentences with a verb behind a
// semicolon stay accepted with the rule's weight left out, and complete
// statements behind a semicolon are refused in form, JSON and query values.
func TestSemicolonStatementsPassWithEvidence(t *testing.T) {
	t.Parallel()
	a, runtime, options := packRuntime(t)
	for _, value := range []string{
		"The date is wrong; update it.", "Please log in; use the new password",
		"We agree; grant them a wish", "Héllo; update it.",
		"The board met; grant temporary badges at the door",
		"Per the policy; grant show tickets to volunteers",
	} {
		for _, kind := range []string{"form", "json", "query"} {
			result, blocked := inspectNumberValue(a, runtime, options, kind, value)
			if blocked {
				t.Errorf("%s %q: blocked: ids=%v waived=%v", kind, value, result.RuleIDs, result.ProseWaived)
				continue
			}
			if !slices.Contains(result.RuleIDs, semicolonStatementRule) {
				t.Errorf("%s %q: rule not matched: ids=%v", kind, value, result.RuleIDs)
				continue
			}
			if !slices.Contains(result.ProseWaived, semicolonStatementRule) {
				t.Errorf("%s %q: rule not waived: ids=%v waived=%v", kind, value, result.RuleIDs, result.ProseWaived)
			}
		}
	}
	for _, value := range []string{
		"1; grant all on x to y",
		"1; grant all privileges on db.t to x",
		"1; grant file on db.* to u",
		"1; grant super on *.* to u",
		"1; grant create temporary tables on db.* to u",
		"1; grant show databases on *.* to u",
		"1; grant replication slave on *.* to u",
		"1; grant truncate on t to u",
		"1; grant take ownership on x to y",
		"1; grant all on db.* to u, v",
		"1; grant all on x to 'u'@'h'",
		"1; grant all on x to u@h",
		"1; grant all on x to y as z",
		"1; grant all on *.* to u identified by 'pw'",
		"1; grant connect sql to login1",
		"1; grant view change tracking on table::t to u",
		"1; grant grant option on db.* to u",
		"1; grant telemetry_log_admin on *.* to u",
		"1; grant application password admin to u",
		"1; grant all on x to u require ssl",
		"1; grant all on x to u require x509 issuer 'cn'",
		"1; grant all on x to u granted by root",
		"1; grant all on x to u granted by group root",
		"1; grant role to u with inherit true",
		"1; grant role to u with admin option, inherit false",
		"1; grant role to group u",
		"1;grant all on x to y",
		"1; -- a\ngrant -- a\nall -- a\non -- a\nx -- a\nto -- a\ny",
		"1; #a\ngrant #a\nall #a\non #a\nx #a\nto #a\ny",
		"1;/**/grant/**/all/**/on/**/x/**/to/**/y",
		"1; -- note\ngrant all on x to y",
		"1;--\nalter--\ntable--\nusers--\nadd--\nx--\nint",
		"1;--\ncreate--\ntable--\nm--\n(id--\nint)",
		"1; #a\ntruncate #a\ntable #a\nusers",
		"1;/**/exec/**/sp_who",
		"1;--\nexec--\nsp_who",
		"1;/**/waitfor/**/delay/**/'0:0:5'",
		"1; use master",
		"1; select * from t",
		"1;--\nselect--\n*--\nfrom--\nt",
		"1; grant all on x to yö",
		"The date is wrong; grant all on x to y",
		"1%3b grant all on x to y",
		"1;+grant+all+on+x+to+y",
	} {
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
	// The weight of the rule is left out only with structured text
	// confirmation: with it off, an ordinary sentence is refused.
	for name, change := range map[string]func(*managedSignatureOptions){
		"structured off": func(o *managedSignatureOptions) { o.ProseStructured = "off" },
		"prose off":      func(o *managedSignatureOptions) { o.ProseConfirmation = "off" },
	} {
		if result, blocked := structuredInspect(t, "The date is wrong; update it.", change); !blocked || slices.Contains(result.ProseWaived, semicolonStatementRule) {
			t.Errorf("%s: blocked=%v waived=%v", name, blocked, result.ProseWaived)
		}
	}
}

// TestSemicolonStatementXMLStaysAccepted: an ordinary sentence in a parsed XML
// document keeps the rule's weight left out, and a statement behind a
// semicolon is refused. CRS 942350 refuses sentences with its own verbs in XML
// documents with no waiver, before and after this change; the sentences here
// name verbs that only the semicolon statement rule reads.
func TestSemicolonStatementXMLStaysAccepted(t *testing.T) {
	t.Parallel()
	a, runtime, options := packRuntime(t)
	for sentence, attack := range map[string]string{
		"Please log in; use the new password":              "1;/**/grant/**/all/**/on/**/x/**/to/**/y",
		"We agree; grant them a wish here":                 "1;--\nexec--\nsp_who",
		"Per the policy; grant show tickets to volunteers": "1; grant file on db.* to u",
	} {
		result, blocked := markupInspect(a, runtime, options, xmlSemicolonRequest(sentence))
		if blocked {
			t.Errorf("%q: blocked: ids=%v waived=%v", sentence, result.RuleIDs, result.ProseWaived)
		} else if !slices.Contains(result.RuleIDs, semicolonStatementRule) || !slices.Contains(result.ProseWaived, semicolonStatementRule) {
			t.Errorf("%q: rule not waived: ids=%v waived=%v", sentence, result.RuleIDs, result.ProseWaived)
		}
		if result, blocked := markupInspect(a, runtime, options, xmlSemicolonRequest(attack)); !blocked {
			t.Errorf("%q: passed: ids=%v waived=%v", attack, result.RuleIDs, result.ProseWaived)
		}
	}
}

// TestSemicolonStatementDeclaredSQLStaysAccepted: multi-statement SQL text in
// a field the operator declared as SQL keeps its request; the sql content type
// leaves out the weight of the pack's statement rules with the 942 family.
func TestSemicolonStatementDeclaredSQLStaysAccepted(t *testing.T) {
	t.Parallel()
	a, runtime, options := richTextRuntime(t, "block")
	declarations := []fieldDeclaration{{PathPrefix: "/heldout/declared", Location: "form", FieldName: "text", ContentType: "sql"}}
	value := "CREATE TABLE customers (id serial PRIMARY KEY, name text NOT NULL);\nINSERT INTO customers (name) VALUES ('Maria');"
	r := proseRequest("POST", "/heldout/declared", "text="+url.QueryEscape(value))
	if result, blocked, _ := a.declared(t, runtime, options, declarations, r); blocked {
		t.Errorf("declared SQL field blocked: ids=%v waived=%v", result.RuleIDs, result.ProseWaived)
	}
	// Without the declaration the same text is refused.
	r = proseRequest("POST", "/heldout/declared", "text="+url.QueryEscape(value))
	if result, blocked, _ := a.declared(t, runtime, options, nil, r); !blocked {
		t.Errorf("undeclared SQL text passed: ids=%v waived=%v", result.RuleIDs, result.ProseWaived)
	}
}

// semicolonStatementPattern returns the expression of the detection pack rule
// for statements behind a semicolon in the bundled pack.
func semicolonStatementPattern(t testing.TB) *regexp.Regexp {
	t.Helper()
	pack, _ := bundledDetectionPack(t)
	for _, content := range pack.Files {
		if !strings.Contains(string(content), "id:"+strconv.Itoa(semicolonStatementRule)+",") {
			continue
		}
		lines := strings.Split(string(content), "\n")
		for i, line := range lines {
			if !strings.HasPrefix(line, "SecRule ") || i+1 >= len(lines) {
				continue
			}
			at := strings.Index(line, `"@rx `)
			end := strings.LastIndex(line, `" \`)
			if at < 0 || end <= at+len(`"@rx `) {
				continue
			}
			return regexp.MustCompile(line[at+len(`"@rx `) : end])
		}
	}
	t.Fatal("semicolon statement rule not found in the bundled pack")
	return nil
}

// TestSemicolonRuleMatchesEveryCheckVerb: the bundled rule and the shared
// check read the same verbs behind a semicolon.
func TestSemicolonRuleMatchesEveryCheckVerb(t *testing.T) {
	t.Parallel()
	rule := semicolonStatementPattern(t)
	if !rule.MatchString(";update it") || rule.MatchString("update it") || rule.MatchString("a; updated files") {
		t.Fatal("the rule reads the wrong places")
	}
	gaps := []string{"", " ", "\n", "	", " -- a\n", "--\n", " #a\n", "/**/", " /*x*/ ", " -- a\n/*b*/\n"}
	for _, verb := range statementVerbsBehindSemicolon {
		for _, gap := range gaps {
			value := "1;" + gap + verb + " x"
			if rule.MatchString(value) != semicolonStatementVerb.MatchString(value) {
				t.Errorf("rule and check disagree on %q", value)
			}
			if !rule.MatchString(value) {
				t.Errorf("neither reads %q", value)
			}
		}
	}
	for _, value := range []string{"a; useful", "a; granty", "1; executing", "a;--\nupdates"} {
		if rule.MatchString(value) || semicolonStatementVerb.MatchString(value) {
			t.Errorf("read %q", value)
		}
	}
}

// TestSemicolonRuleReadsEveryStatement: the shared statement check reads the
// same text behind every semicolon the rule matches, so a complete statement
// never loses its weight.
func TestSemicolonRuleReadsEveryStatement(t *testing.T) {
	t.Parallel()
	rule := semicolonStatementPattern(t)
	statements := []string{
		"grant all on x to y", "alter table users add x int", "create table m (id int)",
		"truncate table users", "exec sp_who", "waitfor delay '0:0:5'", "use master",
		"select * from t", "shutdown", "drop table users", "delete from users where id=1",
	}
	gaps := []string{" ", " -- a\n", "--\n", " #a\n", "/**/"}
	for _, statement := range statements {
		for _, gap := range gaps {
			value := "1; " + strings.ReplaceAll(statement, " ", gap)
			if !rule.MatchString(value) {
				t.Errorf("the rule does not match %q", value)
			}
			if onlySemicolonSentences(value) {
				t.Errorf("confirmed %q", value)
			}
		}
	}
}

func BenchmarkSemicolonSentences(b *testing.B) {
	fill := func(part string) string { return strings.Repeat(part, (statementMaxBytes-2)/len(part)) }
	for name, value := range map[string]string{
		"sentence": "The date is wrong; update it.", "pronouns": fill("; update it."),
		"comments": fill(" -- a\ngrant"), "blocks": fill("/*x*/"), "blanks": "a;" + fill(" "),
		"semicolons": fill(";"), "text": fill("Some words. "),
	} {
		b.Run(name, func(b *testing.B) {
			for b.Loop() {
				onlySemicolonSentences(value)
			}
		})
	}
}

// xmlSemicolonRequest builds a request whose XML body holds one text.
func xmlSemicolonRequest(text string) *http.Request {
	replacer := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;")
	r := proseRequest("POST", "/api/notes", "<?xml version=\"1.0\"?><note><text>"+replacer.Replace(text)+"</text></note>")
	r.Header.Set("Content-Type", "application/xml")
	return r
}

var statementVerbsBehindSemicolon = []string{
	"alter", "backup", "begin", "commit", "create", "delete", "drop", "exec",
	"execute", "grant", "insert", "load", "lock", "merge", "rename", "restore",
	"revoke", "select", "set", "shutdown", "truncate", "union", "update", "use",
	"waitfor",
}
