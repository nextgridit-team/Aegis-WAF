package app

import (
	"net/url"
	"slices"
	"strings"
	"testing"
)

const shortVerbNotes = "* Fix: login with a user name in capital letters (#1182)\n* Fix: wrong total in the cart (#1190, #1193)\n* Update translations"

// shortListItemMarkers are the markers a verb can stand behind: bullets,
// which the check confirms, and numbered markers, which it never confirms.
var shortListItemMarkers = []string{"* ", "- ", "+ ", "1) ", "1. "}

// shortListItemAttacks are statements and statement fragments that have the
// shape of a short list item: the CREATE and DROP grammars of the supported
// databases, and a statement word behind the verb or further on its line
// (EXEC, SHUTDOWN, CREATE TABLE). None may pass behind any marker.
var shortListItemAttacks = []string{
	"drop certificate c1", "drop assembly a1", "drop symmetric key k1",
	"drop application role r1", "create clustered index i1 on users (id)",
	"create endpoint e1", "create unlogged table t1 (id int)",
	"drop tables users", "create virtual table t1 using fts5(x)",
	"create json relational duality view jv", "create availability group ag1",
	"create lockdown profile lp1", "create analytic view av1",
	"create attribute dimension ad1", "create private temporary table t1 (id int)",
	"create vector index vi1 on t1 (v)", "drop sensitivity classification sc1",
	"create catalog ct1", "create guaranteed restore point rp1",
	"create hierarchy h1", "create logical partition tracking",
	"drop data role dr1", "create inmemory join group jg1",
	"create iceberg table it1", "create mle env me1", "create pfile from spfile",
	"create pmem filestore pf1", "create true cache tc1",
	"create hybrid vector index hvi1 on t1 (v)", "create directive dir1",
	"create diskgroup dg1", "create controlfile reuse database db1",
	"create end user eu1", "create blockchain table t1 (a int)",
	"create immutable table t1 (a int)", "drop blockchain table t1",
	"create sharded table t1 (a int)", "create duplicated table t1 (a int)",
	"rename exec sp_who", "rename execute sp_help", "rename call p()",
	"rename use master", "rename drop certificate c1", "rename shutdown",
	"rename draft folder", "rename table a to b", "rename draft folder to archive",
	"create exec sp_who", "drop exec sp_who", "load exec sp_who",
	"update exec sp_who", "insert exec sp_who", "create shutdown x",
	"drop shutdown x", "load shutdown x", "update shutdown x",
	"insert shutdown x", "create account exec sp_who",
	"load more items exec sp_who", "drop off keys exec sp_who",
}

func TestShortListItems(t *testing.T) {
	t.Parallel()
	for _, value := range []string{
		"* Update translations", "* Update dependencies", "* Update translations (de, fr)",
		"* Create account", "* Create invoice drafts", "* Create backup copy",
		"* Load more items", "* Drop off the keys at 9", "* Drop expired rows",
		"* Insert translations",
		"* Update release notes", "* Update comment thread", "* Update lock file",
		"* Update change log", "* Update stop words", "* Update backup schedule",
		"* Update translations\n* Create invoice drafts\n* Load more items",
		"- [x] Update dependencies\n- [ ] Create release notes (draft: Sam)",
		"Moving day:\n* Drop off the keys at 9\n* Delete the old alarm code",
		"+ Update translations", "- Create account", "+ Drop expired rows", shortVerbNotes,
	} {
		if !onlyVerbItems(value) {
			t.Errorf("not confirmed: %q", value)
		}
	}
	if onlyVerbItems("") || onlyVerbItems("plain text") || onlyVerbItems("- a new list") {
		t.Error("a text without a verb must not be confirmed")
	}
	filler := strings.Repeat("a ", (statementMaxBytes-len("* Update translations"))/2)
	if !onlyVerbItems("* Update translations"+filler) || onlyVerbItems("* Update translations"+filler+"    ") {
		t.Error("the size is not bounded")
	}
	if onlyVerbItems("* Update translations\x00") || onlyVerbItems("* Update translations\u00e9") || onlyVerbItems("* Update translations\xff") {
		t.Error("control or non-ASCII bytes must not be confirmed")
	}
}

// TestShortListItemsRefused covers the forms the check must never confirm: a
// numbered marker in front of a verb or a statement, a statement from the
// CREATE and DROP grammars of the supported databases behind every marker,
// and a numbered line behind a valid item.
func TestShortListItemsRefused(t *testing.T) {
	t.Parallel()
	for _, value := range []string{
		"1) Create account", "2. Drop expired rows", "1) Update translations",
		"3) Load more items", "1. Create account", "2) Drop expired rows",
		"Moving day:\n1. Drop off the keys at 9\n2. Load more items",
		"* Update translations\n1. Create account", "* Update translations\n2) Load more items",
		"- Create account\n1) Load more items", shortVerbNotes + "\n1. Update dependencies",
	} {
		if onlyVerbItems(value) {
			t.Errorf("numbered marker: confirmed %q", value)
		}
	}
	for _, marker := range shortListItemMarkers {
		for _, shape := range shortListItemAttacks {
			if onlyVerbItems(marker + shape) {
				t.Errorf("%q: confirmed %q", marker, marker+shape)
			}
		}
	}
}

func TestNoShortListItems(t *testing.T) {
	t.Parallel()
	for name, value := range map[string]string{
		"/set":                      "* Update members set admin=1",
		"/set-lines":                "1.\nupdate members\nset admin=1",
		"/set-comma":                "* Update members, set admin=1",
		"/set-alias":                "3) update m set m.admin = 1 from members m",
		"/values":                   "* Insert members values (1)",
		"/into":                     "* Insert into members values (1)",
		"/insert-select":            "* Insert members select a from b",
		"/insert-default":           "* Insert members default values",
		"/insert-columns":           "* Insert members (a, b) values (1, 2)",
		"/table":                    "* Create table x (a int)",
		"/temporary-table":          "* Create temporary table t (a int)",
		"/user":                     "* Create user kim",
		"/index":                    "* Create index on members",
		"/definer":                  "* Create definer=root view v as select 1",
		"/or-replace":               "* Create or replace view v as select 1",
		"/drop-table":               "* Drop table members",
		"/drop-database":            "* Drop database members",
		"/drop-view":                "* Drop view v",
		"/load-data":                "* Load data infile '/etc/passwd' into table x",
		"/load-xml":                 "* Load xml infile 'x' into table t",
		"/load-index":               "* Load index into cache t",
		"/rename-item":              "* Rename draft folder",
		"/rename-item-dash":         "- rename draft folder",
		"/rename-item-plus":         "+ rename draft folder",
		"/rename-item-checkbox":     "- [ ] Rename draft folder",
		"/rename-table":             "* Rename table a to b",
		"/rename-to":                "* Rename draft to folder",
		"/rename-to-behind":         "* Rename draft folder to archive",
		"/delete-from":              "* Delete from members where 1=1",
		"/delete-short":             "1; delete members",
		"/delete-where":             "* Delete members where id > 1",
		"/select-one":               "* Select 1",
		"/select-from":              "* Select secret from members",
		"/select-alias":             "* Select secret from members a",
		"/union":                    "* 1 union all select a",
		"/alter":                    "* Alter table users add column admin int",
		"/truncate":                 "* Truncate members",
		"/desc":                     "* Desc members",
		"/semicolon":                "* Update translations; drop table members",
		"/semicolon-create":         "* Create account; drop table members",
		"/comment-dash":             "* Update translations -- see notes",
		"/comment-block":            "* Update translations /* see notes */",
		"/no-marker":                "update translations",
		"/no-marker-set":            "update members set admin=1",
		"/label":                    "1; update translations",
		"/slash-marker":             "/ Update translations",
		"/update-keyword":           "* Update table set a=1",
		"/update-paren-select":      "* Update translations (select 1)",
		"/update-next-set":          "* Update translations\nset admin=1",
		"/update-tab-set":           "* Update translations\n\t set admin=1",
		"/insert-paragraph":         "* Insert translations\nthe records with values 1",
		"/rename-next-to":           "* Rename draft folder\n to archive",
		"/verb-alone":               "* Update",
		"/create-verb-alone":        "* Create",
		"/update-verb-next":         "* Update\ndrop table members",
		"/create-verb-next":         "* Create\ndrop table members",
		"/create-verb-next-bullet":  "* Create\n+ drop table members",
		"/rename-verb-next":         "* Rename\ntable a to b",
		"/load-verb-next":           "* Load\ndata infile x",
		"/insert-verb-next":         "* Insert\nvalues (1)",
		"/create-account-next":      "* Create account\nDrop table members",
		"/update-account-next":      "* Update translations\ninsert members values (1)",
		"/rename-exec":              "* rename exec sp_who",
		"/rename-execute":           "* rename execute sp_help",
		"/rename-call":              "* rename call p()",
		"/rename-use":               "* rename use master",
		"/rename-drop-certificate":  "* rename drop certificate c1",
		"/rename-shutdown":          "* rename shutdown",
		"/rename-begin":             "* rename begin",
		"/create-exec":              "* create exec sp_who",
		"/drop-exec":                "* drop exec sp_who",
		"/load-exec":                "* load exec sp_who",
		"/update-exec":              "* update exec sp_who",
		"/insert-exec":              "* insert exec sp_who",
		"/create-account-exec":      "* create account exec sp_who",
		"/load-more-exec":           "* load more items exec sp_who",
		"/drop-off-exec":            "* drop off keys exec sp_who",
		"/create-blockchain":        "* Create blockchain table t1 (a int)",
		"/create-immutable":         "* Create immutable table t1 (a int)",
		"/drop-blockchain":          "* Drop blockchain table t1",
		"/create-sharded":           "* Create sharded table t1 (a int)",
		"/create-duplicated":        "* Create duplicated table t1 (a int)",
		"/rename-backup-database":   "* rename backup database x",
		"/rename-release-savepoint": "* rename release savepoint",
		"/rename-copy-from":         "* rename copy members from stdin",
	} {
		if onlyVerbItems(value) {
			t.Errorf("%s: confirmed %q", name, value)
		}
	}
	for name, attack := range map[string]string{
		"set":       "* Update members set admin=1",
		"drop":      "* Drop table members",
		"semicolon": "* Create account; drop table members",
	} {
		if onlyVerbItems("* Update translations\n"+attack) || onlyVerbItems(attack+"\n* Update translations") {
			t.Errorf("%s: confirmed beside a list item", name)
		}
	}
}

// TestShortListItemsFuzzShape checks that onlyVerbItems keeps a statement
// beside an item blocked; the fuzz target below widens this to arbitrary
// texts.
func TestShortListItemsFuzzShape(t *testing.T) {
	t.Parallel()
	for _, value := range []string{"* Update translations", "* Create account", "* Load more items", "* Drop off the keys at 9"} {
		for _, attack := range []string{value + "\n* Update members set a=1", value + "\n; drop table members", "1 update members set a=1\n" + value} {
			if onlyVerbItems(attack) {
				t.Errorf("confirmed %q", attack)
			}
		}
	}
	for _, shape := range shortListItemAttacks {
		for _, marker := range shortListItemMarkers {
			if onlyVerbItems(marker + shape) {
				t.Errorf("confirmed %q", marker+shape)
			}
		}
	}
}

// TestShortListItemsSharedDecision checks through the engine that a short list
// item is admitted by the shared statement decision and that a statement
// behind a marker or a number beside an item keeps its weight.
func TestShortListItemsSharedDecision(t *testing.T) {
	t.Parallel()
	a, runtime, options := structuredRuntime(t, nil)
	for _, value := range []string{
		"1 update members set a=1\n* Update translations",
		"1. drop table members\n* Create account",
		"* Update translations\n1. Create account",
	} {
		result, blocked := structuredInspectWith(a, runtime, options, value)
		if !blocked || slices.Contains(result.ProseWaived, statementRule) || slices.Contains(result.ProseWaived, statementLineRule) {
			t.Errorf("%q: blocked=%v waived=%v ids=%v", value, blocked, result.ProseWaived, result.RuleIDs)
		}
	}
	for _, value := range []string{"* Update translations", "- Update translations", "+ Update translations", "* Create account\n* Load more items"} {
		result, blocked := structuredInspectWith(a, runtime, options, value)
		if blocked || !slices.Equal(result.ProseWaived, []int{statementLineRule, statementRule}) {
			t.Errorf("%q: blocked=%v waived=%v ids=%v", value, blocked, result.ProseWaived, result.RuleIDs)
		}
	}
}

func TestShortListItemsNextLineRefused(t *testing.T) {
	t.Parallel()
	a, runtime, options := structuredRuntime(t, nil)
	for _, value := range []string{"* Update\ndrop table members", "* Create\n+ drop table members", "* Create account\nDrop table members"} {
		result, blocked := structuredInspectWith(a, runtime, options, value)
		if !blocked || slices.Contains(result.ProseWaived, statementRule) || slices.Contains(result.ProseWaived, statementLineRule) {
			t.Errorf("%q: blocked=%v waived=%v ids=%v", value, blocked, result.ProseWaived, result.RuleIDs)
		}
	}
}

// TestShortListItemsStatementWordRefused checks through the engine that an item
// whose object, or a word further on its line, can begin a statement stays
// blocked, behind every confirmed verb.
func TestShortListItemsStatementWordRefused(t *testing.T) {
	t.Parallel()
	a, runtime, options := packRuntime(t)
	for _, value := range []string{
		"* Rename draft folder", "- rename draft folder", "+ rename draft folder",
		"* rename exec sp_who", "+ rename shutdown", "* rename drop certificate c1", "* rename shutdown",
		"* rename use master", "* rename call p()", "* rename execute sp_help",
		"* create exec sp_who", "* drop exec sp_who", "* load exec sp_who",
		"* update exec sp_who", "* insert exec sp_who",
		"* create account exec sp_who", "* load more items exec sp_who",
		"* drop off keys exec sp_who", "* Create blockchain table t1 (a int)",
		"* Create immutable table t1 (a int)", "* Drop blockchain table t1",
	} {
		result, blocked := structuredInspectWith(a, runtime, options, value)
		if !blocked || slices.Contains(result.ProseWaived, statementRule) || slices.Contains(result.ProseWaived, statementLineRule) {
			t.Errorf("%q: blocked=%v waived=%v ids=%v", value, blocked, result.ProseWaived, result.RuleIDs)
		}
	}
}

func TestShortListItemsPassWithEvidence(t *testing.T) {
	t.Parallel()
	a, runtime, options := structuredRuntime(t, nil)
	offA, offRuntime, offOptions := structuredRuntime(t, func(o *managedSignatureOptions) { o.ProseStructured = "off" })
	for _, value := range []string{"* Update translations", "* Create account", "* Load more items"} {
		result, blocked := structuredInspectWith(a, runtime, options, value)
		if blocked || !slices.Equal(result.ProseWaived, []int{statementLineRule, statementRule}) || !slices.Contains(result.RuleIDs, statementRule) || !slices.Contains(result.RuleIDs, statementLineRule) {
			t.Errorf("%q: blocked=%v waived=%v ids=%v", value, blocked, result.ProseWaived, result.RuleIDs)
		}
		if result, blocked := structuredInspectWith(offA, offRuntime, offOptions, value); !blocked || len(result.ProseWaived) > 0 {
			t.Errorf("%q off: blocked=%v waived=%v", value, blocked, result.ProseWaived)
		}
	}
	result, blocked := structuredInspectWith(a, runtime, options, shortVerbNotes)
	if blocked || !slices.Equal(result.ProseWaived, []int{statementLineRule}) || !slices.Contains(result.RuleIDs, statementLineRule) {
		t.Errorf("notes: blocked=%v waived=%v ids=%v", blocked, result.ProseWaived, result.RuleIDs)
	}
	valid := "note=" + url.QueryEscape("* Update translations")
	markupA, markupRuntime, markupOptions := proseRuntime(t, "block", nil)
	for attack, more := range map[string]string{
		"same value":   url.QueryEscape("\n* Update members set admin=1"),
		"other field":  "&b=" + url.QueryEscape("* Update members set admin=1"),
		"second value": "&note=" + url.QueryEscape("* Update translations\n* Update members set admin=1"),
		"field name":   "&" + url.QueryEscape("* Update translations") + "=1",
	} {
		if result, blocked := markupInspect(markupA, markupRuntime, markupOptions, proseRequest("POST", "/notes", valid+more)); !blocked {
			t.Errorf("%s: passed: ids=%v waived=%v", attack, result.RuleIDs, result.ProseWaived)
		}
	}
}

// FuzzShortListItems: in a confirmed text, the shipped rule finds nothing
// beyond the judged verbs; a following line that starts with no bullet marker,
// and a verb behind any marker or number beside an item, are never confirmed.
func FuzzShortListItems(f *testing.F) {
	rule := statementPattern(f)
	for _, seed := range []string{shortVerbNotes, "* Update translations", "* Insert members values (1)", "1.\nupdate members\nset admin=1", "* Create or replace view v as select 1", "* Drop certificate c1", "1) drop assembly a1", "* create clustered index i1 on users (id)", "* Update", "* Create\ndrop table members", "* Create account\nDrop table members", "* Rename draft folder", "* rename exec sp_who", "* rename drop certificate c1", "* rename shutdown", "* Create blockchain table t1 (a int)", "* Create immutable table t1 (a int)", "* create account exec sp_who", "+ rename draft folder", "+ Update translations"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, value string) {
		if onlyVerbItems(value) {
			rest := []byte(strings.ReplaceAll(value, "+", " "))
			for _, verb := range statementVerb.FindAllSubmatchIndex(rest, -1) {
				at, end := statementVerbSpan(verb)
				for i := at; i < end; i++ {
					rest[i] = 'x'
				}
			}
			if found := rule.Find(rest); found != nil {
				t.Errorf("the rule also finds %q in %q", found, value)
			}
		}
		for _, attack := range []string{value + "\n* Update members set admin=1", value + "\n; drop table members", "1 update members set a=1\n" + value, value + "\n1. Create account"} {
			if onlyVerbItems(attack) {
				t.Errorf("confirmed %q", attack)
			}
		}
		for _, shape := range shortListItemAttacks {
			for _, marker := range shortListItemMarkers {
				if onlyVerbItems(marker+shape) || onlyVerbItems(value+"\n"+marker+shape) {
					t.Errorf("confirmed %q", marker+shape)
				}
			}
		}
	})
}

func BenchmarkShortListItems(b *testing.B) {
	fields := strings.Repeat("* Update translations (de, fr)\n", statementMaxBytes/32)
	for name, value := range map[string]string{
		"item":     "* Update translations",
		"multi":    "* Update translations\n* Create invoice drafts\n* Load more items",
		"at-limit": fields[:min(len(fields), statementMaxBytes)],
		"reject":   "* Update members set admin=1",
	} {
		b.Run(name, func(b *testing.B) {
			for b.Loop() {
				onlyVerbItems(value)
			}
		})
	}
}
