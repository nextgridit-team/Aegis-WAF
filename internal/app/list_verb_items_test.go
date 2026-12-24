package app

import (
	"net/url"
	"slices"
	"strings"
	"testing"
)

const shortVerbNotes = "* Fix: login with a user name in capital letters (#1182)\n* Fix: wrong total in the cart (#1190, #1193)\n* Update translations"

func TestShortListItems(t *testing.T) {
	t.Parallel()
	for _, value := range []string{
		"* Update translations", "* Update dependencies", "* Update translations (de, fr)",
		"* Create account", "* Create invoice drafts", "* Create backup copy",
		"* Load more items", "* Drop off the keys at 9", "* Drop expired rows",
		"* Rename draft folder", "* Insert translations",
		"* Update translations\n* Create invoice drafts\n* Load more items",
		"- [x] Update dependencies\n- [ ] Create release notes (draft: Sam)",
		"Moving day:\n* Drop off the keys at 9\n* Delete the old alarm code",
		"+ Update translations", "1) Create account", "2. Drop expired rows", shortVerbNotes,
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

func TestNoShortListItems(t *testing.T) {
	t.Parallel()
	for name, value := range map[string]string{
		"/set":                 "* Update members set admin=1",
		"/set-lines":           "1.\nupdate members\nset admin=1",
		"/set-comma":           "* Update members, set admin=1",
		"/set-alias":           "3) update m set m.admin = 1 from members m",
		"/values":              "* Insert members values (1)",
		"/into":                "* Insert into members values (1)",
		"/insert-select":       "* Insert members select a from b",
		"/insert-default":      "* Insert members default values",
		"/insert-columns":      "* Insert members (a, b) values (1, 2)",
		"/table":               "* Create table x (a int)",
		"/temporary-table":     "* Create temporary table t (a int)",
		"/user":                "* Create user kim",
		"/index":               "* Create index on members",
		"/definer":             "* Create definer=root view v as select 1",
		"/or-replace":          "* Create or replace view v as select 1",
		"/drop-table":          "* Drop table members",
		"/drop-database":       "* Drop database members",
		"/drop-view":           "* Drop view v",
		"/load-data":           "* Load data infile '/etc/passwd' into table x",
		"/load-xml":            "* Load xml infile 'x' into table t",
		"/load-index":          "* Load index into cache t",
		"/rename-table":        "* Rename table a to b",
		"/rename-to":           "* Rename draft to folder",
		"/rename-to-behind":    "* Rename draft folder to archive",
		"/delete-from":         "* Delete from members where 1=1",
		"/delete-short":        "1; delete members",
		"/delete-where":        "* Delete members where id > 1",
		"/select-one":          "* Select 1",
		"/select-from":         "* Select secret from members",
		"/select-alias":        "* Select secret from members a",
		"/union":               "* 1 union all select a",
		"/alter":               "* Alter table users add column admin int",
		"/truncate":            "* Truncate members",
		"/desc":                "* Desc members",
		"/semicolon":           "* Update translations; drop table members",
		"/semicolon-create":    "* Create account; drop table members",
		"/comment-dash":        "* Update translations -- see notes",
		"/comment-block":       "* Update translations /* see notes */",
		"/no-marker":           "update translations",
		"/no-marker-set":       "update members set admin=1",
		"/label":               "1; update translations",
		"/slash-marker":        "/ Update translations",
		"/update-keyword":      "* Update table set a=1",
		"/update-paren-select": "* Update translations (select 1)",
		"/update-next-set":     "* Update translations\nset admin=1",
		"/update-tab-set":      "* Update translations\n\t set admin=1",
		"/insert-paragraph":    "* Insert translations\nthe records with values 1",
		"/rename-next-to":      "* Rename draft folder\n to archive",
	} {
		if onlyVerbItems(value) || onlyListItemVerbs(value) {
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

// TestShortListItemsFuzzShape checks that onlyListItemVerbs and onlyVerbItems
// keep a statement beside an item blocked; the fuzz target below widens this
// to arbitrary texts.
func TestShortListItemsFuzzShape(t *testing.T) {
	t.Parallel()
	for _, value := range []string{"* Update translations", "* Create account", "* Load more items", "* Drop off the keys at 9"} {
		for _, attack := range []string{value + "\n* Update members set a=1", value + "\n; drop table members", "1 update members set a=1\n" + value} {
			if onlyVerbItems(attack) {
				t.Errorf("confirmed %q", attack)
			}
		}
	}
}

func TestShortListItemsPassWithEvidence(t *testing.T) {
	t.Parallel()
	for _, value := range []string{"* Update translations", "* Create account", "* Load more items"} {
		result, blocked := structuredInspect(t, value, nil)
		if blocked || !slices.Equal(result.ProseWaived, []int{statementRule}) || !slices.Contains(result.RuleIDs, statementRule) {
			t.Errorf("%q: blocked=%v waived=%v ids=%v", value, blocked, result.ProseWaived, result.RuleIDs)
		}
		if result, blocked := structuredInspect(t, value, func(o *managedSignatureOptions) { o.ProseStructured = "off" }); !blocked || len(result.ProseWaived) > 0 {
			t.Errorf("%q off: blocked=%v waived=%v", value, blocked, result.ProseWaived)
		}
	}
	result, blocked := structuredInspect(t, shortVerbNotes, nil)
	if blocked || !slices.Equal(result.ProseWaived, []int{statementRule}) || !slices.Contains(result.RuleIDs, statementRule) {
		t.Errorf("notes: blocked=%v waived=%v ids=%v", blocked, result.ProseWaived, result.RuleIDs)
	}
	valid := "note=" + url.QueryEscape("* Update translations")
	for attack, more := range map[string]string{
		"same value":   url.QueryEscape("\n* Update members set admin=1"),
		"other field":  "&b=" + url.QueryEscape("* Update members set admin=1"),
		"second value": "&note=" + url.QueryEscape("* Update translations\n* Update members set admin=1"),
		"field name":   "&" + url.QueryEscape("* Update translations") + "=1",
	} {
		a, runtime, options := proseRuntime(t, "block", nil)
		if result, blocked := markupInspect(a, runtime, options, proseRequest("POST", "/notes", valid+more)); !blocked {
			t.Errorf("%s: passed: ids=%v waived=%v", attack, result.RuleIDs, result.ProseWaived)
		}
	}
}

// FuzzShortListItems: in a confirmed text, the shipped rule finds nothing
// beyond the judged verbs, and a statement beside an item is never confirmed.
func FuzzShortListItems(f *testing.F) {
	rule := statementPattern(f)
	for _, seed := range []string{shortVerbNotes, "* Update translations", "* Insert members values (1)", "1.\nupdate members\nset admin=1", "* Create or replace view v as select 1"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, value string) {
		if onlyListItemVerbs(value) || onlyVerbItems(value) {
			rest := []byte(strings.ReplaceAll(value, "+", " "))
			for _, verb := range statementVerb.FindAllSubmatchIndex(rest, -1) {
				copy(rest[verb[4]:verb[5]], "xxxxxx")
			}
			if found := rule.Find(rest); found != nil {
				t.Errorf("the rule also finds %q in %q", found, value)
			}
		}
		for _, attack := range []string{value + "\n* Update members set admin=1", value + "\n; drop table members", "1 update members set a=1\n" + value} {
			if onlyVerbItems(attack) {
				t.Errorf("confirmed %q", attack)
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
