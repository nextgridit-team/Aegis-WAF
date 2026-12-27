package app

import (
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"testing"
)

// sqlTerminatorCommentRule is the detection pack rule for a SQL comment sign
// behind a statement terminator that closes a quoted value.
const sqlTerminatorCommentRule = 600180

// sqlTerminatorCommentAttacks are values whose quote is followed by the
// statement terminator and a SQL comment sign, in the spellings the rule
// reads: dashes, a hash sign or a block comment opener, behind a single or a
// double quote, with nothing, close-parens or white space between the quote
// and the terminator, the sign directly behind the terminator or a block
// comment opener behind white space, and a quote that follows an escaped
// quote inside the value (a doubled quote or a backslash-escaped quote).
var sqlTerminatorCommentAttacks = []string{
	"admin';-- ",
	"admin';--x",
	"admin';#",
	"admin';#x",
	"admin' ;-- ",
	`admin";-- `,
	`admin";#`,
	"admin';/*",
	"admin'; /*",
	"admin');-- ",
	"admin');#",
	"admin'));-- ",
	"admin');--x",
	"admin' );#",
	"it''s admin';-- ",
	"''admin';-- ",
	"a''b admin');-- ",
	"rock''n roll';-- ",
	"it\\' admin';-- ",
	"it\\'s admin';-- ",
	"a\"\"b admin\";-- ",
	"\"\"admin\";-- ",
	"it\\\" admin\";-- ",
}

// sqlTerminatorCommentOrdinaryText is ordinary text with a semicolon behind
// a closing quote: prose keeps white space between the terminator and the
// sign, quoted cookie values sit in front of a pair separator, names with
// apostrophes carry no terminator behind the quote, and prose with doubled
// quotes or contractions keeps its lone quotes.
var sqlTerminatorCommentOrdinaryText = []string{
	"he said 'no'; #tag",
	"he said 'no'; -- and left",
	"she said \"wait\"; #note",
	"name=O'Neil",
	"a=O'Neil; b=2",
	"theme='dark'",
	`theme="dark"; next=1`,
	"note=l'appart",
	"cart=9f8b7c6d5e4f; currency=EUR; locale=en-IE",
	`msg="a;b"`,
	"user=admin'",
	"admin' #spaced",
	"the '90s were great",
	"don't #tag",
	"she said ''no''; #tag",
	"quote=''; #note",
	"empty '' then text; #tag",
	"don't; #tag",
	"rock'n'roll'; #tag",
}

// sqlTerminatorCommentRequests returns one request per placement for the
// value: a query parameter, a form field, a JSON body field, a multipart
// part, and a cookie, both as the raw header text a client that does not
// encode cookie values sends it and percent-encoded, as a client that
// encodes it sends it.
func sqlTerminatorCommentRequests(t testing.TB, value string) []struct {
	name string
	r    *http.Request
} {
	t.Helper()
	escaped := url.QueryEscape(value)
	document, e := json.Marshal(map[string]string{"user": value, "pass": "x"})
	if e != nil {
		t.Fatal(e)
	}
	body := "user=" + escaped + "&pass=x"
	cookie := func(header string) *http.Request {
		return decodeRequest("GET", "/login?pass=x", "", "", map[string]string{"Cookie": header})
	}
	return []struct {
		name string
		r    *http.Request
	}{
		{"query", decodeRequest("GET", "/login?user="+escaped+"&pass=x", "", "", nil)},
		{"form", decodeRequest("POST", "/login", "application/x-www-form-urlencoded", body, nil)},
		{"json", decodeRequest("POST", "/api/login", "application/json", string(document), nil)},
		{"multipart", multipartField("b7", `form-data; name="user"`, value)},
		{"cookie raw", cookie("user=" + value)},
		{"cookie encoded", cookie("user=" + escaped)},
	}
}

// TestSQLTerminatorCommentSignsRefused: a quote that ends a value, followed
// by the statement terminator and a SQL comment sign, is refused in every
// placement, with the detection pack rule in the rule IDs, with prose
// confirmation on (the default) and off.
func TestSQLTerminatorCommentSignsRefused(t *testing.T) {
	t.Parallel()
	a, runtime, options := packRuntime(t)
	for _, value := range sqlTerminatorCommentAttacks {
		for _, request := range sqlTerminatorCommentRequests(t, value) {
			result, blocked := inspectAdvisory(t, a, runtime, options, request.r)
			if !blocked || !slices.Contains(result.RuleIDs, sqlTerminatorCommentRule) {
				t.Errorf("%q, %s: blocked=%v rules=%v waived=%v", value, request.name, blocked, result.RuleIDs, result.ProseWaived)
			}
			if slices.Contains(result.ProseWaived, sqlTerminatorCommentRule) {
				t.Errorf("%q, %s: rule weight left out: %v", value, request.name, result.ProseWaived)
			}
		}
	}
	set, e := bundledSignatureSet()
	if e != nil {
		t.Fatal(e)
	}
	pack, _ := bundledDetectionPack(t)
	offOptions := managedSignatureOptions{SetID: set.ID, Mode: "block", DetectionPack: true, Paranoia: 1, Threshold: 5, BodyLimit: 1 << 20, ProseConfirmation: "off"}
	off, offOptions, e := compilePackRuntime(t, set, offOptions, pack)
	if e != nil {
		t.Fatal(e)
	}
	if closer, ok := off.WAF.(interface{ Close() error }); ok {
		defer closer.Close()
	}
	for _, value := range sqlTerminatorCommentAttacks {
		for _, request := range sqlTerminatorCommentRequests(t, value) {
			if _, blocked := inspectAdvisory(t, a, off, offOptions, request.r); !blocked {
				t.Errorf("%q, %s, prose off: passed", value, request.name)
			}
		}
	}
}

// TestSQLTerminatorCommentOrdinaryTextPasses: the close ordinary-text
// look-alikes keep passing in every placement, without the detection pack
// rule.
func TestSQLTerminatorCommentOrdinaryTextPasses(t *testing.T) {
	t.Parallel()
	a, runtime, options := packRuntime(t)
	for _, value := range sqlTerminatorCommentOrdinaryText {
		for _, request := range sqlTerminatorCommentRequests(t, value) {
			result, blocked := inspectAdvisory(t, a, runtime, options, request.r)
			if blocked || slices.Contains(result.RuleIDs, sqlTerminatorCommentRule) {
				t.Errorf("%q, %s: blocked=%v rules=%v", value, request.name, blocked, result.RuleIDs)
			}
		}
	}
}

// TestSQLTerminatorCommentUncoveredShapesStayUncovered: a sign behind a
// quote that follows white space or one of the characters that open a
// quoted value in markup and structured text, a sign behind a backtick
// that closes a quoted identifier, and a hash sign or dashes behind white
// space after the terminator all read like ordinary text or belong to a
// spelling the class does not cover, and keep their recorded limit: the
// rule does not match them.
func TestSQLTerminatorCommentUncoveredShapesStayUncovered(t *testing.T) {
	t.Parallel()
	a, runtime, options := packRuntime(t)
	for _, value := range []string{
		"x=';-- ",
		"x:\";#",
		"x,';-- ",
		"x[';#",
		"x{';-- ",
		"x(';#",
		"x>';-- ",
		"user=';#note'",
		"admin`-- ",
		"admin`#",
		"admin`;-- ",
		"admin'];-- ",
	} {
		for _, request := range sqlTerminatorCommentRequests(t, value) {
			result, _ := inspectAdvisory(t, a, runtime, options, request.r)
			if slices.Contains(result.RuleIDs, sqlTerminatorCommentRule) {
				t.Errorf("%q, %s: rule matched: %v", value, request.name, result.RuleIDs)
			}
		}
	}
}
