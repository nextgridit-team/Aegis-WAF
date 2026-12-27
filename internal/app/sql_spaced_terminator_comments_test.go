package app

import (
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"testing"
)

// sqlSpacedTerminatorCommentRule is the detection pack rule that scores a
// SQL comment sign behind white space after a statement terminator that
// closes a quoted value, on the argument and XML targets.
const sqlSpacedTerminatorCommentRule = 600190

// sqlCookieTerminatorCommentRule is the detection pack rule that scores the
// same shape on the cookie targets, read across pair boundaries and at the
// decoding depth the argument targets already read.
const sqlCookieTerminatorCommentRule = 600191

// sqlSpacedTerminatorCommentAttacks are values whose quote is followed by
// the statement terminator, optional white space, and a SQL comment sign:
// dashes, a hash sign or a block comment opener, behind a single or a double
// quote, with close-parens in front of the terminator, white space between
// the parens, white space between the terminator and the sign, and a quote
// that follows an escaped quote inside the value (a doubled quote or a
// backslash-escaped quote).
var sqlSpacedTerminatorCommentAttacks = []string{
	"admin'); --",
	"admin');#",
	"admin')); #",
	"admin')\n);-- ",
	"admin')\t); #",
	"admin' );--",
	"admin') ; --",
	"admin' ); #",
	"admin'))\n);#",
	"admin'\t; --",
	"admin'; --",
	"admin'; #",
	"admin';\t--",
	"admin';/*",
	"admin'; /*",
	"admin';--x",
	"'); --",
	"')); #",
	"';\t--",
	"it''s admin'; --",
	"''admin'); #",
	"a''b admin')); --",
	"rock''n roll'); #",
	"it\\'s admin'; #",
	"a\"\"b admin\"); --",
}

// sqlCookieTerminatorCommentHeaders are cookie header texts whose value
// carries the same shape: a value-leading quote directly behind the pair
// separator's equals sign, a mid-value quote, a close-paren run, or a quote
// that follows an escaped quote inside the pair, each followed by the
// terminator, optional white space and a comment sign, in a single pair or
// behind earlier pairs.
var sqlCookieTerminatorCommentHeaders = []string{
	"user=';-- ",
	"user=';#",
	"user='; --",
	"user=');--",
	"user =';-- ",
	"user=admin'; --",
	"user=admin'; #",
	"user=admin';\t--",
	"user=admin'); --",
	"user=admin')); #",
	"user=admin';--x",
	"a=1; user=';#",
	"theme='dark'; user=admin'; --",
	"user=it''s admin';-- ",
	"user='' admin';-- ",
	"user=it\\' admin'; --",
	"theme='dark'; user=it''s admin'; #",
}

// sqlCookieTerminatorCommentEncodedHeaders are cookie header texts whose
// quote and terminator are percent-encoded once or twice; the cookie targets
// read them at the decoding depth the argument targets already read.
var sqlCookieTerminatorCommentEncodedHeaders = []string{
	"user=" + url.QueryEscape("admin'; --"),
	"user=admin%27%3B%20--",
	"user=admin%2527%253B--%2520",
	"user=admin%2527%2529%253B%2520--%2520",
}

// sqlSpacedTerminatorCommentOrdinaryText is ordinary text with a terminator
// behind a quote: prose keeps white space between the terminator and the
// sign, quoted values sit in front of a pair separator, names with
// apostrophes carry no terminator behind the quote, and prose with doubled
// quotes or contractions keeps its lone quotes.
var sqlSpacedTerminatorCommentOrdinaryText = []string{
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
	"rock 'n' roll'; #x",
	"it's fine'; #tag",
	"where a='b'; -- comment",
	"url('x'); /* comment */",
	"she said ''no''; #tag",
	"quote=''; #note",
	"empty '' then text; #tag",
	"don't; #tag",
	"can't; #fail",
	"I simply can't; --really",
	"rock'n'roll'; #tag",
}

// sqlCookieTerminatorCommentOrdinaryHeaders are cookie header texts of
// ordinary traffic: prose inside a value, quoted values in front of a pair
// separator, multi-pair cookies, values with apostrophes, an open quote,
// a spaced sign without a terminator, a value that decodes twice into
// plain text, and prose with doubled quotes inside a value.
var sqlCookieTerminatorCommentOrdinaryHeaders = []string{
	"note=he said 'no'; #tag",
	"note=he said 'no'; -- and left",
	`theme="dark"; next=1`,
	"theme='dark'",
	"name=O'Neil",
	"a=O'Neil; b=2",
	"msg=\"a;b\"; next=1",
	"user=admin'",
	"user=admin' #spaced",
	"cart=9f8b7c6d5e4f; currency=EUR; locale=en-IE",
	"ref=%252Fproduct%252Fx",
	"lang=en-US",
	"note=she said ''no''; #tag",
	"note=rock'n'roll'; #tag",
}

// sqlSpacedTerminatorCommentRequests returns one request per placement for
// the value: a query parameter, a form field, a JSON body field, a multipart
// part, and a cookie, both as the raw header text a client that does not
// encode cookie values sends it and percent-encoded, as a client that
// encodes it sends it.
func sqlSpacedTerminatorCommentRequests(t testing.TB, value string) []struct {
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

// sqlSpacedTerminatorCommentCookieRequests returns one request per recorded
// cookie header text.
func sqlSpacedTerminatorCommentCookieRequests(header string) *http.Request {
	return decodeRequest("GET", "/login?pass=x", "", "", map[string]string{"Cookie": header})
}

// sqlSpacedTerminatorCommentRules reports whether either new rule matched.
func sqlSpacedTerminatorCommentMatched(result managedSignatureResult) bool {
	return slices.Contains(result.RuleIDs, sqlSpacedTerminatorCommentRule) ||
		slices.Contains(result.RuleIDs, sqlCookieTerminatorCommentRule)
}

// TestSQLSpacedTerminatorCommentSignsRefused: a quote that ends a value,
// followed by the statement terminator, optional white space and a SQL
// comment sign, is refused in every placement, with a detection pack rule in
// the rule IDs, with prose confirmation on (the default) and off.
func TestSQLSpacedTerminatorCommentSignsRefused(t *testing.T) {
	t.Parallel()
	a, runtime, options := packRuntime(t)
	for _, value := range sqlSpacedTerminatorCommentAttacks {
		for _, request := range sqlSpacedTerminatorCommentRequests(t, value) {
			result, blocked := inspectAdvisory(t, a, runtime, options, request.r)
			if !blocked || !sqlSpacedTerminatorCommentMatched(result) {
				t.Errorf("%q, %s: blocked=%v rules=%v waived=%v", value, request.name, blocked, result.RuleIDs, result.ProseWaived)
			}
			if slices.Contains(result.ProseWaived, sqlSpacedTerminatorCommentRule) ||
				slices.Contains(result.ProseWaived, sqlCookieTerminatorCommentRule) {
				t.Errorf("%q, %s: rule weight left out: %v", value, request.name, result.ProseWaived)
			}
		}
	}
	for _, header := range append(slices.Clone(sqlCookieTerminatorCommentHeaders), sqlCookieTerminatorCommentEncodedHeaders...) {
		result, blocked := inspectAdvisory(t, a, runtime, options, sqlSpacedTerminatorCommentCookieRequests(header))
		if !blocked || !slices.Contains(result.RuleIDs, sqlCookieTerminatorCommentRule) {
			t.Errorf("%q, cookie header: blocked=%v rules=%v waived=%v", header, blocked, result.RuleIDs, result.ProseWaived)
		}
		if slices.Contains(result.ProseWaived, sqlCookieTerminatorCommentRule) {
			t.Errorf("%q, cookie header: rule weight left out: %v", header, result.ProseWaived)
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
	for _, value := range sqlSpacedTerminatorCommentAttacks {
		request := decodeRequest("POST", "/login", "application/x-www-form-urlencoded", "user="+url.QueryEscape(value)+"&pass=x", nil)
		if _, blocked := inspectAdvisory(t, a, off, offOptions, request); !blocked {
			t.Errorf("%q, prose off: passed", value)
		}
	}
	for _, header := range sqlCookieTerminatorCommentHeaders {
		if _, blocked := inspectAdvisory(t, a, off, offOptions, sqlSpacedTerminatorCommentCookieRequests(header)); !blocked {
			t.Errorf("%q, cookie header, prose off: passed", header)
		}
	}
}

// TestSQLSpacedTerminatorCommentOrdinaryTextPasses: the close ordinary-text
// look-alikes keep passing in every placement and as cookie header texts,
// without the new detection pack rules.
func TestSQLSpacedTerminatorCommentOrdinaryTextPasses(t *testing.T) {
	t.Parallel()
	a, runtime, options := packRuntime(t)
	for _, value := range sqlSpacedTerminatorCommentOrdinaryText {
		for _, request := range sqlSpacedTerminatorCommentRequests(t, value) {
			result, blocked := inspectAdvisory(t, a, runtime, options, request.r)
			if blocked || sqlSpacedTerminatorCommentMatched(result) {
				t.Errorf("%q, %s: blocked=%v rules=%v", value, request.name, blocked, result.RuleIDs)
			}
		}
	}
	for _, header := range sqlCookieTerminatorCommentOrdinaryHeaders {
		result, blocked := inspectAdvisory(t, a, runtime, options, sqlSpacedTerminatorCommentCookieRequests(header))
		if blocked || slices.Contains(result.RuleIDs, sqlCookieTerminatorCommentRule) {
			t.Errorf("%q, cookie header: blocked=%v rules=%v", header, blocked, result.RuleIDs)
		}
	}
}

// TestSQLSpacedTerminatorCommentUncoveredShapesStayUncovered: a sign behind
// a quote that follows one of the characters that open a quoted value in
// markup and structured text, a sign behind a backtick that closes a quoted
// identifier, a bracket close between the quote and the terminator, the
// empty quoted string, and a value whose earlier benign quote stands in
// front of the shape all read like ordinary text or belong to spellings
// this class does not read, and keep their recorded limit in the argument
// placements: the rules do not match them. A value whose quote and
// terminator stay percent-encoded in the JSON and multipart argument
// placements stays unread at those placements' decoding depth, and a cookie
// pair whose value carries an earlier quote, a backtick, a bracket close or
// the empty quoted string keeps the same limits.
func TestSQLSpacedTerminatorCommentUncoveredShapesStayUncovered(t *testing.T) {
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
		"admin`;-- ",
		"admin'];-- ",
		"'';-- ",
		"it's admin'); --",
	} {
		for _, request := range sqlSpacedTerminatorCommentRequests(t, value) {
			if request.name == "cookie raw" || request.name == "cookie encoded" {
				continue
			}
			result, _ := inspectAdvisory(t, a, runtime, options, request.r)
			if sqlSpacedTerminatorCommentMatched(result) {
				t.Errorf("%q, %s: rule matched: %v", value, request.name, result.RuleIDs)
			}
		}
	}
	for _, value := range []string{"admin%2527%253B--%2520"} {
		for _, request := range sqlSpacedTerminatorCommentRequests(t, value) {
			if request.name != "json" && request.name != "multipart" {
				continue
			}
			result, _ := inspectAdvisory(t, a, runtime, options, request.r)
			if sqlSpacedTerminatorCommentMatched(result) {
				t.Errorf("%q, %s: rule matched: %v", value, request.name, result.RuleIDs)
			}
		}
	}
	for _, header := range []string{
		"user=admin`;-- ",
		"user=admin'];-- ",
		"user='';-- ",
		"user=it's admin'; --",
		"user ';--",
	} {
		result, _ := inspectAdvisory(t, a, runtime, options, sqlSpacedTerminatorCommentCookieRequests(header))
		if sqlSpacedTerminatorCommentMatched(result) {
			t.Errorf("%q, cookie header: rule matched: %v", header, result.RuleIDs)
		}
	}
}
