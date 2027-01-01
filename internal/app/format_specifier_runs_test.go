package app

import (
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
)

// formatSpecifierRunRule is the detection pack rule for a directly-adjacent
// run of printf-style format specifiers in a request value.
const formatSpecifierRunRule = 600201

// formatSpecifierRunLengths and formatSpecifierRunLetters are the two lists
// the rule's specifier grammar is built from: every length spelling pairs
// with every conversion character, a positional index or not. The matrix
// test below generates its runs from these lists, so the lists are the
// shared specification of the pattern and the tests.
var formatSpecifierRunLengths = []string{
	"", "hh", "h", "ll", "l", "z", "j", "t", "L", "q", "w",
	"w8", "w16", "w32", "w64", "wf8", "wf16", "wf32", "wf64",
}

// formatSpecifierRunLetters holds every conversion character of the C-family
// set: the C letters, the errno, binary, wide-character and wide-string
// conversions POSIX and glibc read, and their historic-alias and
// counted-string letters.
var formatSpecifierRunLetters = []string{
	"d", "i", "o", "u", "x", "X", "e", "E", "f", "F", "g", "G", "a", "A",
	"c", "s", "p", "n", "m", "b", "B", "C", "S", "D", "O", "U", "Z",
}

// formatSpecifierRunMatrix returns a two-member run for every length
// spelling and conversion character, with and without a positional index,
// and runs that mix the members: the full cross product of the two lists
// above in both positional spellings, plus mixed runs that pair a member of
// one spelling with a member of another.
func formatSpecifierRunMatrix() []string {
	var values []string
	for _, length := range formatSpecifierRunLengths {
		for _, letter := range formatSpecifierRunLetters {
			values = append(values, "%"+length+letter+"%"+length+letter)
			values = append(values, "%1$"+length+letter+"%2$"+length+letter)
		}
		values = append(values,
			"%"+length+"d%n",
			"%n%"+length+"d",
			"%1$"+length+"f%2$s",
			"%"+length+"s%d",
			"%d%"+length+"s")
	}
	return values
}

// formatSpecifierRunAttacks are values that hold a directly-adjacent run of
// two or more printf-style conversion specifiers, in the spellings the rule
// reads: runs of read conversions, a write conversion behind them, widths,
// precisions, flags, positional indexes and length modifiers, argument-
// supplied widths and precisions, the locale flags and conversion and
// length characters of the wider C-family printf grammars, the
// wide-character, historic-alias and counted-string conversion characters
// of further C-family printf implementations — bare, behind a standard
// length modifier, behind the further length modifiers those
// implementations read, every length spelling with every conversion
// character including the pairings the C standard leaves undefined — the
// same spellings behind a positional index, and a run that reaches the rule
// percent-encoded and decodes to the spelling as written.
var formatSpecifierRunAttacks = []string{
	"note: %n%n%n overflow",
	"%x%x%x%x%x%x%n",
	"%p%p%p%p%p%p%p%p%p%p",
	"%s%s%s%s%s%s%s%s%s%s",
	"%.1998d%n",
	"%x%x%hn",
	"%1$d%2$s",
	"count: %d%d items",
	"%ld%ld",
	"%253a%25n",
	"%'d%'d%n",
	"%*d%*d%n",
	"%.*d%.*d%n",
	"%*2$d%*3$s",
	"%m%m",
	"% d% d%n",
	"%Id%Id%n",
	"%F%F%F",
	"%b%b%b",
	"%B%B%B",
	"%qd%qd%n",
	"%ws%ws%n",
	"%1$5d%2$5d",
	"%1$.3d%2$.2d",
	"%I64d%I64d%n",
	"%C%C%C",
	"%S%S%S",
	"%lC%lC",
	"%.2S%.2D",
	"%D%D%D",
	"%O%O%O",
	"%U%U%U",
	"%253a%lC",
	"%wS%wS",
	"%wC%wC",
	"%wZ%wZ",
	"%Z%Z%Z",
	"%hZ%hZ",
	"%lZ%lZ",
	"%w32d%w32d",
	"%w8x%w8x",
	"%w16d%w16d",
	"%w64u%w64u",
	"%wf32d%wf32d",
	"%d%w32n",
	"%w32n%w32n",
	"%-w32d%-w32d",
	"%*w16d%*w16d",
	"%.2w64x%.2w64x",
	"%1$C%1$C",
	"%1$S%1$S",
	"%1$m%1$m",
	"%1$F%1$F",
	"%1$b%1$b",
	"%1$B%1$B",
	"%1$d%2$C",
	"%1$C%2$d",
	"%1$5C%1$5C",
	"%1$.2S%1$.2S",
	"%1$'C%1$'C",
	"%1$*2$C%1$*2$C",
	"%251$C%251$C",
	"%253a%251$C",
	"%w32b%w32b",
	"%w32B%w32B",
	"%w8b%w8b",
	"%w16b%w16b",
	"%w64b%w64b",
	"%wf8b%wf8b",
	"%wf16B%wf16B",
	"%wf32b%wf32b",
	"%wf64B%wf64B",
	"%w32b%w32d",
	"%d%w64b",
	"%-w32b%-w32b",
	"%*w16b%*w16b",
	"%.2w64b%.2w64b",
	"%1$lb%2$lb",
	"%1$qd%2$qd",
	"%2$w32d%3$w32d",
	"%1$wf32d%2$wf32d",
	"%1$hhm%1$hhm",
	"%1$lZ%2$lZ",
	"%1$lb%2$w32d",
	"%1$d%2$lb",
	"%1$lb%2$d",
	"%1$.3lb%2$.3lb",
	"%1$5lb%2$5lb",
	"%1$'lb%2$'lb",
	"%1$*2$lb%1$*2$lb",
	"%251$lb%252$lb",
	"%1$w32b%1$w32b",
	"%1$wf32b%2$wf32b",
	"%1$w64b%d",
	"%1$w64C%1$w64C",
	"%1$w32S%2$w32S",
	"%1$w8S%1$w8S",
	"%1$w32m%1$w32m",
	"%1$wf64C%2$wf64C",
	"%1$wf8S%1$wf8S",
	"%1$w64F%1$w64F",
	"%w64C%w64C",
	"%w8S%w8S",
	"%w32m%w32m",
	"%w64F%w64F",
	"%wf64S%wf64S",
	"%-w64C%-w64C",
	"%.2w64S%.2w64S",
	"%1$5w64C%1$5w64C",
	"%1$*2$w64C%1$*2$w64C",
	"%1$w64C%1$w64b",
	"%d%w64S",
	// Every length spelling with every conversion character, with and
	// without a positional index, mixed into runs with other spellings,
	// and the pairings the C standard leaves undefined.
	"%w64f%w64f",
	"%1$w64f%2$w64e",
	"%w64s%w64s",
	"%w8f%w8f",
	"%w16g%w16g",
	"%w32a%w32a",
	"%w64E%w64E",
	"%wf64G%wf64G",
	"%wf8A%wf8A",
	"%w64p%w64p",
	"%w64c%w64c",
	"%1$w64c%1$w64c",
	"%wf16e%wf16e",
	"%w64e%d",
	"%d%w64s",
	"%1$w64f%2$d",
	"%qf%qf",
	"%hhe%hhe",
	"%Lg%Lg",
	"%w64D%w64D",
	"%1$w64D%1$w64D",
	"%w64Z%w64Z",
	"%1$D%1$D",
	"%1$O%1$O",
	"%1$U%1$U",
	"%1$Z%1$Z",
	"%qD%qD",
	"%253F%25n",
	"%2520F%2520F",
}

// formatSpecifierRunOrdinaryText is ordinary text with single percent signs
// and percent-adjacent letters: percentages in prose, a bare specifier with
// letters around it, SQL LIKE patterns with single and doubled percent
// escapes, format calls whose specifiers other text separates, and
// percent-encoded values the decoding resolves.
var formatSpecifierRunOrdinaryText = []string{
	"Retention = 95% next week and 88% now.",
	"Attendance was 89% (n=112) across the two days.",
	"Score = 94%; pass mark 80%.",
	"Uptime = 99.95% last month.",
	"Member discount = 15% off; the regular price stays the same.",
	"The survey closed with 63% of respondents (n=210) preferring the morning session.",
	"a 5%net gain and a 3%net loss",
	"Battery drain was 12% per hour at room temperature (sample=4 devices).",
	"width: 50%",
	"the wildcard text a%b matched few rows",
	"labels ending in 5%net or 3%loss keep passing",
	"Loaded %d of %d records so far",
	"logger.info(\"%s has %d items\", name, count)",
	"https%3A%2F%2Fexample.com%2Fpath",
	"a%20b%20c",
	// Ordinary text whose letters sit directly behind a percent sign in
	// the shapes the wider C-family grammars read as a specifier: each keeps
	// a single specifier separated from the next, so no adjacent run forms.
	"Battery fell 98% within an hour.",
	"Growth was 20% qoq this year.",
	"Usage hit 95% I/O and 88% idle.",
	"Roughly 5% below and 10% above target.",
	"margin: 20% q/q and 30% y/y",
	"10% d'énergie en plus",
	"a 5%Cost cut and a 3%Surplus after",
	"labels ending in 5%w32d or 3%w64u keep passing",
	"labels ending in 5%1$C or 3%1$S keep passing",
	"labels ending in 5%w32b or 3%w64b keep passing",
	"labels ending in 5%1$lb or 3%1$qd keep passing",
	"labels ending in 5%1$w32b or 3%1$wf64b keep passing",
	"labels ending in 5%w64C or 3%w32S keep passing",
	"labels ending in 5%1$w64C or 3%1$wf64S keep passing",
	"an alloy of 5% Zinc and 3% Zirconium",
	// Ordinary texts with percent signs: discounts, date formats, URL
	// encoding and CSS widths.
	"Save 25% today only; members save 30%.",
	"Offer ends 2027-01-15; VAT 19% included.",
	"Date filter: %Y-%m-%d and time %H:%M:%S",
	"Installed on %B %d, %Y at %I:%M %p",
	"Report generated with strftime pattern %d/%m/%Y %H:%M",
	"Last login: %a, %d %b %Y %H:%M:%S +0000",
	"q%3Dterm%26page%3D2%26sort%3Ddesc",
	"redirect%3Fnext%3D%252Fhome%252Findex",
	"width: 33.33%; margin: 10% auto; padding: 5% 10%",
	"grid-template-columns: 50% 50%",
	"Battery at 87% (charging), estimated 42% remaining tomorrow.",
	"Conversion rate improved 3.5% m/m and 12% y/y",
}

// formatSpecifierRunNestedEncodedText is URL text one percent-encoding
// layer deeper than the values the shared decoding resolves in place: the
// decoding opens the outer layer and leaves the inner escape text. A run
// whose every member is also spellable as a bare percent escape — a percent
// sign and two hexadecimal digits — carries no weight, so the leftover
// escape text passes like the encoded values the decoding resolves.
var formatSpecifierRunNestedEncodedText = []string{
	"https%253a%252f%252fexample.com%252fpath",
	"https%253A%252F%252Fexample.com%252Fpath",
	"filter%253d%253dactive%2526sort%253dasc",
}

// formatSpecifierRunRequests returns one request per placement for the
// value: a query parameter, a form field, a JSON body field, a multipart
// part, a cookie, both as the raw header text a client that does not encode
// cookie values sends it and percent-encoded, and a text/plain body a
// browser beacon sends.
func formatSpecifierRunRequests(t testing.TB, value string) []struct {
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
	text := beaconRequest(beaconType, value, nil)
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
		{"text body", text},
	}
}

// TestFormatSpecifierRunsRefused: a directly-adjacent run of two or more
// printf-style conversion specifiers is refused in every placement, with the
// detection pack rule in the rule IDs, with prose confirmation on (the
// default) and off.
func TestFormatSpecifierRunsRefused(t *testing.T) {
	t.Parallel()
	a, runtime, options := packRuntime(t)
	for _, value := range formatSpecifierRunAttacks {
		for _, request := range formatSpecifierRunRequests(t, value) {
			result, blocked := inspectAdvisory(t, a, runtime, options, request.r)
			if !blocked || !slices.Contains(result.RuleIDs, formatSpecifierRunRule) {
				t.Errorf("%q, %s: blocked=%v rules=%v waived=%v", value, request.name, blocked, result.RuleIDs, result.ProseWaived)
			}
			if slices.Contains(result.ProseWaived, formatSpecifierRunRule) {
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
	for _, value := range formatSpecifierRunAttacks {
		for _, request := range formatSpecifierRunRequests(t, value) {
			if _, blocked := inspectAdvisory(t, a, off, offOptions, request.r); !blocked {
				t.Errorf("%q, %s, prose off: passed", value, request.name)
			}
		}
	}
}

// TestFormatSpecifierRunMemberMatrixRefused: the generated cross product of
// the length and letter lists — every length spelling with every conversion
// character, a positional index or not, and runs that mix the members — is
// refused in every placement with the detection pack rule in the rule IDs.
// The lists are the shared specification the rule's pattern is built from,
// so a spelling the pattern drops fails here by name.
func TestFormatSpecifierRunMemberMatrixRefused(t *testing.T) {
	t.Parallel()
	a, runtime, options := packRuntime(t)
	for _, value := range formatSpecifierRunMatrix() {
		for _, request := range formatSpecifierRunRequests(t, value) {
			result, blocked := inspectAdvisory(t, a, runtime, options, request.r)
			if !blocked || !slices.Contains(result.RuleIDs, formatSpecifierRunRule) {
				t.Errorf("%q, %s: blocked=%v rules=%v waived=%v", value, request.name, blocked, result.RuleIDs, result.ProseWaived)
			}
			if slices.Contains(result.ProseWaived, formatSpecifierRunRule) {
				t.Errorf("%q, %s: rule weight left out: %v", value, request.name, result.ProseWaived)
			}
		}
	}
}

// TestFormatSpecifierRunsOrdinaryTextPasses: the close ordinary-text
// look-alikes keep passing in every placement, without the detection pack
// rule.
func TestFormatSpecifierRunsOrdinaryTextPasses(t *testing.T) {
	t.Parallel()
	a, runtime, options := packRuntime(t)
	for _, value := range formatSpecifierRunOrdinaryText {
		for _, request := range formatSpecifierRunRequests(t, value) {
			result, blocked := inspectAdvisory(t, a, runtime, options, request.r)
			if blocked || slices.Contains(result.RuleIDs, formatSpecifierRunRule) {
				t.Errorf("%q, %s: blocked=%v rules=%v", value, request.name, blocked, result.RuleIDs)
			}
		}
	}
}

// TestFormatSpecifierRunsSingleSpecifiersStayUncovered: a single specifier
// alone and specifiers separated by other text spell the same two characters
// as the percent signs of ordinary prose, and a specifier whose percent sign
// is followed by two hexadecimal digits is resolved by the shared percent
// decoding before the rule reads the value; both keep their recorded limit:
// the rule does not match them.
func TestFormatSpecifierRunsSingleSpecifiersStayUncovered(t *testing.T) {
	t.Parallel()
	a, runtime, options := packRuntime(t)
	for _, value := range []string{
		"note: %n overflow",
		"88%net worth",
		"%d items",
		"%n %n %n",
		"%%",
	} {
		for _, request := range formatSpecifierRunRequests(t, value) {
			result, _ := inspectAdvisory(t, a, runtime, options, request.r)
			if slices.Contains(result.RuleIDs, formatSpecifierRunRule) {
				t.Errorf("%q, %s: rule matched: %v", value, request.name, result.RuleIDs)
			}
		}
	}
	// A width a digit spells puts two hexadecimal digits behind the percent
	// sign, and the shared percent decoding resolves them before the rule
	// reads the value, so the raw spelling keeps its recorded limit in every
	// placement that hands the value over as written; the percent-encoded
	// spelling decodes to the run as written and keeps the weight.
	for _, value := range []string{"%9999d%n", "%08x%08x%08x"} {
		for _, request := range formatSpecifierRunRequests(t, value) {
			if request.name == "cookie encoded" {
				continue
			}
			result, _ := inspectAdvisory(t, a, runtime, options, request.r)
			if slices.Contains(result.RuleIDs, formatSpecifierRunRule) {
				t.Errorf("%q, %s: rule matched: %v", value, request.name, result.RuleIDs)
			}
		}
	}
	// A conversion or length character of the wider C-family grammars keeps
	// the same limit when digits lead the specifier — a width: those bytes
	// are percent-escape text with a letter behind it, so the member
	// carries no weight in any placement, including the one that hands the
	// value over with the outer layer still closed. The same limit holds
	// for the further length spellings behind a digit-led middle and for a
	// run whose every member is spellable as a bare percent escape.
	for _, value := range []string{"%3b%3b", "%3b%n", "%20b%20b", "%20B%20B", "%05b%05b", "%40m%40m", "%22qu%22qu", "%2B%2B", "%5D%5D", "%5S%5S", "%5Z%5Z", "%20w32d%20w32d", "%05wS%05wS", "%20w32b%20w32b", "%05w64b%05w64b", "%20w64f%20w64f", "%05w64e%05w64e", "%20w64C%20w64C", "%05w64S%05w64S"} {
		for _, request := range formatSpecifierRunRequests(t, value) {
			result, _ := inspectAdvisory(t, a, runtime, options, request.r)
			if slices.Contains(result.RuleIDs, formatSpecifierRunRule) {
				t.Errorf("%q, %s: rule matched: %v", value, request.name, result.RuleIDs)
			}
		}
	}
}

// TestFormatSpecifierRunsNestedEncodedTextPasses: URL text one
// percent-encoding layer deeper than the values the shared decoding
// resolves in place keeps passing in every placement that hands the value
// over where the decoding opens the outer layer, without the detection
// pack rule. The percent-encoded cookie placement hands the value over
// with the outer layer still closed; such a value keeps the recorded
// nested-text limit.
func TestFormatSpecifierRunsNestedEncodedTextPasses(t *testing.T) {
	t.Parallel()
	a, runtime, options := packRuntime(t)
	for _, value := range formatSpecifierRunNestedEncodedText {
		for _, request := range formatSpecifierRunRequests(t, value) {
			if request.name == "cookie encoded" {
				continue
			}
			result, blocked := inspectAdvisory(t, a, runtime, options, request.r)
			if blocked || slices.Contains(result.RuleIDs, formatSpecifierRunRule) {
				t.Errorf("%q, %s: blocked=%v rules=%v", value, request.name, blocked, result.RuleIDs)
			}
		}
	}
}

// formatSpecifierRunEncodedOrdinaryText is ordinary text that a client
// stores percent-encoded, the shape issue #1358 reports: an encoded space
// followed by an ordinary word (for example "a" before another encoded
// space and the next word), one-letter words, a number and unit, an umlaut
// sentence and an address carrying another address, a letter in quotation
// marks, a letter before an ellipsis or an emoji, and a single Latin letter
// inside Chinese, Japanese, Greek and Russian text. None of them is a
// format string.
var formatSpecifierRunEncodedOrdinaryText = []string{
	"This is a simple note",
	"Please send a copy to me",
	"I have a dog and a cat",
	"Add a discount code",
	"20 a day",
	"Grüße aus München",
	"next=https://example.com/search?q=This is a simple note",
	"The note is \"a…\" here",
	"Wait a… then go",
	"Note a😀 here",
	"文字a文字",
	"中文 a 中文",
	"かなaかな",
	"αaβ",
	"яaю",
}

// formatSpecifierRunPercentEncode encodes a value with percent escapes and
// %20 for spaces, as clients storing cookie values do.
func formatSpecifierRunPercentEncode(value string) string {
	return strings.ReplaceAll(url.QueryEscape(value), "+", "%20")
}

// formatSpecifierRunEncodedRequests returns the placements issue #1358
// names for an ordinary value: a cookie value encoded twice (a cookie value
// has no parser decoding before the rule's own decoding), a query value, a
// form field and a path segment encoded twice where a request parser
// decodes once before the rule reads the value, and a JSON document in a
// cookie.
func formatSpecifierRunEncodedRequests(t testing.TB, value string) []struct {
	name string
	r    *http.Request
} {
	t.Helper()
	twice := formatSpecifierRunPercentEncode(formatSpecifierRunPercentEncode(value))
	thrice := formatSpecifierRunPercentEncode(twice)
	document, e := json.Marshal(map[string]string{"note": value})
	if e != nil {
		t.Fatal(e)
	}
	jsonCookie := formatSpecifierRunPercentEncode(formatSpecifierRunPercentEncode(string(document)))
	return []struct {
		name string
		r    *http.Request
	}{
		{"cookie", decodeRequest("GET", "/notes", "", "", map[string]string{"Cookie": "note=" + twice})},
		{"query", decodeRequest("GET", "/notes?note="+thrice, "", "", nil)},
		{"form", decodeRequest("POST", "/notes", "application/x-www-form-urlencoded", "note="+thrice, nil)},
		{"path", decodeRequest("GET", "/files/"+thrice, "", "", nil)},
		{"json cookie", decodeRequest("GET", "/notes", "", "", map[string]string{"Cookie": "meta=" + jsonCookie})},
	}
}

// formatSpecifierRunLowercasePercentEncode encodes every byte with a
// lowercase hexadecimal percent escape, as some clients and proxies do.
func formatSpecifierRunLowercasePercentEncode(value string) string {
	const lowerHex = "0123456789abcdef"
	var b strings.Builder
	for i := 0; i < len(value); i++ {
		c := value[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
			c == '-' || c == '_' || c == '.' || c == '~' {
			b.WriteByte(c)
			continue
		}
		b.WriteByte('%')
		b.WriteByte(lowerHex[c>>4])
		b.WriteByte(lowerHex[c&15])
	}
	return b.String()
}

// TestFormatSpecifierRunsLowercaseHexDigitsPass: ordinary encoded text whose
// hexadecimal digits are lowercase keeps passing in a cookie value that
// reaches the rule one decoding layer down, with an encoded space or another
// escape before and after a one-letter word and with an ellipsis, an emoji,
// an umlaut sentence or a non-Latin sentence around it.
func TestFormatSpecifierRunsLowercaseHexDigitsPass(t *testing.T) {
	t.Parallel()
	a, runtime, options := packRuntime(t)
	for _, value := range []string{
		"Wait a… then go",
		"Note a😀 here",
		"Grüße aus München",
		"文字a文字",
		"The note is \"a…\" here",
	} {
		twice := formatSpecifierRunLowercasePercentEncode(formatSpecifierRunLowercasePercentEncode(value))
		request := decodeRequest("GET", "/notes", "", "", map[string]string{"Cookie": "note=" + twice})
		result, _ := inspectAdvisory(t, a, runtime, options, request)
		if slices.Contains(result.RuleIDs, formatSpecifierRunRule) {
			t.Errorf("%q, lowercase cookie: rule matched: %v", value, result.RuleIDs)
		}
	}
}

// TestFormatSpecifierRunsOrdinaryEncodedTextPasses: ordinary percent-encoded
// text whose complete percent escapes are followed by ordinary words keeps
// passing in the cookie, query, form and path placements, with prose
// confirmation on and off. Rule 600201 no longer reads an encoded space or
// another complete percent escape followed by a word as a format specifier.
func TestFormatSpecifierRunsOrdinaryEncodedTextPasses(t *testing.T) {
	t.Parallel()
	a, runtime, options := packRuntime(t)
	for _, value := range formatSpecifierRunEncodedOrdinaryText {
		for _, request := range formatSpecifierRunEncodedRequests(t, value) {
			result, blocked := inspectAdvisory(t, a, runtime, options, request.r)
			if blocked || slices.Contains(result.RuleIDs, formatSpecifierRunRule) {
				t.Errorf("%q, %s: blocked=%v rules=%v", value, request.name, blocked, result.RuleIDs)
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
	for _, value := range formatSpecifierRunEncodedOrdinaryText {
		for _, request := range formatSpecifierRunEncodedRequests(t, value) {
			if _, blocked := inspectAdvisory(t, a, off, offOptions, request.r); blocked {
				t.Errorf("%q, %s, prose off: blocked", value, request.name)
			}
		}
	}
}
