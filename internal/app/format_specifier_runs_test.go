package app

import (
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"testing"
)

// formatSpecifierRunRule is the detection pack rule for a directly-adjacent
// run of printf-style format specifiers in a request value.
const formatSpecifierRunRule = 600201

// formatSpecifierRunAttacks are values that hold a directly-adjacent run of
// two or more printf-style conversion specifiers, in the spellings the rule
// reads: runs of read conversions, a write conversion behind them, widths,
// precisions, flags, positional indexes and length modifiers, argument-
// supplied widths and precisions, the locale flags and conversion and
// length characters of the wider C-family printf grammars, the
// wide-character, historic-alias and counted-string conversion characters
// of further C-family printf implementations — bare, behind a standard
// length modifier, behind the further length modifiers those
// implementations read — the C23 exact-width and fastest length spellings
// with the further conversion letters the C-family runtimes read behind
// them, the same spellings behind a positional index, a positional index with
// no length modifier for the conversion characters whose positional
// spelling the C-family runtimes read, and a run that reaches the rule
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
	// the same limit when digits lead the specifier — a width — and
	// behind a positional index that names no length modifier, for the
	// conversion characters whose positional spelling the C-family
	// runtimes reject: those bytes are percent-escape text with a letter
	// behind it, so the member carries no weight in any placement,
	// including the one that hands the value over with the outer layer still
	// closed. The conversion letters whose spelling those runtimes reject
	// behind the exact-width and fastest spellings keep the same limit,
	// with or without a positional index.
	for _, value := range []string{"%3b%3b", "%3b%n", "%20b%20b", "%20B%20B", "%05b%05b", "%40m%40m", "%22qu%22qu", "%2B%2B", "%3C%3C", "%5D%5D", "%5S%5S", "%1$D%1$D", "%1$O%1$O", "%1$U%1$U", "%12$U%12$U", "%5Z%5Z", "%1$Z%1$Z", "%20w32d%20w32d", "%05wS%05wS", "%20w32b%20w32b", "%05w64b%05w64b", "%1$w64D%1$w64D", "%1$w64O%1$w64O", "%1$w64U%1$w64U", "%1$w64Z%1$w64Z", "%w64D%w64D", "%w64Z%w64Z", "%20w64C%20w64C", "%05w64S%05w64S"} {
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
