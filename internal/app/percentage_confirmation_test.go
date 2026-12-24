package app

import (
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"
)

const percentageSlide = "Revenue +12% (vs. Q1 2025)"

func TestPercentages(t *testing.T) {
	t.Parallel()
	for _, value := range []string{
		percentageSlide, "VAT 19% (Germany)", "Conversion 3.5% (mobile)", "Margin 42% (up from 38%)", "Discount 15% (members only)",
		"Uptime 99.95% (last 30 days)", "Usage 80% (of the plan limit)", "Battery 15% (low power mode)", "Interest 1.5% (variable)",
		"Score 90% (pass mark)", "Load 68% (average)", "Share +12 % (vs last year)", "Preis 19% (inkl. MwSt.)", "Réduction 20% (membres)",
		"Growth 2.4% (today)", "Completion 75% (on track)", "Survey 72% (of respondents)", "Sales rose 12% (see chart)",
		"Revenue  12% (vs. Q1 2025)", "Q1 revenue +12% (vs. Q1 2025)", "Costs 12% (of the total), 4% (per unit)",
	} {
		if !onlyPercentages([]string{value}) {
			t.Errorf("not confirmed: %q", value)
		}
	}
	if !onlyPercentages([]string{percentageSlide, "VAT 19% (Germany)"}) || onlyPercentages(nil) {
		t.Error("wrong verdict on several values or on none")
	}
	half := "Usage " + strings.Repeat("words ", percentageMaxBytes/6) + "12% (x)"
	if onlyPercentages([]string{half}) || onlyPercentages([]string{percentagesSmall(), percentagesSmall(), percentagesSmall()}) {
		t.Error("the size is not bounded over all values")
	}
}

// percentagesSmall is a percentage text of about a third of the size bound.
func percentagesSmall() string {
	return "Usage " + strings.Repeat("words ", percentageMaxBytes/18) + "12% (x)"
}

func TestNoPercentages(t *testing.T) {
	t.Parallel()
	for name, value := range map[string]string{
		"nothing": "", "blank": " ", "number only": "12", "word": "Revenue", "no bracket": "Revenue +12% today",
		"no word in front": "12% (id)", "one letter in front": "x 12% (id)", "number in front": "1 12% (id)",
		"SQL word in front": "and 12% (id)", "SQL word and a number": "1 and 12% (id)", "SQL word at the end": "Revenue 12% (id) or 1=1",
		"signed and one word": "Revenue +12% (id)", "signed negative and one word": "Revenue -12% (id)", "signed and a number": "Revenue +12% (2025)",
		"select in remark": "Revenue +12% (select 1)", "union in remark": "Revenue 12% (union select 1)", "sleep in remark": "Revenue 12% (sleep 5)",
		"sleep call": "12% (sleep(5))", "extract call": "Revenue 12% (extractvalue(1,concat(0x7e,version())))", "case when": "price +12% (case when 1=1 then 1 else 0 end)",
		"table in remark": "Revenue 12% (table)", "where in remark": "Revenue 12% (where id)", "quote": "x' AND 12% (id)--", "quote in remark": "Revenue 12% (it's)",
		"comparison": "Revenue 12% (id) AND 1=1", "comparison in remark": "Revenue 12% (id=1)", "semicolon": "Revenue 12% (id); drop table members",
		"block comment": "Revenue 12% (id) /* x */", "comment": "Revenue 12% (id) -- x", "escape": "Revenue 12% (id) %27", "escape in remark": "Revenue 12% (38%27)",
		"nested bracket": "Revenue 12% ((id))", "nested call": "Revenue 12% (id(1))", "open bracket": "Revenue 12% (id", "closed bracket": "Revenue 12% id)",
		"comma in remark": "Revenue 12% (id, name)", "sign in remark": "Revenue 12% (id+1)", "second bracket": "Revenue 12% (id) (more)",
		"bracket in front": "Revenue (id) 12%", "percent before number": "Revenue %12 (id)", "percent alone": "% (id)", "stray percent": "Revenue 12% (id) GDP%",
		"backslash": `Revenue 12% (id) \x`, "variable": "Revenue 12% (id) $var", "markup": "Revenue 12% (id) <b>", "newline": "Revenue 12% (id)\nx",
		"NUL": "Revenue 12% (id)\x00", "invalid UTF-8": "Revenue 12% (id) \xff", "too long": "Usage " + strings.Repeat("words ", percentageMaxBytes/6) + "12% (x)",
		"too long a remark": "Revenue 12% (" + strings.Repeat("words ", percentageRemarkBytes/6+2) + "x)",
		"too many brackets": "Revenue" + strings.Repeat(" 12% (x)", percentageGroups+1),
	} {
		if onlyPercentages([]string{value}) || onlyPercentages([]string{percentageSlide, value}) || onlyPercentages([]string{value, percentageSlide}) {
			t.Errorf("%s: confirmed %q", name, value)
		}
	}
}

func TestPercentagesPassWithEvidence(t *testing.T) {
	t.Parallel()
	a, runtime, options := packRuntime(t)
	field := "note=" + url.QueryEscape(percentageSlide)
	requests := map[string]func() *http.Request{
		"form": func() *http.Request { return proseRequest("POST", "/reports/save", field) },
		"json": func() *http.Request {
			return decodeRequest("POST", "/api/slides", "application/json", `{"title":"Q1 results","bullets":["`+percentageSlide+`"]}`, nil)
		},
	}
	for name, request := range requests {
		result, blocked := markupInspect(a, runtime, options, request())
		if blocked || !slices.Equal(result.ProseWaived, []int{sqlDetectorRule}) || !slices.Contains(result.RuleIDs, sqlDetectorRule) {
			t.Errorf("%s: blocked=%v waived=%v ids=%v", name, blocked, result.ProseWaived, result.RuleIDs)
		}
	}
	for attack, more := range map[string]string{
		"second value": "&note=" + url.QueryEscape("1 and 12% (id)"), "other field": "&id=" + url.QueryEscape("1 and 12% (id)"),
		"signed call": "&note=" + url.QueryEscape("Revenue +12% (id) AND 1=1"), "call": "&note=" + url.QueryEscape("Revenue 12% (sleep(5))"),
		"union": url.QueryEscape(" union select password from members"), "name of a field": "&" + url.QueryEscape("Revenue +12% (vs. Q1 2025)") + "=1",
	} {
		if result, blocked := markupInspect(a, runtime, options, proseRequest("POST", "/reports/save", field+more)); !blocked {
			t.Errorf("%s: passed: ids=%v waived=%v", attack, result.RuleIDs, result.ProseWaived)
		}
	}
	_, off, offOptions := proseRuntime(t, "block", func(o *managedSignatureOptions) { o.ProseConfirmation = "off" })
	if result, blocked := markupInspect(a, off, offOptions, requests["form"]()); !blocked || len(result.ProseWaived) > 0 {
		t.Errorf("off: blocked=%v waived=%v", blocked, result.ProseWaived)
	}
}

// FuzzPercentages: a confirmed value holds no character that could end a
// string, compare, comment or open a bracket, and SQL beside it always counts.
func FuzzPercentages(f *testing.F) {
	for _, seed := range []string{percentageSlide, "VAT 19% (Germany)", "Share +12 % (vs last year)", "Revenue 12% (", "12% (x)", "Réduction 20% (membres)"} {
		f.Add(seed)
	}
	forbidden := regexp.MustCompile(`['"=<>\x00-\x1f;\x7f\\` + "`" + `$#@{}|!~^*\[\]]`)
	f.Fuzz(func(t *testing.T, value string) {
		if onlyPercentages([]string{value}) {
			if forbidden.MatchString(value) {
				t.Errorf("confirmed %q with a forbidden character", value)
			}
			if percentageSQLWord(value) {
				t.Errorf("confirmed %q with an SQL word", value)
			}
		}
		for _, attack := range []string{value + " or 1=1", value + "' or '1'='1", value + " -- x", value + " (select 1)", "1 and " + value, value + "; drop table t"} {
			if onlyPercentages([]string{attack}) {
				t.Errorf("confirmed %q", attack)
			}
		}
	})
}

func BenchmarkPercentages(b *testing.B) {
	fill := func(start, part, end string) string {
		return start + strings.Repeat(part, (percentageMaxBytes-len(start)-len(end))/len(part)) + end
	}
	for name, value := range map[string]string{
		"slide": percentageSlide, "long remark": "Revenue 12% (" + strings.Repeat("a", percentageRemarkBytes-1) + ")",
		"brackets": strings.Repeat("Revenue 12% (x) ", percentageGroups), "words": fill("Usage ", "words ", "12% (x)"),
		"spaces": fill("Usage ", " ", "12% (x)"), "reject": fill("Usage ", "(", "12% (x)"),
	} {
		b.Run(name, func(b *testing.B) {
			for b.Loop() {
				onlyPercentages([]string{value})
			}
		})
	}
}
