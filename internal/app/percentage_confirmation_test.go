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
		percentageSlide, "Margin 42% (up from 38%)", "Discount 15% (members only)",
		"Uptime 99.95% (last 30 days)", "Battery 15% (low power mode)", "Score 90% (pass mark)",
		"Share +12 % (vs last year)", "Preis 19% (inkl. MwSt.)", "Réduction 20% (membres inscrits)",
		"Completion 75% (on track)", "Survey 72% (of respondents)", "Sales rose 12% (see chart)",
		"Progress 45% (3 of 7 steps)", "Fee 1.5% (per transaction)",
		"Revenue  12% (vs. Q1 2025)", "Q1 revenue +12% (vs. Q1 2025)", "Costs 12% (of the total), 4% (per unit)",
		"50% of users 20% (see chart)", "12% revenue 12% (see chart)",
	} {
		if !onlyPercentages([]string{value}) {
			t.Errorf("not confirmed: %q", value)
		}
	}
	if !onlyPercentages([]string{percentageSlide, "Battery 15% (low power mode)"}) || onlyPercentages(nil) {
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
		"unsigned and one word": "Revenue 12% (id)", "unsigned and a place": "VAT 19% (Germany)",
		"column and no sign": "uid 5%(balance)", "signed and one word": "Revenue +12% (id)", "signed negative and one word": "Revenue -12% (id)", "signed and a number": "Revenue +12% (2025)",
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
		"too many brackets": "Revenue" + strings.Repeat(" 12% (x y)", percentageGroups+1),
		"limit in remark":   "Usage 80% (of the plan limit)",
		"logical and":       "uid && 5%(balance)", "bitwise and": "uid & 5%(balance)", "divide": "uid / 5%(balance)",
		"subtract": "uid - 5%(balance)", "cast": "uid 5%(balance)::int", "json operator": "uid ? 5%(balance)",
		"colon operator": "uid : 5%(balance)", "order by": "uid order by 5%(balance)", "group by": "uid group by 5%(balance)",
		"limit before": "uid limit 5%(balance)", "like before": "uid like 5%(balance)", "in before": "uid in 5%(balance)",
		"is before": "uid is 5%(balance)", "is true behind": "uid && 5%(balance) is true",
		"like inside": "Revenue 5%(balance like id)", "is inside": "Revenue 5%(balance is id)", "and inside": "Revenue 5%(balance and id)",
		"order behind": "Revenue 5%(balance) order by 1", "limit behind": "Revenue 5%(balance) limit 1",
		"dotted remark": "Revenue 5%(balance.column)", "spaced dotted remark": "Revenue 5%(balance . column)",
		"colon in remark": "Revenue 12% (id: 3)", "question in remark": "Revenue 12% (is it high?)", "bang in remark": "Revenue 12% (high!)",
		"modulo in remark": "Revenue 12% (balance % 5%)", "modulo tight in remark": "Revenue 12% (balance%5)",
		"minus after": "Revenue 12% (vs Q1) - 1", "plus after": "Revenue 12% (vs Q1)+1", "minus in a word": "Revenue 12% (vs Q1) pre-tax",
		"trailing percent in text": "Revenue 12% (vs Q1) and 4%",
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

// TestPercentagesFoldedValues checks that the confirmation reads a folded
// image of the value of every rule match: a value whose folded image spells
// words SQL uses keeps the rule's weight, alone and beside a clean value in
// either order and as a document value, while folded spellings of ordinary
// words keep their waiver and the option still turns the whole exception
// off.
func TestPercentagesFoldedValues(t *testing.T) {
	t.Parallel()
	a, runtime, options := packRuntime(t)
	offApp, off, offOptions := proseRuntime(t, "block", func(o *managedSignatureOptions) { o.ProseConfirmation = "off" })
	// lowByteWords spells its text in characters whose code points end in the
	// ASCII letters of the text, which the engine's own decoding reads back.
	lowByteWords := func(text string) string {
		var b strings.Builder
		for _, r := range text {
			if r == ' ' {
				b.WriteByte(' ')
				continue
			}
			b.WriteRune(0x3000 | r)
		}
		return b.String()
	}
	for name, value := range map[string]string{
		"bold":           "Revenue 12% (vs Q1) 𝐬𝐞𝐥𝐞𝐜𝐭 𝐮𝐧𝐢𝐨𝐧 𝐩𝐚𝐬𝐬𝐰𝐨𝐫𝐝",
		"italic":         "Revenue 12% (vs Q1) 𝑠𝑒𝑙𝑒𝑐𝑡 𝑢𝑛𝑖𝑜𝑛 𝑝𝑎𝑠𝑠𝑤𝑜𝑟𝑑",
		"monospace":      "Revenue 12% (vs Q1) 𝚜𝚎𝚕𝚎𝚌𝚝 𝚞𝚗𝚒𝚘𝚗 𝚙𝚊𝚜𝚜𝚠𝚘𝚛𝚍",
		"fraktur":        "Revenue 12% (vs Q1) 𝔰𝔢𝔩𝔢𝔠𝔱 𝔲𝔫𝔦𝔬𝔫 𝔭𝔞𝔰𝔰𝔴𝔬𝔯𝔡",
		"script":         "Revenue 12% (vs Q1) 𝓈𝑒𝓁𝑒𝒸𝓉 𝓊𝓃𝒾ℴ𝓃 𝓅𝒶𝓈𝓈𝓌ℴ𝓇𝒹",
		"double-struck":  "Revenue 12% (vs Q1) 𝕤𝕖𝕝𝕖𝕔𝕥 𝕦𝕟𝕚𝕠𝕟 𝕡𝕒𝕤𝕤𝕨𝕠𝕣𝕕",
		"fullwidth":      "Revenue 12% (vs Q1) ｓｅｌｅｃｔ ｕｎｉｏｎ ｐａｓｓｗｏｒｄ",
		"sans-serif":     "Revenue 12% (vs Q1) 𝗌𝖾𝗅𝖾𝖼𝗍 𝗎𝗇𝗂𝗈𝗇 𝗉𝖺𝗌𝗌𝗐𝗈𝗋𝖉",
		"engine-decoded": "Revenue 12% (vs Q1) " + lowByteWords("select union password"),
	} {
		for label, query := range map[string]string{
			"single value":         url.QueryEscape(value),
			"after a clean value":  url.QueryEscape(percentageSlide) + "&note=" + url.QueryEscape(value),
			"before a clean value": url.QueryEscape(value) + "&note=" + url.QueryEscape(percentageSlide),
		} {
			request := proseRequest("POST", "/reports/save", "note="+query)
			if result, blocked := markupInspect(a, runtime, options, request); !blocked || !slices.Contains(result.RuleIDs, sqlDetectorRule) {
				t.Errorf("%s %s: passed: blocked=%v ids=%v waived=%v", name, label, blocked, result.RuleIDs, result.ProseWaived)
			}
		}
		if name == "bold" {
			request := decodeRequest("POST", "/api/slides", "application/json", `{"bullets":["`+value+`"]}`, nil)
			if result, blocked := markupInspect(a, runtime, options, request); !blocked || !slices.Contains(result.RuleIDs, sqlDetectorRule) {
				t.Errorf("%s as a document value: passed: blocked=%v ids=%v waived=%v", name, blocked, result.RuleIDs, result.ProseWaived)
			}
		}
	}
	for name, value := range map[string]string{
		"mathematical words": "Revenue 12% (vs Q1) 𝐬𝐞𝐞 𝐭𝐡𝐞 𝐬𝐮𝐦𝐦𝐚𝐫𝐲",
		"fullwidth words":    "Ｒｅｖｅｎｕｅ 12% (vs Q1)",
		"accented":           "Réduction 20% (membres inscrits)",
	} {
		request := proseRequest("POST", "/reports/save", "note="+url.QueryEscape(value))
		if result, blocked := markupInspect(a, runtime, options, request); blocked || !slices.Equal(result.ProseWaived, []int{sqlDetectorRule}) {
			t.Errorf("%s: blocked=%v ids=%v waived=%v", name, blocked, result.RuleIDs, result.ProseWaived)
		}
	}
	folded := "Revenue 12% (vs Q1) 𝐬𝐞𝐥𝐞𝐜𝐭 𝐮𝐧𝐢𝐨𝐧 𝐩𝐚𝐬𝐬𝐰𝐨𝐫𝐝"
	request := proseRequest("POST", "/reports/save", "note="+url.QueryEscape(folded))
	if result, blocked := markupInspect(offApp, off, offOptions, request); !blocked || len(result.ProseWaived) > 0 {
		t.Errorf("off: passed: blocked=%v ids=%v waived=%v", blocked, result.RuleIDs, result.ProseWaived)
	}
	// The grammar itself refuses the folded spelling of SQL words and keeps
	// accepting folded spellings of ordinary words.
	if onlyPercentages([]string{folded}) {
		t.Error("a folded spelling of SQL words is confirmed")
	}
	for _, value := range []string{"Revenue 12% (vs Q1) 𝐬𝐞𝐞 𝐭𝐡𝐞 𝐬𝐮𝐦𝐦𝐚𝐫𝐲", "Ｒｅｖｅｎｕｅ 12% (vs Q1)"} {
		if !onlyPercentages([]string{value}) {
			t.Errorf("folded ordinary words not confirmed: %q", value)
		}
	}
}

// TestPercentagesMatchedValues checks that the confirmation reads the value
// the rule matched on every match: a value whose form after the engine's
// transformations is not percentage text keeps the rule's weight, alone and
// beside a clean value in either order, while ordinary percentage texts,
// including ones the engine escapes before it decodes again, keep their
// waiver and the option still turns the whole exception off.
func TestPercentagesMatchedValues(t *testing.T) {
	t.Parallel()
	a, runtime, options := packRuntime(t)
	offApp, off, offOptions := proseRuntime(t, "block", func(o *managedSignatureOptions) { o.ProseConfirmation = "off" })
	fullwidth := "Revenue 12% (vs Q1) ｓｅｌｅｃｔ ｕｎｉｏｎ ｐａｓｓｗｏｒｄ"
	for name, query := range map[string]string{
		"single value":         url.QueryEscape(fullwidth),
		"after a clean value":  url.QueryEscape(percentageSlide) + "&note=" + url.QueryEscape(fullwidth),
		"before a clean value": url.QueryEscape(fullwidth) + "&note=" + url.QueryEscape(percentageSlide),
	} {
		request := proseRequest("POST", "/reports/save", "note="+query)
		if result, blocked := markupInspect(a, runtime, options, request); !blocked || !slices.Contains(result.RuleIDs, sqlDetectorRule) {
			t.Errorf("%s: passed: blocked=%v ids=%v waived=%v", name, blocked, result.RuleIDs, result.ProseWaived)
		}
	}
	request := proseRequest("POST", "/reports/save", "note="+url.QueryEscape(percentageSlide)+"&note="+url.QueryEscape(percentageSlide))
	if result, blocked := markupInspect(a, runtime, options, request); blocked || !slices.Equal(result.ProseWaived, []int{sqlDetectorRule}) {
		t.Errorf("clean pair: blocked=%v ids=%v waived=%v", blocked, result.RuleIDs, result.ProseWaived)
	}
	for name, value := range map[string]string{
		"accented": "Réduction 20% (membres inscrits)",
		"dash":     "Umsatz – 12% (vs. Q1 2025)",
	} {
		request := proseRequest("POST", "/reports/save", "note="+url.QueryEscape(value))
		if result, blocked := markupInspect(a, runtime, options, request); blocked || !slices.Equal(result.ProseWaived, []int{sqlDetectorRule}) {
			t.Errorf("%s: blocked=%v ids=%v waived=%v", name, blocked, result.RuleIDs, result.ProseWaived)
		}
	}
	request = proseRequest("POST", "/reports/save", "note="+url.QueryEscape(fullwidth))
	if result, blocked := markupInspect(offApp, off, offOptions, request); !blocked || len(result.ProseWaived) > 0 {
		t.Errorf("off: passed: blocked=%v ids=%v waived=%v", blocked, result.RuleIDs, result.ProseWaived)
	}
}

// TestPercentageOperatorsBlocked checks the operator, clause and separator
// shapes that use a percentage with a bracket and are refused on the default
// branch: each shape is blocked with the confirmation on and, as before the
// change, with the option off. The other operator shapes are covered by
// TestNoPercentages, where the check must not confirm them.
func TestPercentageOperatorsBlocked(t *testing.T) {
	t.Parallel()
	a, runtime, options := packRuntime(t)
	_, off, offOptions := proseRuntime(t, "block", func(o *managedSignatureOptions) { o.ProseConfirmation = "off" })
	for _, attack := range []string{
		"uid && 5%(balance)", "uid && 5%(balance) is true", "uid order by 5%(balance)",
		"uid 5%(balance)::int", "uid group by 5%(balance)", "uid limit 5%(balance)",
		"Revenue 5%(balance like id)", "Revenue 5%(balance is id)", "Revenue 5%(balance and id)",
		"Revenue 5%(balance) order by 1", "Revenue 5%(balance) limit 1", "Revenue 5%(balance) is true",
		"Revenue 5%(a.b)", "Revenue 5%(balance % 5%)",
	} {
		field := "note=" + url.QueryEscape(attack)
		request := func() *http.Request { return proseRequest("POST", "/reports/save", field) }
		if result, blocked := markupInspect(a, runtime, options, request()); !blocked {
			t.Errorf("%q passes with confirmation on: ids=%v waived=%v", attack, result.RuleIDs, result.ProseWaived)
		}
		if result, blocked := markupInspect(a, off, offOptions, request()); !blocked {
			t.Errorf("%q passes with confirmation off: ids=%v waived=%v", attack, result.RuleIDs, result.ProseWaived)
		}
	}
}

// TestPercentagesWordScripts checks that the confirmation reads the words
// of a value in the script they are written in: ordinary texts with a
// percentage in front of a bracket keep their waiver in every script of
// ordinary text, while a word that mixes scripts, or a word of one script
// that reads as a word SQL uses through letters that look like Latin ones,
// keeps the rule's weight, alone and beside a clean value in either order,
// and the option still turns the whole exception off.
func TestPercentagesWordScripts(t *testing.T) {
	t.Parallel()
	a, runtime, options := packRuntime(t)
	_, off, offOptions := proseRuntime(t, "block", func(o *managedSignatureOptions) { o.ProseConfirmation = "off" })
	for name, value := range map[string]string{
		"russian":  "Выручка 12% (по сравнению с первым кварталом)",
		"german":   "Einnahmen 12% (im Vergleich zu Q1)",
		"french":   "Revenus 12 % (par rapport au T1)",
		"turkish":  "Gelir 12% (önceki çeyreğe göre)",
		"greek":    "Έσοδα 12% (σε σχέση με το πρώτο τρίμηνο)",
		"arabic":   "الإيرادات 12% (مقارنة بالربع الأول)",
		"japanese": "対象となった 12% (前年 同期比)",
		"korean":   "수익 12% (전년 대비)",
	} {
		if !onlyPercentages([]string{value}) {
			t.Errorf("%s: not confirmed: %q", name, value)
		}
		if !onlyPercentages([]string{percentageSlide, value}) {
			t.Errorf("%s: not confirmed beside a clean value: %q", name, value)
		}
	}
	for name, value := range map[string]string{
		"word of mixed scripts":      "Revenue 12% (vs Q1) ѕеlect id from uѕer",
		"script word sql one":        "Revenue 12% (vs Q1) " + string([]rune{0x0441, 0x0430, 0x0455, 0x0435}),
		"script word sql two":        "Revenue 12% (vs Q1) ѕӏеер",
		"latin letter lookalike":     "Revenue 12% (vs Q1) ın",
		"mixed scripts in a remark":  "Revenue 12% (vs ѕеlect Q1)",
		"one word in another script": "収益 12% (前年同期比)",
	} {
		if onlyPercentages([]string{value}) || onlyPercentages([]string{percentageSlide, value}) {
			t.Errorf("%s: confirmed: %q", name, value)
		}
	}
	for name, value := range map[string]string{
		"russian": "Выручка 12% (по сравнению с первым кварталом)",
		"turkish": "Gelir 12% (önceki çeyreğe göre)",
	} {
		request := proseRequest("POST", "/reports/save", "note="+url.QueryEscape(value))
		if result, blocked := markupInspect(a, runtime, options, request); blocked || !slices.Equal(result.ProseWaived, []int{sqlDetectorRule}) {
			t.Errorf("%s: blocked=%v waived=%v ids=%v", name, blocked, result.ProseWaived, result.RuleIDs)
		}
	}
	attack := "Revenue 12% (vs Q1) ѕеlect id from uѕer"
	for label, query := range map[string]string{
		"single value":         url.QueryEscape(attack),
		"after a clean value":  url.QueryEscape(percentageSlide) + "&note=" + url.QueryEscape(attack),
		"before a clean value": url.QueryEscape(attack) + "&note=" + url.QueryEscape(percentageSlide),
	} {
		request := proseRequest("POST", "/reports/save", "note="+query)
		if result, blocked := markupInspect(a, runtime, options, request); !blocked || !slices.Contains(result.RuleIDs, sqlDetectorRule) {
			t.Errorf("%s: passed: blocked=%v ids=%v waived=%v", label, blocked, result.RuleIDs, result.ProseWaived)
		}
	}
	if result, blocked := markupInspect(a, off, offOptions, proseRequest("POST", "/reports/save", "note="+url.QueryEscape(attack))); !blocked || len(result.ProseWaived) > 0 {
		t.Errorf("off: passed: blocked=%v ids=%v waived=%v", blocked, result.RuleIDs, result.ProseWaived)
	}
}

// FuzzPercentages: a confirmed value holds no character that could end a
// string, compare, comment or open a bracket, and no operator or clause in
// front of or behind it is confirmed.
func FuzzPercentages(f *testing.F) {
	for _, seed := range []string{percentageSlide, "VAT 19% (Germany)", "Share +12 % (vs last year)", "Revenue 12% (", "12% (x)", "Réduction 20% (membres)"} {
		f.Add(seed)
	}
	forbidden := regexp.MustCompile(`['"=<>\x00-\x08\x0b\x0c\x0e-\x1f;\x7f\\` + "`" + `$#@{}|!~^*\[\]:?&/]`)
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
		for _, op := range []string{"&&", "&", "/", "-", ":", "?", "order by", "group by", "limit", "like", "in", "is"} {
			for _, attack := range []string{value + " " + op + " 1", "uid " + op + " " + value} {
				if onlyPercentages([]string{attack}) {
					t.Errorf("confirmed %q with operator %q beside it", attack, op)
				}
			}
		}
	})
}

func BenchmarkPercentages(b *testing.B) {
	fill := func(start, part, end string) string {
		return start + strings.Repeat(part, (percentageMaxBytes-len(start)-len(end))/len(part)) + end
	}
	for name, value := range map[string]string{
		"slide": percentageSlide, "long remark": "Revenue 12% (long remark " + strings.Repeat("a", percentageRemarkBytes-14) + ")",
		"brackets": strings.Repeat("Revenue 12% (x y) ", percentageGroups), "words": fill("Usage ", "words ", "12% (x y)"),
		"spaces": fill("Usage ", " ", "12% (x y)"), "reject": fill("Usage ", "(", "12% (x y)"),
		"percents": fill("Revenue 12% (x y) ", "1%", ""), "stray percents": strings.Repeat("1%", percentageMaxBytes/2),
	} {
		b.Run(name, func(b *testing.B) {
			for b.Loop() {
				onlyPercentages([]string{value})
			}
		})
	}
}
