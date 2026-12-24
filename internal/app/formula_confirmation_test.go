package app

import (
	"net/url"
	"slices"
	"strings"
	"testing"
)

const conditionalFormula = `=IF(C2>1000,"check","ok")`

func TestFormulas(t *testing.T) {
	t.Parallel()
	for _, value := range []string{
		conditionalFormula, `=if(a1=1,1,0)`, `=IF(A1="", "", A1/B1)`, `=IF(A1>0;"ja";"nein")`, "=IF(A1>0,\r\n\t1,\n0)", `=IF(A1>1,,0)`, `=IF(A1>1,)`, `=IF(A1<>B1,IF(A1>=B1,2,1),"")`, `=NOW()`, `=(A1+B1)/2`, `=-A1^2`, `=1- -1`,
		`=$A$1*10%`, `=A1%+1`, `=SUM(A1:$B$9,C:C,Plan!D4:E5)`, `=ROUND(IF(A1>100,A1*0.95,A1),2)`, `=A1&" days left"`, `=IF(A1,"5 % off!","x-y - z")`, `=IF(TRUE,1,0)`, `=MID(A1,1,2)`, `=IF(A1>1,"Größe","東京")`,
	} {
		if !isFormula(value) {
			t.Errorf("not a formula: %q", value)
		}
	}
	if !onlyFormulas([]string{conditionalFormula, "=A1"}) || onlyFormulas(nil) {
		t.Error("wrong verdict on several values or on none")
	}
	if half := "=A1" + strings.Repeat("+A1", formulaMaxBytes/6); !onlyFormulas([]string{half}) || onlyFormulas([]string{half, half, "=A1"}) {
		t.Error("the size is not bounded over all values")
	}
	if nested := func(n int) string { return "=" + strings.Repeat("(", n) + "1" + strings.Repeat(")", n) }; !isFormula(nested(formulaMaxDepth)) || isFormula(nested(formulaMaxDepth+1)) {
		t.Error("the depth is not bounded")
	}
}

func TestOtherExpressionsCount(t *testing.T) {
	t.Parallel()
	for name, value := range map[string]string{
		"no equals sign": "IF(1=1,1,0)", "text before": "1=IF(A1>1,1,0)", "space before": " =IF(A1>1,1,0)", "empty": "=", "second sign": "==A1", "two operators": "=A1>>B1", "operator at the end": "=A1+",
		"unknown function": "=IF(1=1,SLEEP(5),0)", "user": "=IF(USER()>1,1,0)", "loads data": `=WEBSERVICE("x")`, "space before the bracket": "=IF (A1>1,1,0)", "function on a sheet": "=Plan!IF(A1,1,0)",
		"column": "=IF(password>1,1,0)", "column on a sheet": "=Plan!password", "qualified column": "=IF(u.id>1,1,0)", "long cell": "=ABCD1", "variable": "=IF(@a1>1,1,0)", "hexadecimal": "=0x41", "exponent": "=1e5", "second point": "=1.5.2", "logical value and more": "=TRUEX",
		"subquery": "=IF(1=1,(SELECT 1),0)", "case": "=(CASE WHEN 1=1 THEN 1 END)", "union": "=IF(A1>1,1,0) union select 1", "second value": "=A1 B1", "open bracket": "=IF(1=1,1,0", "closed twice": "=IF(1=1,1,0)) or (1=1", "empty brackets": "=()", "bracket behind a value": "=1(2)", "sign alone": "=SUM(-)", "sign before a comma": "=SUM(-,1)", "letters behind a cell": "=A1x", "comma in brackets": "=(A1,B1)", "comma outside": "=A1,B1", "operator before a comma": "=IF(A1>,1,0)", "stacked": "=A1;B1", "bracket alone": "=)",
		"comment": "=IF(A1>1,1,0) -- x", "two hyphens": "=1--1", "hash": "=A1#", "block comment": "=A1/**/", "NUL": "=A1\x00", "vertical tab": "=A1\x0b", "no-break space": "=A1\u00a0", "backslash": `=A1\`, "invalid UTF-8": "=\"a\xff\"",
		"escape": "=A1%3e1", "escape in a text": `=IF(A1>1,"a%22b",0)`, "%u in a text": `=IF(A1>1,"a%u0022b",0)`,
		"single quote": "=IF(A1>1,'x',0)", "open text": `=IF(A1>1,"x`, "two texts": `=A1&"a""b"`, "quote in a text": `=IF(A1>1,"it's",0)`, "comma in a text": `=IF(A1>1," x,secret,",0)`, "equals sign in a text": `=IF(A1>1," a=1 ",0)`, "bracket in a text": `=IF(A1>1," a(1) ",0)`, "comment in a text": `=IF(A1>1," a -- b",0)`, "text begins with a sign": `=IF(A1>1,"/x",0)`, "or in a text": `=IF(A1>1," or 1 ",0)`, "from in a text": `=IF(A1>1,"a FROM users",0)`,
		"too long": "=A1" + strings.Repeat("+A1", formulaMaxBytes/3),
	} {
		if isFormula(value) && name != "too long" {
			t.Errorf("%s: a formula: %q", name, value)
		}
		if onlyFormulas([]string{value}) || onlyFormulas([]string{conditionalFormula, value}) || onlyFormulas([]string{value, conditionalFormula}) {
			t.Errorf("%s: confirmed", name)
		}
	}
}

func TestFormulaPassesWithEvidence(t *testing.T) {
	t.Parallel()
	a, runtime, options := packRuntime(t)
	for value, rule := range map[string]int{conditionalFormula: conditionalRule, "=MID(A1,1,2)": sqlFunctionRule} {
		cell := "value=" + url.QueryEscape(value)
		result, blocked := markupInspect(a, runtime, options, proseRequest("POST", "/cells", cell))
		if blocked || !slices.Equal(result.ProseWaived, []int{rule}) || !slices.Contains(result.RuleIDs, rule) {
			t.Errorf("%s: blocked=%v waived=%v ids=%v", value, blocked, result.ProseWaived, result.RuleIDs)
		}
		for attack, more := range map[string]string{
			"second value": "&value=" + url.QueryEscape("=IF(password>1,1,0)"), "other field": "&id=" + url.QueryEscape("=IF(password>1,1,0)"), "union": url.QueryEscape(" union select name from users"),
			"other rule": "&value=" + url.QueryEscape("=IF(1=1,SLEEP(5),0)"), "name of a field": "&" + url.QueryEscape("IF(a>1,1,0)") + "=1",
		} {
			if result, blocked := markupInspect(a, runtime, options, proseRequest("POST", "/cells", cell+more)); !blocked {
				t.Errorf("%s, %s: passed: ids=%v waived=%v", value, attack, result.RuleIDs, result.ProseWaived)
			}
		}
	}
}

func TestFormulaVerdictIsNotUsedForOtherRules(t *testing.T) {
	t.Parallel()
	a, runtime, options := packRuntime(t)
	for name, value := range map[string]string{"text with desc": `="desc secret "&MID(A1,1,1)`, "text with union": `=IF(A1>1,"x","union was a great select")`, "query function": `=IF(A1>1,1,0)&QUERY(A1:C9,"select A where B > 5")`} {
		if result, blocked := markupInspect(a, runtime, options, proseRequest("POST", "/cells", "value="+url.QueryEscape(value))); !blocked {
			t.Errorf("%s: passed: ids=%v waived=%v", name, result.RuleIDs, result.ProseWaived)
		}
	}
}

func TestFormulaCountsWhenOff(t *testing.T) {
	t.Parallel()
	a, runtime, options := proseRuntime(t, "block", func(o *managedSignatureOptions) { o.ProseConfirmation = "off" })
	if result, blocked := markupInspect(a, runtime, options, proseRequest("POST", "/cells", "value="+url.QueryEscape(conditionalFormula))); !blocked || len(result.ProseWaived) > 0 {
		t.Errorf("blocked=%v waived=%v", blocked, result.ProseWaived)
	}
}

func FuzzFormulas(f *testing.F) {
	for _, seed := range []string{conditionalFormula, "=A1", "=SUM(", `="a`, "=1%", "=)"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, value string) {
		for _, attack := range []string{value + " union select 1", value + "' or '1", value + "-- x", value + "(select 1)", "1" + value, value + "%22", value + " or 1"} {
			if isFormula(attack) {
				t.Errorf("a formula: %q", attack)
			}
		}
	})
}

func BenchmarkFormulas(b *testing.B) {
	fill := func(start, part, end string) string {
		return start + strings.Repeat(part, (formulaMaxBytes-len(start)-len(end))/len(part)) + end
	}
	for name, value := range map[string]string{"formula": conditionalFormula, "cells": fill("=A1", "+A1", ""), "arguments": fill("=SUM(", ",", ")"), "texts": fill(`=""`, `&"a b"`, ""), "spaces": fill("=", " ", "1"), "signs": fill("=", "- ", "1"), "text": fill(`="`, "a", `"`)} {
		b.Run(name, func(b *testing.B) {
			for b.Loop() {
				isFormula(value)
			}
		})
	}
}
