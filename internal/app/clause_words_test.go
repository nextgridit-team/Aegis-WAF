package app

import (
	"net/url"
	"slices"
	"strings"
	"testing"
)

func TestClauseWords(t *testing.T) {
	t.Parallel()
	_, matches, sentences := bundledUnixCommands(t)
	for _, value := range []string{
		"Tea & service in town. Call 5 or 6, 10:30 at the latest!", "Tea;make sure it's on - by 9.30", "Tea; sort of", "Tea & sleep well?", "Tea; look for the door", "Tea; look at the 20% off, €5 each",
		"Tea & fold, we do both", "Tea; done.", "Tea & Service, coffee; make sure of it", "Tea; make sure it works; join us & paste the text", "Tea; make sure it works\r\nBye", "<p>Tea; make sure it works</p>", "<p>Tea & join us</p>\n<p>Bye</p>",
		"Tea &amp; make sure it works &amp; more", "Tea; make sure it works – well-known", "Tea; split them up", "Last time look at it.\nPlease look at it", "Our lead time look at it.\nPlease look at it",
	} {
		if value != "Tea; done." && !matches(value) {
			t.Errorf("the rule does not match %q", value)
		}
		if !sentences(value) {
			t.Errorf("not confirmed: %q", value)
		}
	}
}

func TestClauseWordsKeepCommands(t *testing.T) {
	t.Parallel()
	_, matches, sentences := bundledUnixCommands(t)
	for name, value := range map[string]string{
		"argument": "x; service ssh stop", "goes on with other files": "x; find the etc", "reads other files": "x; head the passwd", "copies other files": "x; install the shell uploads", "not listed": "x; sudo the door", "file of look": "x; look for passwd", "number": "x; sleep 10",
		"longer word": "x; service them-all stop", "file name": "x; nice the.sh", "path": "x; nice the/x", "later file name": "x; sort the config.php", "later path": "x; sort the /etc/passwd", "later folder": "x; sort the etc/passwd", "end of options": "x; sort the -- passwd", "later home": "x; sort the ~x", "port": "x; service the host:ssh",
		"option": "x; sort the list -o index", "long option": "x; split the list --filter=id", "number option": "x; nice the -5", "quoted option": "x; sort the list '-o' index", "double quotes": `x; sort the "-o" index`, "escape": `x; sort the \-o index`,
		"variable": "x; make sure $a", "assignment": "x; make sure SHELL=id", "substitution": "x; make sure `id`", "wildcard": "x; sort the *", "braces": "x; sort the {-o,index}", "brackets": "x; nice the (id)", "comment": "x; service the #",
		"pipe": "x; sort the list | sh", "input": "x; paste the text < passwd", "output": "x; join the club > index", "output of both": "x; join the club &> index", "output behind a sign": "x; join the club &>> index", "two ampersands": "x; join the club && id",
		"tag as redirection": "x; join the club </p>index", "tag and space": "x; join the club </p> index", "open tag": "x; join the club <p>", "other tag": "x; join the club </var>", "path like a tag": "x; join the club </tmp/a>\n",
		"behind": "x; make sure it works; find a", "in front": "x; find a; make sure it works", "next line": "x; make sure it works\nfind a", "behind an ampersand": "x; make sure it works & find a", "behind a sign": "x & fold, all; find a",
		"line break": "x; sort\nthe", "sign and path": "x & fold, /etc", "sign and option": "x & fold, -w", "no space behind the sign": "x & fold,all", "ends the name on Windows": "x & sort, passwd", "tab": "x;\tservice\tssh\tstop", "pipe in front": "x | mail the list",
		"time as a command": "Last time it broke; time find a", "command in front of time": "x; sudo time find a", "command behind last": "Last time; find a",
	} {
		if !matches(value) {
			t.Errorf("%s: the rule does not match %q", name, value)
		}
		if sentences(value) {
			t.Errorf("%s: confirmed %q", name, value)
		}
	}
}

func TestNeutralClauses(t *testing.T) {
	t.Parallel()
	for value, want := range map[string]string{
		"a; make sure b; join us c": "a; Word b; Word c", "a & fold, b; sort *; fold: c": "a & Word, b; sort *; Word: c", "a; look for the b & look for b": "a; Word b & look for b", "a, make sure": "a, make sure",
	} {
		if got := neutralClauses(value); got != want {
			t.Errorf("%q became %q, not %q", value, got, want)
		}
	}
}

func TestClauseWordsPassWithEvidence(t *testing.T) {
	t.Parallel()
	a, runtime, options := packRuntime(t)
	message := "text=" + url.QueryEscape("Tea & service in town; make sure to call")
	result, blocked := markupInspect(a, runtime, options, proseRequest("POST", "/messages", message))
	if blocked || !slices.Equal(result.ProseWaived, []int{unixCommandRule}) || !slices.Contains(result.RuleIDs, unixCommandRule) {
		t.Errorf("message: blocked=%v waived=%v ids=%v", blocked, result.ProseWaived, result.RuleIDs)
	}
	for attack, more := range map[string]string{"second value": "&text=" + url.QueryEscape("x; find a"), "other argument": "&b=" + url.QueryEscape("x; find a"), "same value": url.QueryEscape("; find a"), "SQL injection": url.QueryEscape("' union select a, b from c-- ")} {
		if result, blocked := markupInspect(a, runtime, options, proseRequest("POST", "/messages", message+more)); !blocked {
			t.Errorf("%s: passed: ids=%v waived=%v", attack, result.RuleIDs, result.ProseWaived)
		}
	}
	_, off, offOptions := proseRuntime(t, "block", func(o *managedSignatureOptions) { o.ProseConfirmation = "off" })
	if result, blocked := markupInspect(a, off, offOptions, proseRequest("POST", "/messages", message)); !blocked || len(result.ProseWaived) > 0 {
		t.Errorf("off: blocked=%v waived=%v", blocked, result.ProseWaived)
	}
}

func FuzzClauseWords(f *testing.F) {
	_, _, sentences := bundledUnixCommands(f)
	for _, seed := range []string{"Tea & service in town", "x; make sure", "x & fold, a", "x; look for the", "x; join us</p>", "x; sort the '"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, value string) {
		for _, attack := range []string{"\nfind / -name a", "; service ssh stop", " & sort the list -o index", "; make sure `id`", " & find the etc"} {
			if sentences(value + attack) {
				t.Errorf("confirmed %q", value+attack)
			}
		}
	})
}

func BenchmarkClauseWords(b *testing.B) {
	_, _, sentences := bundledUnixCommands(b)
	fill := func(part string) string { return strings.Repeat(part, sentenceMaxBytes/len(part)) }
	for name, value := range map[string]string{
		"message": "Tea & service in town; make sure to call", "clauses": fill("; make sure it works"), "signs": fill(";fold, a"), "separators": fill("; "), "rest": "; sort the" + fill(" a")[:sentenceMaxBytes-32], "refused": fill("; sort the *"),
	} {
		b.Run(name, func(b *testing.B) {
			for b.Loop() {
				sentences(value)
			}
		})
	}
}
