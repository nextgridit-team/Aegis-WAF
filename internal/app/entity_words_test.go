package app

import (
	"net/url"
	"slices"
	"strings"
	"testing"
)

func TestEntityWords(t *testing.T) {
	t.Parallel()
	_, matches, sentences := bundledUnixCommands(t)
	for _, value := range []string{
		"<p>Food &amp; service here</p>", "<p>Food &amp;service</p>", "<p>Food&nbsp;mail us.</p> More", "<b>caf&eacute; post, again!</b>", "<p>a &#39;find us</p>", "<td>&amp;&nbsp;file list 5</td>", "<li>x &amp; sort über-uns</li>",
		"<p>a &amp; <strong>b &amp; look at it</strong></p>", "<p>a &amp; time look at it</p>", "<h2>a &amp; install</h2>",
		"Food & Service team", "Food &amp; Service - new", "Food&nbsp;Install it now", "A & Mail & Post & File b", "<p>Food &amp; Service &amp; more</p>", "Hi\nLook at Food & Service there",
	} {
		if !matches(value) {
			t.Errorf("the rule does not match %q", value)
		}
		if !sentences(value) {
			t.Errorf("not confirmed: %q", value)
		}
	}
}

func TestEntityWordsKeepCommands(t *testing.T) {
	t.Parallel()
	_, matches, sentences := bundledUnixCommands(t)
	for name, value := range map[string]string{
		"no markup": "a &amp; service a stop", "plain ampersand": "<p>a & service a stop</p>", "semicolon": "<p>a ; service a stop</p>", "open element": "<p>a &amp; service a stop<p>", "not listed": "<p>a &amp; sudo a</p>",
		"directory /var": "a &amp; service a stop</var> b", "directory /code": "a &amp; service a stop</code> b", "unknown element": "a &amp; service a stop</x> b", "path": "a &amp; service a stop</tmp/a> b", "tag with space": "a &amp; service a stop</p > b", "upper-case tag": "a &amp; service a stop</P> b",
		"comment": "a &amp; service a stop #</p>", "single quote": "a &amp; service a stop '</p>'", "double quote": `a &amp; service a stop "</p>"`, "escape": `a &amp; service a stop \</p>`, "line break": "a &amp; service a stop\n</p>", "carriage return": "a &amp; service a stop\r</p>",
		"second entity": "a &amp; service a stop &amp; b</p>", "second command": "a &amp; service a; b</p>", "pipe": "a &amp; history | b</p>", "substitution": "a &amp; mail $(b)</p>", "backquote": "a &amp; mail `b`</p>", "option": "a &amp; sort -o b c</p>", "file path": "a &amp; head /b</p>", "later option": "a &amp; sort b -o c</p>", "capital and later option": "a & Sort b -o c", "capital and later path": "a & Head b /c",
		"command after": "a &amp; service</p>;find /", "command on next line": "a &amp; service</p>\nfind /", "command before": "a;find / &amp; service</p>", "all capitals": "a & SERVICE a stop",
		"two ampersands": "a && Service team", "capital and option": "a & Sort -o b c", "capital and path": "a & Head /b", "capital and command": "a & Service & find /", "capital and pipe": "a & History | sort b", "capital and separator": "a & Service; find /", "capital and substitution": "a & Mail $(find /)",
	} {
		if !matches(value) {
			t.Errorf("%s: the rule does not match %q", name, value)
		}
		if sentences(value) {
			t.Errorf("%s: confirmed %q", name, value)
		}
	}
}

func TestEntityWordsPassWithEvidence(t *testing.T) {
	t.Parallel()
	a, runtime, options := packRuntime(t)
	markup, name := "text="+url.QueryEscape("<p>Food &amp; service</p>"), "text="+url.QueryEscape("Food & Service team")
	for label, body := range map[string]string{"markup": markup, "name": name} {
		result, blocked := markupInspect(a, runtime, options, proseRequest("POST", "/pages", body))
		if blocked || !slices.Equal(result.ProseWaived, []int{unixCommandRule}) || !slices.Contains(result.RuleIDs, unixCommandRule) {
			t.Errorf("%s: blocked=%v waived=%v ids=%v", label, blocked, result.ProseWaived, result.RuleIDs)
		}
		for attack, more := range map[string]string{"second value": "&text=" + url.QueryEscape("x &amp; find /"), "same value": url.QueryEscape(" &amp; find /"), "SQL injection": url.QueryEscape("' union select a, b from c-- ")} {
			if result, blocked := markupInspect(a, runtime, options, proseRequest("POST", "/pages", body+more)); !blocked {
				t.Errorf("%s and %s: passed: ids=%v waived=%v", label, attack, result.RuleIDs, result.ProseWaived)
			}
		}
	}
	_, off, offOptions := proseRuntime(t, "block", func(o *managedSignatureOptions) { o.ProseConfirmation = "off" })
	if result, blocked := markupInspect(a, off, offOptions, proseRequest("POST", "/pages", markup)); !blocked || len(result.ProseWaived) > 0 {
		t.Errorf("off: blocked=%v waived=%v", blocked, result.ProseWaived)
	}
}

func FuzzEntityWords(f *testing.F) {
	_, _, sentences := bundledUnixCommands(f)
	for _, seed := range []string{"<p>a &amp; service</p>", "Food & Service", "&#39;", "a &amp; mail '", "&nbsp;Look"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, value string) {
		for _, attack := range []string{"\nfind / -name a", " &amp; find / -name a", "&nbsp;curl a", " & service a stop", " &amp; service a stop '</p>'"} {
			if sentences(value + attack) {
				t.Errorf("confirmed %q", value+attack)
			}
		}
	})
}

func BenchmarkEntityWords(b *testing.B) {
	_, _, sentences := bundledUnixCommands(b)
	fill := func(part string) string { return strings.Repeat(part, sentenceMaxBytes/len(part)) }
	for name, value := range map[string]string{
		"markup": "<h3>Sam Reed</h3><p>Food &amp; service</p>", "words": fill("<p>a &amp; service b</p>"), "names": fill("a & Service "), "entities": fill("&amp;"), "open": "&amp; service " + fill("a")[:sentenceMaxBytes-32], "half": fill("&amp; service a "),
	} {
		b.Run(name, func(b *testing.B) {
			for b.Loop() {
				sentences(value)
			}
		})
	}
}
