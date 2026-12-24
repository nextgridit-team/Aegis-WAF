package app

import (
	"net/url"
	"slices"
	"strings"
	"testing"
)

func TestLinkValues(t *testing.T) {
	t.Parallel()
	_, matches, sentences := bundledUnixCommands(t)
	for _, value := range []string{
		"https://example.com/?type=file&sort=date", "See http://example.com:8080/a/b?x=1&utm_source=post&y=2.", "(https://example.com/a?mode=join)", "https://example.com?q=find me",
		"https://example.com/a?type=file&sort=a#top", "https://example.com/a?b=c&amp;type=file&d", "https://example.com/a?type=file&x=/home&y", "HI\nLook at https://example.com/a?type=file&b=c",
		`<p class="file">x</p>`, `<div class='column'>x</div>`, `<a TITLE="Install guide: a-b" href="/a">x</a>`, `<a href="/x?b=find">x</a>`, `<a HREF="/x?b=find">x</a>`, `<a HREF="https://example.com/?type=file&amp;b=c">x</a>`,
		`a < b <p class="file">x</p>`, `<form><p class="file">x</p>`, "<!-- note --><b class=\"file\">x</b>",
	} {
		if !matches(value) {
			t.Errorf("the rule does not match %q", value)
		}
		if !sentences(value) {
			t.Errorf("not confirmed: %q", value)
		}
	}
}

func TestLinkValuesKeepCommands(t *testing.T) {
	t.Parallel()
	_, matches, sentences := bundledUnixCommands(t)
	for _, value := range []string{
		"type=file a", "a?type=file&b", "ftp://example.com/a?type=file&b", "--exec=bash a", "https://example.com/ --exec=bash a", "https://example.com/a?b=c --exec=bash a",
		"https://example.com/a?type=file&find /", "https://example.com/a?type=file&a=b find /", "https://example.com/a?type=file&find&", "https://example.com/a?type=file;find /", "https://example.com/a?type=file|find /",
		"https://example.com/a?type=/bin/bash a", "https://example.com/a?type=$(find /)", "https://example.com/a?type=`find /`", "https://example.com/a?type=file\nfind /", "https://example.com/a?type={find,/}",
		"https://example.com/a?type=file&&find /", "https://example.com/a?type='bash' a", "https://example.com/a;find /?type=file&b", "https://example.com/a?x#=file&",
		`<p class="file">x</p>;find /`, "<p class=\"file\">x</p>\nfind /", `<p class="file">;find /</p>`, `<p title=";find /">x</p>`, `<p title=";find a">x</p>`, `<p title="$(find /)">x</p>`, `<a href="/x;find /">x</a>`,
		`<a href="/x?a=b;find&c">x</a>`, `<a href="/x?a=b&find&c">x</a>`, `<p class=file >x</p>`, `<p class="">x</p>;find /`, `<form action="file">x</form>`, `<p data-a="file">x</p>`, `<p class="file" onclick="a">x</p>`,
	} {
		if !matches(value) {
			t.Errorf("the rule does not match %q", value)
		}
		if sentences(value) {
			t.Errorf("confirmed %q", value)
		}
	}
}

// TestNeutralLinksChangeOnlyValues: everything but the plain values stays in
// place, so the rule's pattern sees the same separators.
func TestNeutralLinksChangeOnlyValues(t *testing.T) {
	t.Parallel()
	for value, want := range map[string]string{
		"a https://example.com/b?c=d&e=/f&g#h&i=j k=l": "a https://example.com/b?c=Word&e=/f&g#h&i=j k=l",
		`<a href="/a?b=c;d&e=f" title="g h">=i</a>`:    `<a href="/a?b=c;d&e=Word" title="Word">=i</a>`,
		"<<p class='a'>< b":                            "<<p class='Word'>< b",
		"":                                             "",
	} {
		if got := neutralLinks(value); got != want {
			t.Errorf("neutralLinks(%q) = %q, want %q", value, got, want)
		}
	}
}

func TestLinkValuesPassWithEvidence(t *testing.T) {
	t.Parallel()
	a, runtime, options := packRuntime(t)
	inspect := func(runtime *managedSignatureRuntime, options managedSignatureOptions, body string) (managedSignatureResult, bool) {
		return markupInspect(a, runtime, options, proseRequest("POST", "/posts", body))
	}
	link := "text=" + url.QueryEscape("See https://example.com/list?type=file&utm_source=post&b=c")
	markup := "text=" + url.QueryEscape(`<p class="file">Report</p>`)
	for name, body := range map[string]string{"link": link, "markup": markup} {
		result, blocked := inspect(runtime, options, body)
		if blocked || !slices.Equal(result.ProseWaived, []int{unixCommandRule}) || !slices.Contains(result.RuleIDs, unixCommandRule) {
			t.Errorf("%s: blocked=%v waived=%v ids=%v", name, blocked, result.ProseWaived, result.RuleIDs)
		}
		for attack, more := range map[string]string{"second value": "&text=" + url.QueryEscape("x;find /"), "same value": url.QueryEscape(";find /"), "SQL injection": url.QueryEscape("' union select a, b from c-- ")} {
			if result, blocked := inspect(runtime, options, body+more); !blocked {
				t.Errorf("%s and %s: passed: ids=%v waived=%v", name, attack, result.RuleIDs, result.ProseWaived)
			}
		}
	}
	_, off, offOptions := proseRuntime(t, "block", func(o *managedSignatureOptions) { o.ProseConfirmation = "off" })
	if result, blocked := inspect(off, offOptions, link); !blocked || len(result.ProseWaived) > 0 {
		t.Errorf("off: blocked=%v waived=%v", blocked, result.ProseWaived)
	}
}

func FuzzLinkValues(f *testing.F) {
	_, _, sentences := bundledUnixCommands(f)
	for _, seed := range []string{"https://example.com/a?type=file&b=c", `<p class="file">x</p>`, `<a href="/x?b=find">x</a>`, `<p title="`, "https://example.com/a?b"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, value string) {
		for _, attack := range []string{"\nfind / -name a", ";sudo a", "&curl a", "|sort a", " --exec=bash a"} {
			if sentences(value + attack) {
				t.Errorf("confirmed %q", value+attack)
			}
		}
	})
}

func BenchmarkLinkValues(b *testing.B) {
	_, _, sentences := bundledUnixCommands(b)
	fill := func(part string) string { return strings.Repeat(part, sentenceMaxBytes/len(part)) }
	for name, value := range map[string]string{
		"link": "See https://example.com/list?type=file&utm_source=post&b=c", "links": fill("https://a.example/?a=file&b=c "), "parameters": "https://a.example/?" + fill("a=b&")[:sentenceMaxBytes-32],
		"tags": fill(`<p class="file">x</p>`), "open": fill("<"), "half": fill(`<p a="b" `),
	} {
		b.Run(name, func(b *testing.B) {
			for b.Loop() {
				sentences(value)
			}
		})
	}
}
