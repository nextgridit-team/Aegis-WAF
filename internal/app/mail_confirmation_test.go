package app

import (
	"net/url"
	"slices"
	"strings"
	"testing"
)

const quotedMail = "From: Sam <sam@example.org>\r\nTo: Kim <kim@example.com>\r\nSubject: Offer"

func bundledMailHeaders(tb testing.TB) (func(string) bool, func(...string) bool) {
	tb.Helper()
	pack, _ := bundledDetectionPack(tb)
	pattern := mailHeaderPattern(pack)
	if pattern == nil {
		tb.Fatal("the pattern of 600020 was not found in the detection pack")
	}
	return pattern.MatchString, func(values ...string) bool { return onlyQuotesMail(pattern, values) }
}

func TestQuotedMail(t *testing.T) {
	t.Parallel()
	matches, quotes := bundledMailHeaders(t)
	for _, value := range []string{
		"Hi\r\n\r\n" + quotedMail, "Hi\n\n" + strings.ReplaceAll(quotedMail, "\r\n", "\n"), "Hi\r\n\r\n" + quotedMail + "\r\n\r\nBye\r\n\r\n" + quotedMail, "5\n\nFrom: a\nTo: b",
		"Hi\r\r" + strings.ReplaceAll(quotedMail, "\r\n", "\r"),
		"Hi\x0b\x0b" + strings.ReplaceAll(quotedMail, "\r\n", "\x0b"),
		"Hi\f\f" + strings.ReplaceAll(quotedMail, "\r\n", "\f"),
		"Hi\u0085\u0085" + strings.ReplaceAll(quotedMail, "\r\n", "\u0085"),
		"Hi\n\n  From: Sam <sam@example.org>\n  To: Dana <dana@example.com>\n  Subject: Offer",
		"Größe?\r\n\r\nReply-To: a", "<p>Hi</p>\n\nx\nTo: a", "Hi 100% + more https://example.com/a%20b\n\nx\nCC: a", "Hi\n\n\nTo: a",
	} {
		if !matches(value) {
			t.Errorf("the rule does not match %q", value)
		}
		if !quotes(value) {
			t.Errorf("not confirmed: %q", value)
		}
	}
	if !quotes("Hi", "Hi\n\n\nTo: a") || quotes() {
		t.Error("wrong verdict on several values or on none")
	}
	// A value whose line breaks mix a lone carriage return with CRLF pairs
	// fails closed like every other mix, whichever of the two comes first:
	// two structurally identical values must not take opposite verdicts by
	// carriage-return adjacency alone.
	for _, value := range []string{"Hi\r\r\nTo: b", "Hi\r\n\rTo: b", "Hi\r\n\r\rTo: b"} {
		if !matches(value) {
			t.Errorf("the rule does not match %q", value)
		}
		if quotes(value) {
			t.Errorf("confirmed a mixed line-break spelling: %q", value)
		}
	}
}

func TestInjectedMailHeadersCount(t *testing.T) {
	t.Parallel()
	_, quotes := bundledMailHeaders(t)
	quoted := "Hi\r\n\r\n" + quotedMail
	for name, value := range map[string]string{
		"one header": "a@example.com\r\nTo: b", "no empty line": "Hi\r\n" + quotedMail, "header above the empty line": "Hi\r\nTo: b\r\n\r\n" + quotedMail, "starts with an empty line": "\r\n\r\nx\r\nTo: b", "white space above": " \t\r\n\r\nTo: b", "NUL above": "\x00\n\n\nTo: b", "tags above": "<b></b>\n\n\nTo: b", "punctuation above": ".\n\n\nTo: b",
		"line with a space": "Hi\r\n \r\nTo: b", "mixed line breaks": "Hi\n\nx\r\nTo: b", "mixed, LF later": "Hi\r\n\r\nx\nTo: b", "lone CR": "Hi\n\n\rx\nTo: b",
		"lone CR, no empty line": "Hi\r" + strings.ReplaceAll(quotedMail, "\r\n", "\r"), "lone CR, header above the empty line": "Hi\rFrom: b\r\r" + strings.ReplaceAll(quotedMail, "\r\n", "\r"), "lone CR mixed with LF": "Hi\r\r\n\nTo: b",
		"lone CR mixed with CRLF, CR before the pair": "Hi\r\r\nTo: b", "lone CR mixed with CRLF, pair before the CR": "Hi\r\n\rTo: b",
		"VT mixed with LF": "Hi\x0b\n\x0bTo: b", "next line mixed with CRLF": "Hi\u0085\r\n\u0085To: b", "indented header, no empty line": "Hi\n  To: b", "indented header above the empty line": "Hi\r\n  To: b\r\n\r\n" + quotedMail,
		"BCC": quoted + "\r\nBCC: b", "MIME header": quoted + "\r\nContent-Type: text/html", "sender": quoted + "\r\nMAIL FROM:<b>", "recipient": quoted + "\r\nRCPT TO:<b>", "recipient with plus": quoted + "\r\nRCPT+TO:<b>", "data": quoted + "\r\nDATA\r\nb", "reset": quoted + "\r\nRSET", "IMAP": quoted + "\r\nA001 SELECT b",
		"encoded line break": quoted + "%0d%0aTo: b", "encoded line feed above": "Hi%0aTo: b\n\nx", "encoded name": quoted + "\r\n%54o: b", "encoded empty line": "Hi%0a%0aTo: b", "encoded command": quoted + "%0aRSET", "%u form": quoted + "%u000aTo: b", "too long": quoted + strings.Repeat("a", mailMaxBytes),
	} {
		if quotes(value) {
			t.Errorf("%s: confirmed %q", name, value[:min(len(value), 200)])
		}
		if quotes(quoted, value) || quotes(value, quoted) {
			t.Errorf("%s: confirmed beside a quoted mail", name)
		}
	}
}

func TestMailHeaderPatternFailsClosed(t *testing.T) {
	t.Parallel()
	rule := "SecRule ARGS \"@rx a\" \\\n \"id:600020,phase:2\""
	for name, content := range map[string]string{"defined twice": rule + "\n" + rule, "no rule": "# nothing", "other rule": "SecRule ARGS \"@rx a\" \\\n \"id:600021,phase:2\"", "bad pattern": "SecRule ARGS \"@rx (\" \\\n \"id:600020,phase:2\""} {
		if mailHeaderPattern(detectionPack{Files: signatureFS{"a.conf": []byte(content)}}) != nil {
			t.Errorf("%s: a pattern was returned", name)
		}
	}
	if mailHeaderPattern(detectionPack{Files: signatureFS{"a.conf": []byte(rule), "b.conf": []byte("# nothing")}}) == nil {
		t.Error("one definition: no pattern was returned")
	}
	if mailHeaderPattern(detectionPack{Files: signatureFS{"a.conf": []byte(rule), "b.conf": []byte(rule)}}) != nil {
		t.Error("defined in two files: a pattern was returned")
	}
	if mailHeaderPattern(detectionPack{}) != nil {
		t.Error("empty pack: a pattern was returned")
	}
}

func TestQuotedMailPassesWithEvidence(t *testing.T) {
	t.Parallel()
	a, runtime, options := packRuntime(t)
	message := "text=" + url.QueryEscape("Thanks.\r\n\r\n"+quotedMail+"\r\n\r\nSee you")
	result, blocked := markupInspect(a, runtime, options, proseRequest("POST", "/messages", message))
	if blocked || !slices.Equal(result.ProseWaived, []int{mailHeaderRule}) || !slices.Contains(result.RuleIDs, mailHeaderRule) {
		t.Errorf("blocked=%v waived=%v ids=%v", blocked, result.ProseWaived, result.RuleIDs)
	}
	for attack, more := range map[string]string{
		"second value": "&text=" + url.QueryEscape("a@example.com\r\nTo: b@example.net"), "other field": "&email=" + url.QueryEscape("a@example.com\r\nTo: b@example.net"), "command": url.QueryEscape("\r\nRCPT TO:<b@example.net>"),
		"SQL injection": url.QueryEscape("' union select a, b from c-- "), "SQL keywords": url.QueryEscape("\r\nunion all select from users"), "shell command": url.QueryEscape("\r\n;cat /etc/passwd"),
	} {
		if result, blocked := markupInspect(a, runtime, options, proseRequest("POST", "/messages", message+more)); !blocked {
			t.Errorf("%s: passed: ids=%v waived=%v", attack, result.RuleIDs, result.ProseWaived)
		}
	}
}

func TestQuotedMailCountsWhenOff(t *testing.T) {
	t.Parallel()
	set, e := bundledSignatureSet()
	if e != nil {
		t.Fatal(e)
	}
	pack, _ := bundledDetectionPack(t)
	for name, options := range map[string]managedSignatureOptions{"prose off": {DetectionPack: true, ProseConfirmation: "off"}, "pack off": {}} {
		options.SetID, options.Mode, options.Paranoia, options.Threshold, options.BodyLimit = set.ID, "block", 1, 5, 1<<20
		runtime, options, e := compilePackRuntime(t, set, options, pack)
		if e != nil {
			t.Fatal(e)
		}
		if closer, ok := runtime.WAF.(interface{ Close() error }); ok {
			t.Cleanup(func() { _ = closer.Close() })
		}
		// The shared runtime carries the set-derived mail pattern for every
		// policy with this engine key (issue #236), so the pattern is present
		// whenever the set mounts the pack; only a set without the pack —
		// the "pack off" compile — leaves it off the runtime.
		if !options.DetectionPack && runtime.MailHeaders != nil {
			t.Errorf("%s: mail confirmation is on", name)
		}
		if !options.DetectionPack {
			continue
		}
		a := &App{managedSlots: make(chan struct{}, 1)}
		if result, blocked := markupInspect(a, runtime, options, proseRequest("POST", "/messages", "text="+url.QueryEscape("Hi\r\n\r\n"+quotedMail))); !blocked || len(result.ProseWaived) > 0 {
			t.Errorf("%s: blocked=%v waived=%v", name, blocked, result.ProseWaived)
		}
	}
}

func FuzzQuotedMail(f *testing.F) {
	_, quotes := bundledMailHeaders(f)
	for _, seed := range []string{"Hi\r\n\r\n" + quotedMail, "Hi\n\nTo: a", "%0a", "\r", "<b>\n\n"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, value string) {
		for _, attack := range []string{value + "\r\nRCPT TO:<a>", value + "\nBCC: a", value + "%0aTo: a", "Hi\r\nTo: a\r\n\r\n" + value, "Hi\nTo: a\n" + value} {
			if quotes(attack) {
				t.Errorf("confirmed %q", attack)
			}
		}
	})
}

func BenchmarkQuotedMail(b *testing.B) {
	_, quotes := bundledMailHeaders(b)
	fill := func(part string) string { return "Hi\n\n" + strings.Repeat(part, (mailMaxBytes-4)/len(part)) }
	for name, value := range map[string]string{"reply": "Hi\r\n\r\n" + quotedMail, "thread": fill("From: a\nTo: b\n\nHello\n"), "breaks": fill("\n"), "escapes": fill("%41"), "tags": strings.Repeat("<", mailMaxBytes-4) + "\n\nTo"} {
		b.Run(name, func(b *testing.B) {
			for b.Loop() {
				quotes(value)
			}
		})
	}
}
