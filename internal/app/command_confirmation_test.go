package app

import (
	"net/url"
	"regexp/syntax"
	"slices"
	"strings"
	"testing"
)

func TestCommandMentions(t *testing.T) {
	t.Parallel()
	for _, value := range []string{
		"We use PowerShell", "PowerShell", " powershell 7.4 ", "Our new-item page", "PowerShell: first steps",
		"PowerShell-Kenntnisse sind ein Plus", "PowerShell, Python and Go", "Scripts (PowerShell) for the lab",
		"* PowerShell\n- PowerShell basics\n• Python", "1. PowerShell basics", "SSH and PowerShell", "It's our PowerShell",
		"If you use PowerShell, tell us", "Costs $50 for PowerShell", "100% PowerShell", "<p>We use PowerShell</p>",
		"100％ PowerShell", "size = 5 for PowerShell",
	} {
		if !onlyMentionsCommands([]string{value}) {
			t.Errorf("not a mention: %q", value)
		}
	}
	if onlyMentionsCommands(nil) || onlyMentionsCommands([]string{"no name"}) {
		t.Error("confirmed without a mention")
	}
	if !onlyMentionsCommands([]string{"no name", "We use PowerShell"}) || onlyMentionsCommands([]string{"We use PowerShell", "powershell a"}) {
		t.Error("every value must be checked")
	}
}

func TestCommandsAreNotMentions(t *testing.T) {
	t.Parallel()
	for _, value := range []string{
		"powershell a", "\npowershell", "'powershell'", "PowerShell basics", "new-item", "New-Item a",
		// Separators, also full-width, encoded or behind quotes.
		"x;powershell a", "x & powershell a", "x|powershell", "x\npowershell a", "x\rpowershell a", "x (powershell a)", "x ( powershell )y (powershell",
		"| (powershell)", "x {powershell a}", "x [powershell]", "x `powershell a`", "x 'powershell a'", "x \"powershell a\"", "x＆powershell a",
		"x%0apowershell a", "x &#10;powershell a", "x &newline powershell a", "x \\npowershell a", "x\u2028powershell a", "x\x0bpowershell a", "x\u0085powershell a",
		"$(powershell a)", "x $a powershell", "x %comspec% powershell", "x pow^ershell powershell",
		"x; power'shell' a", "x; p\"owershel\"l a",
		"a ＆ powershell b", "a ; powershell) b", "a (powershell; b", "a (powershell",
		// Redirections in front of the command.
		"x; >a powershell b", "x; >a\tpowershell b", "x; <a powershell b", "x; >&2 powershell b", "x; >|a powershell b", "x;>powershell a",
		// Programs, words, signs and assignments in front of the command.
		"sudo powershell a", "/bin/sudo powershell a", "x/sudo.exe powershell a", "sudo a powershell b", "x; time nohup powershell a", "start powershell a",
		"x; flock a powershell b", "x & explorer powershell",
		"x & start, powershell a", "x & @call powershell a", "x; ! powershell a", "x; . powershell a", "x; a=b powershell c", "x a=powershell b", "x a=b=start powershell c",
		"x; do sudo powershell a", "x & if exist c: powershell a", "x & if not defined a powershell b", "x & if 1 equ 1 powershell a",
		"a=" + strings.Repeat("=", commandAssignments) + " b powershell",
		// Options beside the name.
		"we powershell -enc a", "we powershell --version", "we powershell /c a", "x cmd/c powershell a", "x cmd.exe/c powershell a",
		"\"our\" PowerShell a", "We use PowerShell\xff", "We use PowerShell" + strings.Repeat(" a", commandMaxBytes/2),
	} {
		if onlyMentionsCommands([]string{value}) {
			t.Errorf("confirmed %.80q", value)
		}
	}
}

// TestCommandNamesAreCurrent: an update of the rule set that adds a name in
// another form fails here until commandVerbNoun covers it.
func TestCommandNamesAreCurrent(t *testing.T) {
	t.Parallel()
	set, e := bundledSignatureSet()
	if e != nil {
		t.Fatal(e)
	}
	names := powershellRuleNames(t, set.Files)
	if len(names) < 400 {
		t.Errorf("found %d names in 932120", len(names))
	}
	for _, name := range names {
		if !mentionsCommand(strings.ToLower(name)) {
			t.Errorf("name %q of 932120 is not covered", name)
		}
	}
}

func TestCommandMentionsPassWithEvidence(t *testing.T) {
	t.Parallel()
	a, runtime, options := packRuntime(t)
	inspect := func(runtime *managedSignatureRuntime, options managedSignatureOptions, body string) (managedSignatureResult, bool) {
		return markupInspect(a, runtime, options, proseRequest("POST", "/jobs", body))
	}
	mention := "text=" + url.QueryEscape("We script in Bash or PowerShell")
	result, blocked := inspect(runtime, options, mention)
	if blocked || !slices.Equal(result.ProseWaived, []int{powershellRule}) || !slices.Contains(result.RuleIDs, powershellRule) {
		t.Errorf("mention: blocked=%v waived=%v ids=%v", blocked, result.ProseWaived, result.RuleIDs)
	}
	for name, body := range map[string]string{
		"second value":       mention + "&text=powershell+a",
		"other argument":     mention + "&b=powershell+a",
		"name of a field":    "powershell=1",
		"field and mention":  mention + "&powershell=1",
		"with SQL injection": mention + url.QueryEscape("' union select a, b from c-- "),
	} {
		if result, blocked := inspect(runtime, options, body); !blocked {
			t.Errorf("%s: passed: ids=%v waived=%v", name, result.RuleIDs, result.ProseWaived)
		}
	}
	// The verdict on one rule must not decide about another one.
	mixed, _ := inspect(runtime, options, "text="+url.QueryEscape("We use PowerShell' or 1=1 union select a, b from c where 1=1 or sleep(5)"))
	if !slices.Equal(mixed.ProseWaived, []int{powershellRule}) {
		t.Errorf("injection beside a mention: ids=%v waived=%v", mixed.RuleIDs, mixed.ProseWaived)
	}
	r := proseRequest("GET", "/", "")
	r.Header.Set("X-Note", "We use PowerShell")
	if result, _ := markupInspect(a, runtime, options, r); len(result.ProseWaived) > 0 {
		t.Errorf("header: waived=%v", result.ProseWaived)
	}
	_, off, offOptions := proseRuntime(t, "block", func(o *managedSignatureOptions) { o.ProseConfirmation = "off" })
	if result, blocked := inspect(off, offOptions, mention); !blocked || len(result.ProseWaived) > 0 {
		t.Errorf("off: blocked=%v waived=%v", blocked, result.ProseWaived)
	}
}

func FuzzCommandMentions(f *testing.F) {
	for _, seed := range []string{"We use PowerShell", "x; start powershell a", "a (PowerShell) b", "x >a powershell", "a=b powershell"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, value string) {
		if !onlyMentionsCommands([]string{value}) {
			return
		}
		// A separator and a command behind any confirmed text must count.
		for _, attack := range []string{";powershell a", "\nsudo get-item a", "&start powershell a"} {
			if onlyMentionsCommands([]string{value + attack}) {
				t.Errorf("confirmed %q", value+attack)
			}
		}
	})
}

func BenchmarkCommandMentions(b *testing.B) {
	fill := func(part string) string { return strings.Repeat(part, commandMaxBytes/len(part)) }
	for name, value := range map[string]string{
		"job": "* automate with Ansible, Bash or PowerShell\n* support for users at 3 sites", "sentences": fill("We use PowerShell. "),
		"parts": fill("a powershell;"), "hyphens": fill("we new-a "), "prefixes": fill("start ")[:commandMaxBytes-20] + " powershell", "assignments": fill("a a=a a=a a=a powershell;"),
	} {
		b.Run(name, func(b *testing.B) {
			for b.Loop() {
				onlyMentionsCommands([]string{value})
			}
		})
	}
}

// powershellRuleNames expands the finite alternations of rule 932120's regular
// expression into the command names it matches.
func powershellRuleNames(t *testing.T, files signatureFS) []string {
	t.Helper()
	for _, data := range files {
		text := string(data)
		at := strings.Index(text, `"id:932120,`)
		if at < 0 {
			continue
		}
		before := text[:at]
		start := strings.LastIndex(before, `"@rx `)
		if start < 0 {
			t.Fatal("rule 932120 has no @rx operator")
		}
		body := before[start+len(`"@rx `):]
		end := strings.LastIndex(body, "\" \\")
		if end < 0 {
			t.Fatal("rule 932120 pattern is not closed")
		}
		re, e := syntax.Parse(body[:end], syntax.Perl)
		if e != nil {
			t.Fatal(e)
		}
		names := finiteRegexStrings(re)
		if len(names) == 0 {
			t.Fatal("rule 932120 pattern has no command names")
		}
		return names
	}
	t.Fatal("rule 932120 not found in the signature set")
	return nil
}

// finiteRegexStrings expands a regular expression of literals and alternations.
// Optional parts yield both forms; anchors yield the empty string; a character
// class yields no strings so boundary branches are dropped.
func finiteRegexStrings(re *syntax.Regexp) []string {
	switch re.Op {
	case syntax.OpEmptyMatch, syntax.OpBeginText, syntax.OpEndText, syntax.OpBeginLine, syntax.OpEndLine:
		return []string{""}
	case syntax.OpLiteral:
		return []string{string(re.Rune)}
	case syntax.OpCapture:
		return finiteRegexStrings(re.Sub[0])
	case syntax.OpQuest:
		return append([]string{""}, finiteRegexStrings(re.Sub[0])...)
	case syntax.OpConcat:
		out := []string{""}
		for _, sub := range re.Sub {
			parts := finiteRegexStrings(sub)
			if len(parts) == 0 {
				return nil
			}
			next := make([]string, 0, len(out)*len(parts))
			for _, a := range out {
				for _, b := range parts {
					next = append(next, a+b)
				}
			}
			out = next
		}
		return out
	case syntax.OpAlternate:
		var out []string
		for _, sub := range re.Sub {
			if parts := finiteRegexStrings(sub); len(parts) > 0 {
				out = append(out, parts...)
			}
		}
		return out
	default:
		return nil
	}
}
