package app

import (
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/corazawaf/coraza/v3/types"
	"github.com/corazawaf/coraza/v3/types/variables"
)

// The corpus case adm-007: a notification template whose body carries
// ${duration} between mustache placeholders.
const placeholderTemplateBody = "subject=%5B%7B%7Bproject.name%7D%7D%5D+Build+%23%7B%7Bbuild.id%7D%7D+%7B%7Bbuild.status%7D%7D&body=Hi+%7B%7Buser.first_name%7D%7D%2C%0A%0Abuild+%23%7B%7Bbuild.id%7D%7D+finished+after+%24%7Bduration%7D+s.%0ADetails%3A+%7B%7Bbuild.url%7D%7D"

func TestIsPlaceholderText(t *testing.T) {
	t.Parallel()
	for value, want := range map[string]bool{
		// Template text with plain and dotted names.
		"Hi ${name}":                         true,
		"took ${duration.seconds} s":         true,
		"Hi ${user.first_name}, bye ${user}": true,
		"${settings.notifications.enabled}":  true,
		"Build #${build.id} finished.":       true,
		"Report (${period}) ready":           true,
		"Copyright ${year} Example and Co.":  true,
		"Hi {{user.name}}, after ${a} s.":    true,
		"${" + strings.Repeat("a", 64) + "}": true,  // 64-byte name, at the bound
		"${" + strings.Repeat("a", 65) + "}": false, // 65-byte name, over the bound
		// The rules only read ${...} forms, so the shapes beside them fail.
		"Hi ${name}!":                      true,
		"${0}":                             false, // names start with a letter
		"":                                 false, // empty fails closed
		"plain text without a placeholder": false, // nothing to confirm
		"Hi ${name":                        false, // unterminated
		"${name} and $config":              false, // a $ outside ${...}
		"$$":                               false,
		"${}":                              false,
		// Operators, calls, lookups and nesting stay counted.
		"${x:-y}":               false,
		"${x:=y}":               false,
		"${x:+y}":               false,
		"${file%.txt}":          false,
		"${path//:/ }":          false,
		"${#x}":                 false,
		"${x^^}":                false,
		"${exec(1)}":            false,
		"${${x}}":               false,
		"${ins${x}ert}":         false,
		"${jndi:ldap://evil/x}": false,
		"${env:FLAG}":           false,
		"${sys:user.dir}":       false,
		"a ${b} ${x:-y} c":      false, // one bad placeholder refuses the value
		// A class path on its own cannot execute: every call form needs
		// parentheses or quotes, which the text class refuses.
		"${java.lang.Runtime}": true,
		// Names shells and runtimes give a meaning to stay counted.
		"${IFS}":        false,
		"${PATH}":       false,
		"${HOME}":       false,
		"${PWD}":        false,
		"${SHELL}":      false,
		"${ENV}":        false,
		"${BASH}":       false,
		"${class}":      false,
		"${CLASS}":      false,
		"${LD_PRELOAD}": false,
		"${a.IFS.b}":    false, // a blocked segment anywhere in the path
		"${user.name}":  true,
		"${ifs}":        true, // the blocklist is case-sensitive
		// Text around the placeholder that shells or paths read stays counted.
		"cat${x}/etc/passwd": false,
		"rm${x} -rf /":       false,
		"/bin/${x}sh -c id":  false,
		"Hi ${name}; id":     false,
		"Hi ${name} && id":   false,
		"Hi ${name} `id`":    false,
		"Hi ${name} '$(id)'": false,
		"see ${link}":        true, // a colon is document punctuation
		"a=b ${x}":           false,
		"© ${year} text":     false, // symbols outside the class stay counted
		"back\\slash ${x}":   false,
		"tilde~ ${x}":        false,
		// A placeholder glued inside an ASCII word hides part of a command;
		// words in other scripts touch their placeholders and stay eligible.
		"echo${x} pwned": false,
		"cat${x}passwd":  false,
		"${x}sh":         false,
		"took ${x}s":     false,
		"500${x}":        false,
		"第${n}条":         true,
		"共 ${count} 条":   true,
		// Bounds: the value is at most 4 KiB.
		strings.Repeat("word ", 817) + "${name}": true,  // 4092 bytes
		strings.Repeat("word ", 820) + "${name}": false, // 4107 bytes
	} {
		if got := isPlaceholderText(value); got != want {
			t.Errorf("isPlaceholderText(%q) = %v, want %v", value, got, want)
		}
	}
}

func TestPlaceholdersPassWithEvidence(t *testing.T) {
	t.Parallel()
	a, runtime := proseRuntime(t, "block", nil)
	for label, body := range map[string]string{
		"corpus adm-007": placeholderTemplateBody,
		"form":           "body=Hi+" + url.QueryEscape("${user.first_name}") + ",+took+${duration.seconds}+s",
		"json":           `{"body":"Hi ${name}, your build ${build.id} finished."}`,
		"repeated":       "body=Hi+${user}&body=bye+${user}",
	} {
		result, blocked := inspectForm(a, runtime, body)
		if blocked || len(result.PlaceholderWaived) == 0 || !slices.Contains(result.RuleIDs, 932130) {
			t.Errorf("%s: blocked=%v waived=%v ids=%v", label, blocked, result.PlaceholderWaived, result.RuleIDs)
		}
		if !slices.Contains(result.PlaceholderWaived, 932130) || !slices.Contains(result.PlaceholderWaived, 933135) {
			t.Errorf("%s: waived %v, want 932130 and 933135", label, result.PlaceholderWaived)
		}
	}
	a, runtime = proseRuntime(t, "block", func(o *managedSignatureOptions) { o.PlaceholderConfirmation = "off" })
	if result, blocked := inspectForm(a, runtime, "body=Hi+${name}"); !blocked || len(result.PlaceholderWaived) != 0 {
		t.Errorf("off: blocked=%v waived=%v", blocked, result.PlaceholderWaived)
	}
}

// TestPlaceholderLookAlikesStayBlocked: operators, calls, lookups, blocked
// names, placeholders hiding commands, over-bound shapes and one bad value
// of an otherwise good argument keep their weight.
func TestPlaceholderLookAlikesStayBlocked(t *testing.T) {
	t.Parallel()
	a, runtime := proseRuntime(t, "block", nil)
	for name, body := range map[string]string{
		"default operator": "body=${x:-y}",
		"substitution":     "body=${path//:/+}",
		"length":           "body=${%23x}",
		"jndi lookup":      "body=${jndi:ldap://evil/x}",
		"nested":           "body=${${x}}",
		"blocked name":     "body=Hi+${IFS}",
		"class name":       "body=${java.lang.Runtime}",
		"hidden command":   "body=cat${x}/etc/passwd",
		"semicolon":        "body=Hi+${name};+id",
		"dollar word":      "body=Hi+${name},+see+$config",
		"name over bound":  "body=Hi+${" + strings.Repeat("a", 65) + "}",
		"value over bound": "body=" + strings.Repeat("word+", 820) + "${name}",
		"second value":     "body=Hi+${user}&body=" + url.QueryEscape("${x:-y}"),
		"other field":      "body=Hi+${user}&note=${x:-y}",
		"symbol in text":   "body=" + url.QueryEscape("© ${year} text"),
	} {
		if result, blocked := inspectForm(a, runtime, body); !blocked {
			t.Errorf("%s: passed, ids=%v waived=%v", name, result.RuleIDs, result.PlaceholderWaived)
		}
	}
}

// TestPlaceholdersOnlyInArguments: a header or path segment is inspected as
// an argument as well, but never confirmed.
func TestPlaceholdersOnlyInArguments(t *testing.T) {
	t.Parallel()
	a, runtime := proseRuntime(t, "block", nil)
	r := proseRequest("POST", "/profile", "a=b")
	defer func() { _ = r.Body.Close() }()
	r.Header.Set("X-Template", "Hi ${name}")
	if result, blocked, _ := a.inspectManaged(runtime, r, netip.MustParseAddr("203.0.113.4")); !blocked || len(result.PlaceholderWaived) != 0 {
		t.Errorf("header: blocked=%v waived=%v ids=%v", blocked, result.PlaceholderWaived, result.RuleIDs)
	}
}

func TestPlaceholderRulesAreShellAndPHPOnly(t *testing.T) {
	t.Parallel()
	for id, want := range map[int]bool{920270: false, 930120: false, 932130: true, 932160: false, 933135: true, 933160: false, 941100: false, 942550: false, 949110: false, 600010: false} {
		if placeholderRule(id) != want {
			t.Errorf("placeholderRule(%d) = %v, id must be %v", id, placeholderRule(id), want)
		}
	}
}

// placeholderMatch is a match on the request argument "body".
type placeholderMatch struct{ types.MatchData }

func (placeholderMatch) Variable() variables.RuleVariable { return variables.Args }
func (placeholderMatch) Key() string                      { return "body" }

// TestPlaceholderOtherRulesStillCount: protocol, file-access and bot rules
// keep their weight on confirmed template text.
func TestPlaceholderOtherRulesStillCount(t *testing.T) {
	t.Parallel()
	w := waiverContext{modes: waiverModes{placeholders: true}, placeholder: waiverFamily{seen: map[int]bool{}}, placeholders: placeholderArguments{"ARGS:body": true}}
	if w.waivePlaceholder(nil, 932160, placeholderMatch{}, 5) || w.removed != 0 {
		t.Errorf("another RCE rule was waived, weight %d", w.removed)
	}
	if !w.waivePlaceholder(nil, 932130, placeholderMatch{}, 5) || w.removed != 5 {
		t.Errorf("the shell expression rule was not waived, weight %d", w.removed)
	}
}

func TestPlaceholderConfirmationSetting(t *testing.T) {
	t.Parallel()
	options, e := normalizeManagedSignatures(managedSignatureOptions{SetID: "x", Mode: "block"})
	if e != nil || options.PlaceholderConfirmation != "on" {
		t.Errorf("default = %q, %v", options.PlaceholderConfirmation, e)
	}
	if _, e := normalizeManagedSignatures(managedSignatureOptions{SetID: "x", Mode: "block", PlaceholderConfirmation: "maybe"}); e == nil {
		t.Error("an unknown value must be rejected")
	}
	member := func(value string) scopeMember {
		return scopeMember{managed: managedSignatureOptions{SetID: "x", Mode: "block", PlaceholderConfirmation: value}}
	}
	out, e := composeManagedOptions([]scopeMember{member("on"), member("off"), member("on")})
	if e != nil || out.PlaceholderConfirmation != "off" {
		t.Errorf("stacked = %q, %v; want off", out.PlaceholderConfirmation, e)
	}
	if !(managedSignatureOptions{PlaceholderConfirmation: "on"}).appliesThreshold() {
		t.Error("placeholder confirmation alone must apply the threshold")
	}
}

// BenchmarkPlaceholderScan pins the cost of the shape check: one pass over a
// bounded value, the same order for template text, for attacks that fail the
// name check late, and for text without any placeholder.
func BenchmarkPlaceholderScan(b *testing.B) {
	shapes := map[string]string{
		"benign 4 KiB":         strings.Repeat("Hi ${user.name} ", 253),
		"attack 4 KiB":         strings.Repeat("${x:-", 400) + "y}",
		"nested 4 KiB":         strings.Repeat("${", 2048),
		"no placeholder 4 KiB": strings.Repeat("word ", 820),
	}
	for name, value := range shapes {
		b.Run(name, func(b *testing.B) {
			for range b.N {
				isPlaceholderText(value)
			}
		})
	}
}
