package app

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// The engine compiles case-insensitive patterns through a rewrite that
// appends the folded case ranges after the members of every character
// class, so a class whose last member is a literal hyphen does not survive
// the compile unchanged. Our pattern sources spell the hyphen first, where
// no range can form. This test walks the rule sources the engine compiles
// from our own repository — the detection pack under rules/community and
// the pattern pieces the extensions of engineSignatureFiles inject — and
// fails when one of them ends a case-insensitive class in a literal
// hyphen, so the spelling cannot come back.

// signatureClassRuleArgument reads the @rx pattern of a SecLang rule.
var signatureClassRuleArgument = regexp.MustCompile(`"@rx ((?:[^"\\\n]|\\.)+)"`)

// signatureClassCaseFold walks a pattern the way the engine's
// case-insensitive rewrite does and reports, for each character class it
// passes, whether the class stands under a case-insensitive scope.
func signatureClassCaseFold(pattern string) map[int]bool {
	states := map[int]bool{}
	fold := false
	var stack []bool
	i := 0
	for i < len(pattern) {
		switch c := pattern[i]; c {
		case '\\':
			i += 2
		case '[':
			// Classes never change the fold state; skip to the end.
			states[i] = fold
			i = signatureSkipClass(pattern, i)
		case '(':
			stack = append(stack, fold)
			if i+1 >= len(pattern) || pattern[i+1] != '?' {
				i++
				continue
			}
			k := i + 2
			for k < len(pattern) && (pattern[k] == '-' || isSignatureClassLetter(pattern[k])) {
				k++
			}
			if k >= len(pattern) || (pattern[k] != ':' && pattern[k] != ')') {
				i++
				continue
			}
			on, off, _ := strings.Cut(pattern[i+2:k], "-")
			next := fold
			if strings.Contains(on, "i") {
				next = true
			}
			if strings.Contains(off, "i") {
				next = false
			}
			if pattern[k] == ')' {
				stack = stack[:len(stack)-1]
			}
			fold = next
			i = k + 1
		case ')':
			if n := len(stack); n > 0 {
				fold = stack[n-1]
				stack = stack[:n-1]
			}
			i++
		default:
			i++
		}
	}
	return states
}

func isSignatureClassLetter(c byte) bool { return c|0x20 >= 'a' && c|0x20 <= 'z' }

// signatureSkipClass returns the offset after the class that starts at i,
// or the end of the pattern when the class never closes.
func signatureSkipClass(pattern string, i int) int {
	j := i + 1
	if j < len(pattern) && pattern[j] == '^' {
		j++
	}
	if j < len(pattern) && pattern[j] == ']' {
		j++
	}
	for j < len(pattern) && pattern[j] != ']' {
		if pattern[j] == '\\' {
			j++
		}
		j++
	}
	if j < len(pattern) {
		j++
	}
	return j
}

// signatureTrailingHyphenClasses returns the classes of pattern whose last
// member is a literal hyphen together with the fold state at the class.
func signatureTrailingHyphenClasses(pattern string) []struct {
	class string
	fold  bool
} {
	var out []struct {
		class string
		fold  bool
	}
	states := signatureClassCaseFold(pattern)
	i := 0
	for i < len(pattern) {
		if pattern[i] == '\\' {
			i += 2
			continue
		}
		if pattern[i] != '[' {
			i++
			continue
		}
		end := signatureSkipClass(pattern, i)
		if end > len(pattern) || end <= i+1 || pattern[end-1] != ']' {
			i = end
			continue
		}
		body := pattern[i+1 : end-1]
		body = strings.TrimPrefix(body, "^")
		// The first member can be a literal closing bracket.
		body = strings.TrimPrefix(body, "]")
		if strings.HasSuffix(body, "-") && !strings.HasSuffix(body, "\\-") && !strings.HasSuffix(body, "\\\\-") {
			out = append(out, struct {
				class string
				fold  bool
			}{pattern[i:end], states[i]})
		}
		i = end
	}
	return out
}

// signaturePatternSources returns the pattern pieces of ours that the
// engine compiles: the pattern fragments the extensions inject, beside the
// @rx patterns of the shipped detection pack's rule files.
func signaturePatternSources(t *testing.T) map[string]string {
	t.Helper()
	sources := map[string]string{
		// The pieces are read under the flags of the rule patterns the
		// engine compiles them into, so the classes are checked under the
		// same case-insensitive scope.
		"starter word extension": starterWordCommandFlags + starterWordCommandPrefix + "sh" + starterWordCommandSuffix,
		"word continuation":      starterWordCommandFlags + restoredWordContinuation,
		"powershell boundary":    powerShellEncodedBoundary,
	}
	matches, e := filepath.Glob("../../rules/community/detections/*.conf")
	if e != nil {
		t.Fatal(e)
	}
	for _, path := range matches {
		raw, e := os.ReadFile(path)
		if e != nil {
			t.Fatal(e)
		}
		for _, match := range signatureClassRuleArgument.FindAllStringSubmatch(string(raw), -1) {
			sources[filepath.Base(path)] = match[1]
		}
	}
	return sources
}

func TestSignaturePatternClassHyphenPlacement(t *testing.T) {
	for source, pattern := range signaturePatternSources(t) {
		for _, hit := range signatureTrailingHyphenClasses(pattern) {
			if !hit.fold {
				continue
			}
			t.Errorf("%s: case-insensitive pattern ends a character class in a literal hyphen (%s); spell the hyphen first: %s",
				source, hit.class, pattern)
		}
	}
}
