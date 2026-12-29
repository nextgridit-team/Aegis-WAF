package app

import "strings"

// CRS v4.32.0 replaced 932120's file-based PowerShell name list with an inline
// regex that only accepts a command name at the start of a value or after a
// non-word character. A percent-encoded byte always ends in a word character
// (for example "%0a"), so an encoded separator in front of a PowerShell command
// no longer satisfies that boundary and the value passes. A backslash-hex
// escape ("\x0a") loses its backslash to 932120's t:cmdLine transform
// before the regex runs, leaving "x0a", which ends in a word character too.
// The v4.30.0 file list matched the name anywhere, so Aegis restores the lost
// matches in the compiled engine only: it accepts a percent-encoded byte —
// once or twice encoded — or the post-t:cmdLine residue of a backslash-hex
// escape ("x0a") before the command name. The transform also drops the
// backslash of a written-out escape, so a command name can stand directly
// behind the escape's letter; the patched boundary accepts that residue —
// the letter of a written-out line break, return or tab, the remains of a
// code point ("u003b", also behind "%") or of an octal escape ("073"), and,
// where a command can start, the letter of a form feed or vertical tab — in
// front of every name of the rule,
// not only the shell's own, while a name glued to an ordinary word or a
// hyphen keeps the rule's plain boundary and does not match. The stored set
// bytes, digest, rule ids and confirmation behavior stay unchanged.
const (
	powerShellRuleBoundary    = `(?i)(?:^|[^\-0-9a-z])(?:`
	powerShellEncodedBoundary = `(?i)(?:^|[^\-0-9a-z]|%[0-9a-f]{2}|%[0-9a-f]{4}|x[0-9a-f]{2})(?:[a-z0-9]*(?:[nrt]|u[0-9a-f]{4}|[0-7]{3})|[fv])?(?:`
)

// engineSignatureFiles returns the files compiled into the engine. For a CRS
// v4.32.0-style inline 932120 rule it patches only that rule's boundary in a
// copy, restores the word continuation of the Unix command rules
// (command_word_continuation.go), and extends rule 932340 with the shell
// command names of the rule set's Unix shell lists
// (starter_word_command_names.go), leaving the set's immutable files
// untouched.
func engineSignatureFiles(files signatureFS) signatureFS {
	return starterWordCommandNameFiles(commandWordContinuations(powerShellBoundaryFiles(files)))
}

// powerShellBoundaryFiles patches the 932120 rule's boundary in a copy, as
// engineSignatureFiles describes.
func powerShellBoundaryFiles(files signatureFS) signatureFS {
	var patched signatureFS
	for name, data := range files {
		if !strings.HasSuffix(name, ".conf") || !strings.Contains(string(data), "id:932120,") {
			continue
		}
		text := string(data)
		if !strings.Contains(text, powerShellRuleBoundary) {
			continue
		}
		if patched == nil {
			patched = signatureFS{}
			for otherName, otherData := range files {
				patched[otherName] = otherData
			}
		}
		patched[name] = []byte(strings.Replace(text, powerShellRuleBoundary, powerShellEncodedBoundary, 1))
	}
	if patched != nil {
		return patched
	}
	return files
}
