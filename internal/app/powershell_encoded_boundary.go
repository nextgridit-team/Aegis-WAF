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
// matches in the compiled engine only: it accepts a percent-encoded byte or
// the post-t:cmdLine residue of a backslash-hex escape ("x0a") before the
// command name. The stored set bytes, digest, rule ids and confirmation
// behavior stay unchanged.
const (
	powerShellRuleBoundary    = `(?i)(?:^|[^\-0-9a-z])(?:`
	powerShellEncodedBoundary = `(?i)(?:^|[^\-0-9a-z]|%[0-9a-f]{2}|x[0-9a-f]{2})(?:`
)

// engineSignatureFiles returns the files compiled into the engine. For a CRS
// v4.32.0-style inline 932120 rule it patches only that rule's boundary in a
// copy, leaving the set's immutable files untouched.
func engineSignatureFiles(files signatureFS) signatureFS {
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
