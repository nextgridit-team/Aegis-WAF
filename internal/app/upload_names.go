package app

import (
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/types"
	libinjection "github.com/corazawaf/libinjection-go"
)

// Upload-name confirmation (issue #252). CRS 920120 refuses every upload whose
// file name contains an apostrophe, semicolon, equals sign, double quote or
// backslash, so "O'Brien CV.pdf" cannot be uploaded. The rule stops names that
// make another parser see a second name or a different file type, and it is
// also the only rule at the default paranoia that stops SQL text in a name.
//
// With the option on, its weight on file names is not counted when both hold:
//   - every part header has the exact form browsers send, one quoted name and
//     one quoted file name without escapes, so all parsers see the same name;
//   - every name in the request that needs the waiver is an ordinary name:
//     apostrophes inside or directly after words, semicolons only before a
//     number, and no file extension in front of either.
//
// The verdict covers the whole request: one other name keeps the weight of
// all. Confirmed names then run through the CRS attack detectors like an
// argument. Hits on the form field name always count.

const (
	uploadNameRule = 920120
	// uploadNameMaxBytes is the longest file name common file systems store.
	uploadNameMaxBytes = 255
	// uploadNameLimit bounds the names confirmed and inspected per request.
	uploadNameLimit = 32
	// uploadNameSyntax are the characters 920120 refuses, and the percent sign
	// that can encode them.
	uploadNameSyntax = `'";=\%`
)

var (
	uploadDisposition = regexp.MustCompile(`^form-data; name="[^"\\\x00-\x1f\x7f]*"(?:; filename="([^"\\\x00-\x1f\x7f]*)")?$`)
	// uploadExtension finds a file extension in front of the point where
	// another parser could cut the name. Digits alone are not an extension.
	uploadExtension = regexp.MustCompile(`\.([0-9A-Za-z_]{2,})[\s.]*$`)
	uploadDigits    = regexp.MustCompile(`^[0-9]+$`)
	// uploadNumber is what may follow a semicolon: a number is no command.
	uploadNumber = regexp.MustCompile(`^ ?[0-9]+(?:[-_. ;]|$)`)
	uploadWord   = regexp.MustCompile(`^\p{Zs}?([\p{L}\p{M}\p{N}_]+)`)
	uploadCall   = regexp.MustCompile(`[\p{L}\p{M}\p{N}_]\(`)
	// uploadStatement finds words that let text between two apostrophes read
	// from a table.
	uploadStatement = regexp.MustCompile(`(?i)\b(?:select|from|where|union|having|into|table|values)\b`)
)

// uploadOperators are the words SQL accepts directly after a string literal.
// Any other word there is a syntax error or a harmless alias.
var uploadOperators = markupSet(`and or xor not like ilike rlike regexp similar between in is isnull notnull div mod
	glob match collate escape at as union intersect except minus from where group order having limit offset fetch for
	into procedure window returning on using join when then else end asc desc sounds member overlaps contains`)

// uploadNames is the per-request verdict on the uploaded file names.
type uploadNames struct {
	checked   bool
	confirmed []string
}

// uploadCharacter reports whether an ordinary file name may hold the character.
// Modifier letters and full-width forms are left out, because some databases
// turn them into the plain quote or letter they resemble.
func uploadCharacter(r rune) bool {
	if r >= 0xff00 && r <= 0xffef || unicode.Is(unicode.Lm, r) && r != 'ー' && r != '々' {
		return false
	}
	return unicode.In(r, unicode.L, unicode.M, unicode.Nd, unicode.Zs) || strings.ContainsRune("';.,-_()[]!", r)
}

// uploadApostrophe checks what surrounds one apostrophe: a word in front, and
// behind it another word that SQL does not accept after a string.
func uploadApostrophe(before, after string) bool {
	previous, _ := utf8.DecodeLastRuneInString(before)
	if !unicode.In(previous, unicode.L, unicode.M, unicode.Nd) {
		return false
	}
	word := uploadWord.FindStringSubmatch(after)
	return word != nil && !uploadOperators[strings.ToLower(word[1])]
}

// uploadSeparators checks every apostrophe and semicolon of a name.
func uploadSeparators(name string) bool {
	for i, r := range name {
		if r != '\'' && r != ';' {
			continue
		}
		before, after := name[:i], name[i+1:]
		if extension := uploadExtension.FindStringSubmatch(before); extension != nil && !uploadDigits.MatchString(extension[1]) {
			return false
		}
		if r == ';' && !uploadNumber.MatchString(after) || r == '\'' && !uploadApostrophe(before, after) {
			return false
		}
	}
	return true
}

// uploadText reports whether a name holds only characters of ordinary names,
// within the length bound, and no SQL comment or path traversal.
func uploadText(name string) bool {
	if len(name) > uploadNameMaxBytes || !utf8.ValidString(name) {
		return false
	}
	for _, r := range name {
		if !uploadCharacter(r) {
			return false
		}
	}
	return !strings.Contains(name, "--") && !strings.Contains(name, "..")
}

// ordinaryUploadName reports whether a file name with an apostrophe or a
// semicolon is an ordinary name.
func ordinaryUploadName(name string) bool {
	if !uploadText(name) || uploadCall.MatchString(name) || !uploadSeparators(name) {
		return false
	}
	sqli, _ := libinjection.IsSQLi(name)
	return !sqli
}

// uploadContinues reports whether a name holds what could continue an SQL
// statement after its string was closed: a list, a call or a table read.
func uploadContinues(name string) bool {
	return strings.ContainsAny(name, "(,") || uploadStatement.MatchString(name)
}

// uploadNamesStrict reports whether the names together could close an SQL string
// and still leave a complete statement: a second apostrophe opens the string
// again, and a semicolon ends the statement early. A single apostrophe alone
// leaves the string open, which no statement allows.
func uploadNamesStrict(names []string) bool {
	all := strings.Join(names, "")
	apostrophes := strings.Count(all, "'")
	return apostrophes > 1 || apostrophes == 1 && strings.Contains(all, ";")
}

// uploadCandidates returns the file names that need the waiver. ok is false
// when a part header does not have the exact form browsers send.
func uploadCandidates(state plugintypes.TransactionState) (names []string, ok bool) {
	variables := state.Variables()
	if strict := variables.MultipartStrictError().Get(); strict != "" && strict != "0" {
		return nil, false
	}
	for _, header := range variables.MultipartPartHeaders().FindAll() {
		value, found := strings.CutPrefix(header.Value(), "Content-Disposition: ")
		if !found {
			continue
		}
		disposition := uploadDisposition.FindStringSubmatch(value)
		if disposition == nil {
			return nil, false
		}
		if strings.ContainsAny(disposition[1], uploadNameSyntax) {
			names = append(names, disposition[1])
		}
	}
	return names, len(names) <= uploadNameLimit
}

// confirmUploadNames returns the names that need the waiver when all of them
// are ordinary, and nothing otherwise.
func confirmUploadNames(state plugintypes.TransactionState) []string {
	names, ok := uploadCandidates(state)
	if !ok {
		return nil
	}
	strict := uploadNamesStrict(names)
	for _, name := range names {
		if !ordinaryUploadName(name) || strict && uploadContinues(name) {
			return nil
		}
	}
	return names
}

// waiveUploadName removes the weight of 920120 on one file name when the
// request's names are confirmed, and reports whether it did.
func (w *waiverContext) waiveUploadName(state plugintypes.TransactionState, id int, data types.MatchData, weight int) bool {
	if !w.modes.uploads || id != uploadNameRule || data.Variable().Name() != "FILES" {
		return false
	}
	if !w.uploads.checked {
		w.uploads = uploadNames{checked: true, confirmed: confirmUploadNames(state)}
	}
	if len(w.uploads.confirmed) == 0 {
		return false
	}
	w.removed += weight
	return true
}

// uploadInspection lists the confirmed names for the attack detectors.
func uploadInspection(names []string) []decodeCandidate {
	candidates := make([]decodeCandidate, 0, len(names))
	for _, name := range names {
		candidates = append(candidates, decodeCandidate{name: "file_name", field: "FILES", chain: []string{"file_name"}, value: name})
	}
	return candidates
}

// normalizeUploadNames defaults the option to on and rejects values other than
// on and off.
func normalizeUploadNames(value string) (string, error) {
	switch value {
	case "":
		return "on", nil
	case "on", "off":
		return value, nil
	}
	return value, refused("upload name confirmation must be on or off", refusalProblem{Code: codeInvalidValue, Field: "spec.managed_signatures.upload_name_confirmation", Received: value, Allowed: []string{"on", "off"}, Hint: "set the option to on or off"})
}

// upload-name confirmation options (#405: moved from normalizeManagedSignatures;
// the body is unchanged, the option struct is now taken by pointer).
func normalizeUploadNameOptions(o *managedSignatureOptions) error {
	v, e := normalizeUploadNames(o.UploadNames)
	if e != nil {
		return e
	}
	o.UploadNames = v
	return nil
}

func init() { registerOptionNormaliser(normalizeUploadNameOptions) }
