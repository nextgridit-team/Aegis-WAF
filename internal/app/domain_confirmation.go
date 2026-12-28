package app

import (
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/types"
)

// Domain confirmation (issue #319). CRS 920440 refuses URLs that end in a
// restricted file extension. Its list holds .com for DOS programs, so it also
// refuses /whois/example.com and /users/dana@example.com.
//
// The rule's weight is not counted when the last path segment is a domain name
// or an e-mail address that ends in .com. A program can have such a name too:
// the names of the DOS programs and everything in program directories keep the
// weight, and so does every other extension.

// restrictedExtensionRule is CRS's rule for restricted file extensions.
const restrictedExtensionRule = 920440

// domainPathMaxBytes bounds the paths considered; longer ones always count.
const domainPathMaxBytes = 2048

// domainNameMaxBytes is the longest domain name DNS allows.
const domainNameMaxBytes = 253

const domainLabels = `(?:[a-z0-9_](?:[a-z0-9_\-]{0,61}[a-z0-9])?\.)+com`

var (
	comDomain  = regexp.MustCompile(`^(?:\*\.)?` + domainLabels + `$`)
	comAddress = regexp.MustCompile(`^[a-z0-9._+\-]{1,64}@` + domainLabels + `$`)
	// dosProgram names the .com programs of DOS and Windows, and the EICAR
	// test file.
	dosProgram = regexp.MustCompile(`^(?:assign|attrib|backup|chcp|cmd|command|debug|diskcomp|diskcopy|doskey|edit|eicar|format|graftabl|graphics|kb16|keyb|label|loadfix|mem|mode|more|print|recover|restore|share|sys|tree|win)\.com$`)
	// programDirectory names directories that web servers run programs from,
	// and those of DOS and Windows.
	programDirectory = regexp.MustCompile(`(?i)^(?:s?cgi(?:-?(?:bin|win|sys|local|shl|exe|dos))?|bin|scripts|msadc|iisadmpwd|_vti_bin|dos|windows|winnt|system|system32|syswow64|[a-z]:)$`)
)

// isDomainPath reports whether the last segment of an escaped URL path is a
// domain name or e-mail address ending in .com and not a DOS program.
func isDomainPath(path string) bool {
	if len(path) > domainPathMaxBytes {
		return false
	}
	segments := strings.Split(path, "/")
	last := len(segments) - 1
	if slices.ContainsFunc(segments[:last], hidesDomain) {
		return false
	}
	// Clients may encode the @ of an address; no other escape is accepted.
	name := strings.ToLower(strings.Replace(segments[last], "%40", "@", 1))
	_, domain, address := strings.Cut(name, "@")
	if address {
		return len(domain) <= domainNameMaxBytes && comAddress.MatchString(name)
	}
	return len(name) <= domainNameMaxBytes && comDomain.MatchString(name) && !dosProgram.MatchString(name)
}

// hidesDomain reports whether a directory of an escaped URL path leaves open
// what the last segment is: it is still encoded after one decoding, a server
// could split or resolve it differently, or it holds programs.
func hidesDomain(segment string) bool {
	directory, e := url.PathUnescape(segment)
	return e != nil || directory == ".." || strings.ContainsAny(directory, "%/\\;\x00") || programDirectory.MatchString(directory)
}

// waiveDomain removes the weight of 920440 when the path ends in a domain name
// or e-mail address, and reports whether it did. The rule has one match on the
// file name and one on the extension, but adds its weight once.
func (w *waiverContext) waiveDomain(state plugintypes.TransactionState, id int, data types.MatchData, weight int) bool {
	if !w.modes.domains || id != restrictedExtensionRule || data.Variable().Name() != "REQUEST_BASENAME" {
		return false
	}
	path, _, _ := strings.Cut(state.Variables().RequestURIRaw().Get(), "?")
	if !isDomainPath(path) {
		return false
	}
	w.removed += weight
	w.domain.add(id)
	return true
}

// normalizeDomainConfirmation defaults the option to on and rejects values
// other than on and off.
func normalizeDomainConfirmation(value string) (string, error) {
	if value == "" {
		return "on", nil
	}
	if !slices.Contains([]string{"on", "off"}, value) {
		return value, refused("domain confirmation must be on or off", refusalProblem{Code: codeInvalidValue, Field: "spec.managed_signatures.domain_confirmation", Received: value, Allowed: []string{"on", "off"}, Hint: "set the option to on or off"})
	}
	return value, nil
}

// domain confirmation options (#405: moved from normalizeManagedSignatures;
// the body is unchanged, the option struct is now taken by pointer).
func normalizeDomainOptions(o *managedSignatureOptions) error {
	v, e := normalizeDomainConfirmation(o.DomainConfirmation)
	if e != nil {
		return e
	}
	o.DomainConfirmation = v
	return nil
}

func init() { registerOptionNormaliser(normalizeDomainOptions) }
