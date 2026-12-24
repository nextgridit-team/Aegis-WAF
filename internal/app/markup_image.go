package app

import (
	"bytes"
	"encoding/base64"
	"regexp"
	"strings"

	"github.com/corazawaf/libinjection-go"
)

// Image data URLs inside inert markup (issue #300). A rich-text editor
// inserts a pasted picture as <img src="data:image/png;base64,...">, and CRS
// reads the Base64 blob as an attack: shell-command patterns by chance
// (932235, 932260) and script-looking substrings (941130, 941170), so every
// such save was refused. markup_confirmation accepts an img src that is one
// image data URL when the URL passes this check: a raster type from the table
// below, strict Base64 without line breaks, content that starts like the
// declared type, and no markup or interpreter tag in the content. SVG and
// text/html are not in the table because they can hold script.
//
// The code screen looks for full interpreter and markup tags, not for a bare
// "<?": compressed image data contains those two bytes by chance about once
// in 64 KiB, while a full opening tag ("<?php", "<%", "<script", ...) is never
// chance. A bare "<?" or "<%" counts as code only when readable text follows
// it, the same legibility bound the standalone image confirmation (#296)
// uses; when that confirmation merges, this screen can be unified with its
// holdsCode scan.

// markupImagePrefixes maps the data URL prefixes of the accepted raster types
// to the check of the content's first bytes.
var markupImagePrefixes = map[string]func([]byte) bool{
	"data:image/png;base64":  func(b []byte) bool { return bytes.HasPrefix(b, []byte("\x89PNG\r\n\x1a\n")) },
	"data:image/jpeg;base64": markupIsJPEG,
	"data:image/jpg;base64":  markupIsJPEG,
	"data:image/gif;base64": func(b []byte) bool {
		return bytes.HasPrefix(b, []byte("GIF87a")) || bytes.HasPrefix(b, []byte("GIF89a"))
	},
	"data:image/webp;base64": func(b []byte) bool {
		return len(b) > 12 && bytes.HasPrefix(b, []byte("RIFF")) && bytes.Equal(b[8:12], []byte("WEBP"))
	},
}

// markupImageMaxBytes bounds the decoded picture a confirmed save may carry;
// a value is already bounded by the markup confirmation's own limit.
const markupImageMaxBytes = 32 * 1024

// markupImageLegible is how many readable characters behind "<?" or "<%" make
// it code. Random bytes after a chance two-byte tag are almost never this
// readable.
const markupImageLegible = 8

func markupIsJPEG(b []byte) bool { return bytes.HasPrefix(b, []byte("\xff\xd8\xff")) }

// markupImageCodeTags are the opening tags that a browser or an interpreter
// could run, in a full match; they are never chance in compressed data.
var markupImageCodeTags = [][]byte{
	[]byte("<?php"), []byte("<?="), []byte("<script"), []byte("</script"),
	[]byte("<svg"), []byte("<iframe"), []byte("<html"), []byte("<!doctype"),
	[]byte("__halt_compiler"),
}

// markupImageXMLDecl is an XML declaration or an XMP metadata header, which
// photo editors write and which ends PHP code in front of data.
var markupImageXMLDecl = regexp.MustCompile(`^(?:xml|xpacket)[ \t\r\n]+[a-z]+[ \t\r\n]*=`)

// markupImageHoldsCode reports whether the decoded content may hold markup
// or code that a browser or an interpreter could run.
func markupImageHoldsCode(content []byte) bool {
	for _, tag := range markupImageCodeTags {
		if bytes.Contains(content, tag) {
			return true
		}
	}
	for _, open := range [][]byte{[]byte("<?"), []byte("<%")} {
		searched := 0
		for {
			found := bytes.Index(content[searched:], open)
			if found < 0 {
				break
			}
			after := searched + found + len(open)
			if markupImageLegibleAfter(content, after) {
				return true
			}
			searched = after
		}
	}
	return markupImageXMLDecl.Match(content)
}

// markupImageLegibleAfter reports whether at least markupImageLegible
// readable characters follow position in content.
func markupImageLegibleAfter(content []byte, position int) bool {
	readable := 0
	for _, b := range content[position:] {
		if b < 0x20 || b > 0x7e {
			readable = 0
		} else {
			readable++
			if readable >= markupImageLegible {
				return true
			}
		}
	}
	return false
}

// markupPictureTextPattern is the prose shape opened to single words, because
// editor saves label pictures with them ("Before:"), and with a trailing
// colon, because they lead into a picture with one ("Here is the
// screenshot:"). The shape keeps a run out of any metacharacter, attribute
// context or executable URL scheme, so text that passes it cannot carry an
// executable payload; a rule that reads words in it is a false positive of
// the sentence-confirmation class.
var markupPictureTextPattern = regexp.MustCompile(`^[\p{L}\p{N}]+(?:[ ,.!?:]+[\p{L}\p{N}]+)*[.!?:]?$`)

// markupPictureText reports whether a text run of a picture-bearing save is
// plain prose that leads into the picture: the shape above, and libinjection
// finds neither SQLi nor XSS in it.
func markupPictureText(text string) bool {
	text = strings.TrimSpace(text)
	if text == "" || len(text) > proseMaxBytes || !markupPictureTextPattern.MatchString(text) {
		return false
	}
	if sqli, _ := libinjection.IsSQLi(text); sqli {
		return false
	}
	return !libinjection.IsXSS(text)
}

// markupImageData reports whether a value is exactly one image data URL of
// an accepted raster type whose content matches it and holds no code.
func markupImageData(value string) bool {
	prefix, encoded, found := strings.Cut(value, ",")
	matches := markupImagePrefixes[prefix]
	// The decoder skips line breaks, which must not be in the value. A space
	// in the encoded part is the urlDecodeUni view of a "+" — the transform
	// the XSS-family rules apply before matching — and no Base64 string holds
	// a space of its own, so mapping it back is unambiguous and changes no
	// byte of the decoded content the checks below see.
	if !found || matches == nil || strings.ContainsAny(encoded, "\r\n") {
		return false
	}
	encoded = strings.ReplaceAll(encoded, " ", "+")
	if len(encoded) > base64.StdEncoding.EncodedLen(markupImageMaxBytes) {
		return false
	}
	content, e := base64.StdEncoding.Strict().DecodeString(encoded)
	return e == nil && matches(content) && !markupImageHoldsCode(content)
}
