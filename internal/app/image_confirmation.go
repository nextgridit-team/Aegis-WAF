package app

import (
	"bytes"
	"encoding/base64"
	"strings"

	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/types"
)

// Image confirmation (issue #296). Signature pads, avatar croppers and
// screenshot tools send images as data URLs. CRS reads the URL itself as an
// attack: ";base64," as a shell command (932235, 932260), "data:" as a request
// forgery (934170) and as script (941130, 941170), so every such image was
// refused.
//
// With the option on, the weight of the attack rules on a request argument is
// not counted when the whole value is one Base64 data URL of a raster image,
// the content starts like the declared type, and no code can be run from it
// (embedded_code.go). Such a value consists of a fixed prefix and Base64
// characters, so what a rule finds in it is the prefix or chance.

// imagePrefixes maps the data URL prefixes of the accepted types to the check
// of the first bytes. SVG is not among them, because it can hold script.
var imagePrefixes = map[string]func([]byte) bool{
	"data:image/png;base64":  func(b []byte) bool { return bytes.HasPrefix(b, []byte("\x89PNG\r\n\x1a\n")) },
	"data:image/jpeg;base64": isJPEG,
	"data:image/jpg;base64":  isJPEG,
	"data:image/gif;base64": func(b []byte) bool {
		return bytes.HasPrefix(b, []byte("GIF87a")) || bytes.HasPrefix(b, []byte("GIF89a"))
	},
	"data:image/webp;base64": func(b []byte) bool {
		return len(b) > 12 && bytes.HasPrefix(b, []byte("RIFF")) && bytes.Equal(b[8:12], []byte("WEBP"))
	},
}

func isJPEG(b []byte) bool { return bytes.HasPrefix(b, []byte("\xff\xd8\xff")) }

// imageRule reports whether a rule belongs to the CRS attack families, from
// file access (930) to Java (944).
func imageRule(id int) bool { return id >= 930000 && id < 945000 }

// isImageURL reports whether a value is exactly one image data URL.
func isImageURL(value string) bool {
	prefix, encoded, found := strings.Cut(value, ",")
	matches := imagePrefixes[prefix]
	// The decoder skips line breaks, which must not be in the value.
	if !found || matches == nil || strings.ContainsAny(encoded, "\r\n") {
		return false
	}
	content, e := base64.StdEncoding.Strict().DecodeString(encoded)
	return e == nil && matches(content) && !holdsCode(content)
}

// imageArguments remembers, per request, whether all values of an argument are
// images, so each value is decoded once however many rules matched it.
type imageArguments map[string]bool

// confirmed reports whether every value of the matched argument is an image.
// Headers and path segments that Aegis inspects as arguments never are.
func (m imageArguments) confirmed(state plugintypes.TransactionState, data types.MatchData) bool {
	id := data.Variable().Name() + ":" + data.Key()
	verdict, known := m[id]
	if !known {
		verdict = allImages(argumentValues(state, data))
		m[id] = verdict
	}
	return verdict
}

func allImages(values []string) bool {
	for _, value := range values {
		if !isImageURL(value) {
			return false
		}
	}
	return len(values) > 0
}

// waiveImage removes the weight of one matched value when image confirmation
// claims it, and reports whether it did.
func (w *waiverContext) waiveImage(state plugintypes.TransactionState, id int, data types.MatchData, weight int) bool {
	if !w.modes.images || !imageRule(id) || !w.images.confirmed(state, data) {
		return false
	}
	w.removed += weight
	w.image.add(id)
	return true
}

// normalizeImageConfirmation defaults the option to on and rejects values
// other than on and off.
func normalizeImageConfirmation(value string) (string, error) {
	switch value {
	case "":
		return "on", nil
	case "on", "off":
		return value, nil
	}
	return value, refused("image confirmation must be on or off", refusalProblem{Code: codeInvalidValue, Field: "spec.managed_signatures.image_confirmation", Received: value, Allowed: []string{"on", "off"}, Hint: "set the option to on or off"})
}

// image data-URL confirmation options (#405: moved from normalizeManagedSignatures;
// the body is unchanged, the option struct is now taken by pointer).
func normalizeImageOptions(o *managedSignatureOptions) error {
	v, e := normalizeImageConfirmation(o.ImageConfirmation)
	if e != nil {
		return e
	}
	o.ImageConfirmation = v
	return nil
}

func init() { registerOptionNormaliser(normalizeImageOptions) }
