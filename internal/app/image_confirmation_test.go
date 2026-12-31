package app

import (
	"encoding/base64"
	"math/rand"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/corazawaf/coraza/v3/types"
	"github.com/corazawaf/coraza/v3/types/variables"
)

const (
	pngStart  = "\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR"
	jpegStart = "\xff\xd8\xff\xe0\x00\x10JFIF\x00"
	webpStart = "RIFF\x24\x00\x00\x00WEBPVP8 "
)

// imageURL builds a data URL whose content is a start and random bytes.
func imageURL(kind, start string, size int) string {
	random := rand.New(rand.NewSource(int64(size))) //nolint:gosec // reproducible test data, not a secret
	content := make([]byte, size)
	_, _ = random.Read(content)
	return "data:image/" + kind + ";base64," + base64.StdEncoding.EncodeToString(append([]byte(start), content...))
}

func inspectForm(a *App, runtime *managedSignatureRuntime, options managedSignatureOptions, body string) (managedSignatureResult, bool) {
	r := proseRequest("POST", "/profile", body)
	defer func() { _ = r.Body.Close() }()
	if strings.HasPrefix(body, "{") {
		r.Header.Set("Content-Type", "application/json")
	}
	result, blocked, _ := a.inspectManaged(runtime, options, r, netip.MustParseAddr("203.0.113.4"))
	return result, blocked
}

func TestImagesPassWithEvidence(t *testing.T) {
	t.Parallel()
	a, runtime, options := proseRuntime(t, "block", nil)
	for kind, start := range map[string]string{"png": pngStart, "jpeg": jpegStart, "jpg": jpegStart, "gif": gifStart, "webp": webpStart} {
		image := imageURL(kind, start, 300)
		for label, body := range map[string]string{
			"form": "name=Dana&image=" + url.QueryEscape(image), "json": `{"images":["` + image + `"]}`,
			"repeated": "image=" + url.QueryEscape(image) + "&image=" + url.QueryEscape(image),
		} {
			result, blocked := inspectForm(a, runtime, options, body)
			if blocked || len(result.ImageWaived) == 0 || !slices.Contains(result.RuleIDs, 932235) {
				t.Errorf("%s %s: blocked=%v waived=%v ids=%v", kind, label, blocked, result.ImageWaived, result.RuleIDs)
			}
		}
	}
	body := "image=" + url.QueryEscape(imageURL("png", pngStart, 300))
	a, runtime, options = proseRuntime(t, "block", func(o *managedSignatureOptions) { o.ImageConfirmation = "off" })
	if result, blocked := inspectForm(a, runtime, options, body); !blocked || len(result.ImageWaived) != 0 {
		t.Errorf("off: blocked=%v waived=%v", blocked, result.ImageWaived)
	}
}

// TestLookAlikesStayBlocked: values that are not exactly one image, and hits
// outside the image.
func TestLookAlikesStayBlocked(t *testing.T) {
	t.Parallel()
	a, runtime, options := proseRuntime(t, "block", nil)
	image := imageURL("png", pngStart, 300)
	encode := func(kind, content string) string {
		return "data:" + kind + ";base64," + base64.StdEncoding.EncodeToString([]byte(content))
	}
	for name, body := range map[string]string{
		"SVG":             "image=" + url.QueryEscape(encode("image/svg+xml", "<svg/>")),
		"wrong type":      "image=" + url.QueryEscape(encode("image/png", jpegStart)),
		"not an image":    "image=" + url.QueryEscape(encode("image/gif", "hello world")),
		"code in it":      "image=" + url.QueryEscape(encode("image/png", pngStart+"<?php f();")),
		"text behind it":  "image=" + url.QueryEscape(image+";cat /etc/passwd"),
		"text before it":  "image=" + url.QueryEscape("x"+image),
		"line break":      "image=" + url.QueryEscape(image[:60]+"\n"+image[60:]),
		"parameter":       "image=" + url.QueryEscape(strings.Replace(image, ";base64", ";charset=utf-7;base64", 1)),
		"second value":    "image=" + url.QueryEscape(image) + "&image=" + url.QueryEscape("x; cat /etc/passwd"),
		"another field":   "image=" + url.QueryEscape(image) + "&note=" + url.QueryEscape("x; cat /etc/passwd"),
		"as a field name": url.QueryEscape(image) + "=1",
	} {
		if result, blocked := inspectForm(a, runtime, options, body); !blocked {
			t.Errorf("%s: passed, ids=%v waived=%v", name, result.RuleIDs, result.ImageWaived)
		}
	}
}

// TestImagesOnlyInArguments: a header or path segment is inspected as an
// argument as well, but never confirmed.
func TestImagesOnlyInArguments(t *testing.T) {
	t.Parallel()
	a, runtime, options := proseRuntime(t, "block", nil)
	r := proseRequest("POST", "/profile", "a=b")
	defer func() { _ = r.Body.Close() }()
	r.Header.Set("X-Image", imageURL("png", pngStart, 300))
	if result, blocked, _ := a.inspectManaged(runtime, options, r, netip.MustParseAddr("203.0.113.4")); !blocked || len(result.ImageWaived) != 0 {
		t.Errorf("header: blocked=%v waived=%v ids=%v", blocked, result.ImageWaived, result.RuleIDs)
	}
}

func TestImageRulesAreTheAttackFamilies(t *testing.T) {
	t.Parallel()
	for id, want := range map[int]bool{920420: false, 921130: false, 930100: true, 932235: true, 941170: true, 944110: true, 949110: false, 600010: false} {
		if imageRule(id) != want {
			t.Errorf("imageRule(%d) = %v", id, !want)
		}
	}
}

// imageMatch is a match on the request argument "image".
type imageMatch struct{ types.MatchData }

func (imageMatch) Variable() variables.RuleVariable { return variables.Args }
func (imageMatch) Key() string                      { return "image" }

// TestOtherRulesStillCount: protocol, bot and custom rules keep their weight on
// a confirmed image.
func TestOtherRulesStillCount(t *testing.T) {
	t.Parallel()
	w := waiverContext{modes: waiverModes{images: true}, image: waiverFamily{seen: map[int]bool{}}, images: imageArguments{"ARGS:image": true}}
	if w.waiveImage(nil, 920270, imageMatch{}, 5) || w.removed != 0 {
		t.Errorf("a protocol rule was waived, weight %d", w.removed)
	}
	if !w.waiveImage(nil, 932235, imageMatch{}, 5) || w.removed != 5 {
		t.Errorf("an attack rule was not waived, weight %d", w.removed)
	}
}

func TestImageConfirmationSetting(t *testing.T) {
	t.Parallel()
	options, e := normalizeManagedSignatures(managedSignatureOptions{SetID: "x", Mode: "block"})
	if e != nil || options.ImageConfirmation != "on" {
		t.Errorf("default = %q, %v", options.ImageConfirmation, e)
	}
	if _, e := normalizeManagedSignatures(managedSignatureOptions{SetID: "x", Mode: "block", ImageConfirmation: "maybe"}); e == nil {
		t.Error("an unknown value must be rejected")
	}
	member := func(value string) scopeMember {
		return scopeMember{managed: managedSignatureOptions{SetID: "x", Mode: "block", ImageConfirmation: value}}
	}
	out, e := composeManagedOptions([]scopeMember{member("on"), member("off"), member("on")})
	if e != nil || out.ImageConfirmation != "off" {
		t.Errorf("stacked = %q, %v; want off", out.ImageConfirmation, e)
	}
}

// TestImageConfirmationKeepsThresholdApplied: with image confirmation on, a
// request whose other field reaches the inbound threshold is still blocked.
func TestImageConfirmationKeepsThresholdApplied(t *testing.T) {
	t.Parallel()
	a, runtime, options := proseRuntime(t, "block", nil)
	if options.ImageConfirmation != "on" {
		t.Fatalf("image confirmation is %q", options.ImageConfirmation)
	}
	body := "image=" + url.QueryEscape(imageURL("png", pngStart, 300)) + "&note=" + url.QueryEscape("x; cat /etc/passwd")
	result, blocked := inspectForm(a, runtime, options, body)
	if !blocked || !slices.Contains(result.RuleIDs, proseBlockingRule) {
		t.Fatalf("threshold not applied with image confirmation on: blocked=%v ids=%v", blocked, result.RuleIDs)
	}
}

func BenchmarkImageConfirmation(b *testing.B) {
	for name, size := range map[string]int{"signature 6 KB": 6 << 10, "avatar 40 KB": 40 << 10} {
		body := "image=" + url.QueryEscape(imageURL("jpeg", jpegStart, size))
		for _, mode := range []string{"on", "off"} {
			a, runtime, options := proseRuntime(b, "observe", func(o *managedSignatureOptions) { o.ImageConfirmation, o.BodyLimit = mode, 1<<20 })
			b.Run(name+" "+mode, func(b *testing.B) {
				for range b.N {
					r := proseRequest("POST", "/profile", body)
					a.inspectManaged(runtime, options, r, netip.MustParseAddr("203.0.113.4"))
					_ = r.Body.Close()
				}
			})
		}
	}
}
