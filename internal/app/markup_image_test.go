package app

import (
	"encoding/base64"
	"net/url"
	"strings"
	"testing"
)

// markupPicture is one minimal valid picture of each type, as an editor
// inserts it. The bytes are the smallest well-formed files of each format.
var markupPictureBytes = map[string][]byte{
	"png":  []byte("\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01\x08\x00\x00\x00\x00\x00\x00\x00\x0a\x00\x00\x00\x0aIDATx\x9cc\x00\x01\x00\x00\x05\x00\x01\x0d\x0a\x2d\xb4\x00\x00\x00\x00IEND\xaeB`\x82"),
	"gif":  []byte("GIF89a\x01\x00\x01\x00\x80\x00\x00\x00\x00\x00\xff\xff\xff\x00\x00\x00\x2c\x00\x00\x00\x00\x01\x00\x01\x00\x00\x00\x3b"),
	"jpeg": []byte("\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00\xff\xdb\x00C\x00" + strings.Repeat("\x00", 64) + "\xff\xda\x00\x08\x01\x01\x00\x00?\x00" + strings.Repeat("\x00", 8) + "\xff\xd9"),
	"webp": []byte("RIFF\x1a\x00\x00\x00WEBPVP8 \x0a\x00\x00\x00\x30\x01\x00\x00\x02\x00\x00\x00\x00\x00"),
}

func markupDataURL(kind string) string {
	return "data:image/" + kind + ";base64," + base64.StdEncoding.EncodeToString(markupPictureBytes[kind])
}

func TestMarkupImageData(t *testing.T) {
	t.Parallel()
	for kind := range markupPictureBytes {
		if !markupImageData(markupDataURL(kind)) {
			t.Errorf("%s: a valid picture was refused", kind)
		}
	}
	for name, value := range map[string]string{
		"svg":         "data:image/svg+xml;base64," + base64.StdEncoding.EncodeToString([]byte("<svg/>")),
		"text/html":   "data:text/html;base64," + base64.StdEncoding.EncodeToString([]byte("<html/>")),
		"no comma":    "data:image/png;base64",
		"empty":       "",
		"broken b64":  "data:image/png;base64,!!!not-base64!!!",
		"wrong magic": "data:image/png;base64," + base64.StdEncoding.EncodeToString(markupPictureBytes["gif"]),
		"jpeg as png": "data:image/png;base64," + base64.StdEncoding.EncodeToString(markupPictureBytes["jpeg"]),
		"line break":  "data:image/png;base64," + strings.Replace(base64.StdEncoding.EncodeToString(markupPictureBytes["png"]), "A", "A\n", 1),
	} {
		if markupImageData(value) {
			t.Errorf("%s: refused value accepted", name)
		}
	}
	php := append(append([]byte{}, markupPictureBytes["png"]...), []byte("<?php system($_GET[\"c\"]); ?>")...)
	if markupImageData("data:image/png;base64," + base64.StdEncoding.EncodeToString(php)) {
		t.Error("PHP code appended to PNG bytes accepted")
	}
	script := append(append([]byte{}, markupPictureBytes["png"]...), []byte("<script>alert(1)</script>")...)
	if markupImageData("data:image/png;base64," + base64.StdEncoding.EncodeToString(script)) {
		t.Error("script markup appended to PNG bytes accepted")
	}
	legible := append(append([]byte{}, markupPictureBytes["png"]...), []byte("<? system(c")...)
	if markupImageData("data:image/png;base64," + base64.StdEncoding.EncodeToString(legible)) {
		t.Error("legible short tag appended to PNG bytes accepted")
	}
	// A bare "<?" followed by random bytes is chance in compressed data and
	// must not refuse an ordinary picture.
	chance := append(append([]byte{}, markupPictureBytes["png"]...), []byte("<?\x00\x01\x02\x03\x04\x05")...)
	if !markupImageData("data:image/png;base64," + base64.StdEncoding.EncodeToString(chance)) {
		t.Error("a chance two-byte tag behind binary data refused an ordinary picture")
	}
}

func TestMarkupImageDataBounded(t *testing.T) {
	t.Parallel()
	big := "data:image/png;base64," + base64.StdEncoding.EncodeToString(append([]byte("\x89PNG\r\n\x1a\n"), make([]byte, markupImageMaxBytes)...))
	if markupImageData(big) {
		t.Error("a picture over the bound accepted")
	}
}

func TestInertMarkupPicture(t *testing.T) {
	t.Parallel()
	picture := "<p>Here is the screenshot I mentioned:</p><p><img src=\"" + markupDataURL("png") + "\" alt=\"picture\"></p><p>Please take a look.</p>"
	if !inertMarkupPicture(picture) {
		t.Error("an editor save with a confirmed picture refused")
	}
	for name, value := range map[string]string{
		"no picture":       "<p>plain text</p>",
		"command beside":   "<p>Run this now:</p><p><img src=\"" + markupDataURL("png") + "\"></p><p>x; rm -rf /tmp/cache</p>",
		"data url as text": "<p>see " + markupDataURL("png") + " here</p>",
		"broken picture":   "<p><img src=\"data:image/png;base64,!!!\" alt=\"x\"></p>",
		"picture in title": "<p><img src=\"x.png\" title=\"" + markupDataURL("png") + "\"></p>",
		"svg picture":      "<p><img src=\"data:image/svg+xml;base64," + base64.StdEncoding.EncodeToString([]byte("<svg/>")) + "\" alt=\"x\"></p>",
	} {
		if inertMarkupPicture(value) {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestMarkupPictureConfirmationPipeline(t *testing.T) {
	t.Parallel()
	a, runtime, options := proseRuntime(t, "block", nil)
	off, offRuntime, offOptions := proseRuntime(t, "block", func(o *managedSignatureOptions) { o.MarkupConfirmation = "off" })
	save := "<p>Here is the screenshot I mentioned:</p><p><img src=\"" + markupDataURL("png") + "\" alt=\"picture\"></p><p>Please take a look.</p>"
	result, blocked := markupInspect(a, runtime, options, proseRequest("POST", "/notes/editor", "text="+url.QueryEscape(save)))
	if blocked {
		t.Fatalf("editor save with a picture blocked; ids=%v waived=%v", result.RuleIDs, result.MarkupWaived)
	}
	for _, id := range []int{932235, 932260, 941100, 941130, 941160, 941170} {
		if !containsInt(result.RuleIDs, id) {
			// the blob does not have to trip every rule, but any that hit must be waived
			continue
		}
		if !containsInt(result.MarkupWaived, id) {
			t.Errorf("rule %d hit but not waived: %v", id, result.MarkupWaived)
		}
	}
	if result, blocked := markupInspect(off, offRuntime, offOptions, proseRequest("POST", "/notes/editor", "text="+url.QueryEscape(save))); !blocked {
		t.Error("off: the save with a picture passed")
	} else if len(result.MarkupWaived) != 0 {
		t.Errorf("off: waived=%v", result.MarkupWaived)
	}
	command := "<p>Run this now:</p><p><img src=\"" + markupDataURL("png") + "\" alt=\"picture\"></p><p>x; rm -rf /tmp/cache</p>"
	if result, blocked := markupInspect(a, runtime, options, proseRequest("POST", "/notes/editor", "text="+url.QueryEscape(command))); !blocked {
		t.Errorf("command beside a picture passed; ids=%v waived=%v", result.RuleIDs, result.MarkupWaived)
	}
	svg := "<p><img src=\"data:image/svg+xml;base64," + base64.StdEncoding.EncodeToString([]byte("<svg xmlns=\"http://www.w3.org/2000/svg\"><script>alert(1)</script></svg>")) + "\" alt=\"x\"></p>"
	if _, blocked := markupInspect(a, runtime, options, proseRequest("POST", "/notes/editor", "text="+url.QueryEscape(svg))); !blocked {
		t.Error("SVG data URL in img src passed")
	}
}

// TestMarkupPictureProseWaiver pins the waiver's real breadth: a prose caption
// that 932235 reads as a command word ("watch") is waived with the picture,
// and a javascript-shaped caption still blocks through the rules that count.
func TestMarkupPictureProseWaiver(t *testing.T) {
	t.Parallel()
	a, runtime, options := proseRuntime(t, "block", nil)
	picture := func(caption string) string {
		return "<p>" + caption + "</p><p><img src=\"" + markupDataURL("png") + "\" alt=\"picture\"></p>"
	}
	// CRS 932235 alone blocks the sentence on main; beside a confirmed
	// picture the hit is the word-in-text false-positive class and is waived.
	save := picture("Please watch them find the document")
	result, blocked := markupInspect(a, runtime, options, proseRequest("POST", "/notes/editor", "text="+url.QueryEscape(save)))
	if blocked {
		t.Fatalf("prose caption beside a picture blocked; ids=%v waived=%v", result.RuleIDs, result.MarkupWaived)
	}
	if !containsInt(result.RuleIDs, 932235) || !containsInt(result.MarkupWaived, 932235) {
		t.Errorf("932235 not hit and waived as expected; ids=%v waived=%v", result.RuleIDs, result.MarkupWaived)
	}
	// A javascript-shaped caption is not saved by the picture: the rules that
	// still count keep the request blocked.
	script := picture("javascript: name of the file")
	result, blocked = markupInspect(a, runtime, options, proseRequest("POST", "/notes/editor", "text="+url.QueryEscape(script)))
	if !blocked {
		t.Errorf("javascript-shaped caption beside a picture passed; ids=%v waived=%v", result.RuleIDs, result.MarkupWaived)
	}
	if containsInt(result.MarkupWaived, 941210) || containsInt(result.MarkupWaived, 949110) {
		t.Errorf("a rule that must count was waived: %v", result.MarkupWaived)
	}
}

// BenchmarkMarkupImageData measures the strict check on a picture the size of
// a real pasted icon, and the full picture proof around it.
func BenchmarkMarkupImageData(b *testing.B) {
	url := markupDataURL("png")
	save := "<p>Here is the screenshot I mentioned:</p><p><img src=\"" + url + "\" alt=\"picture\"></p><p>Please take a look.</p>"
	b.Run("check", func(b *testing.B) {
		for b.Loop() {
			if !markupImageData(url) {
				b.Fatal("refused")
			}
		}
	})
	b.Run("proof", func(b *testing.B) {
		for b.Loop() {
			if !inertMarkupPicture(save) {
				b.Fatal("refused")
			}
		}
	})
}
