package app

import (
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

const (
	grpcTestRefusedRule = 200101
	grpcTestContentType = "application/grpc-web-text"
	grp008Body          = "AAAAAEl7ImNoYW5uZWwiOiJzdXBwb3J0LTQyIiwidGV4dCI6IkhlbGxvISBJcyB0aGlzIGl0ZW0gaW4gc3RvY2sgaW4gc2l6ZSBNPyJ9"
)

// grpcWebFrameBytes builds one length-prefixed gRPC-Web frame (issue #663).
func grpcWebFrameBytes(flag byte, payload []byte) []byte {
	frame := make([]byte, 5+len(payload))
	frame[0] = flag
	binary.BigEndian.PutUint32(frame[1:5], uint32(len(payload)))
	copy(frame[5:], payload)
	return frame
}

// grpcWebTextBody wraps payloads in data frames and Base64-encodes the body.
func grpcWebTextBody(payloads ...string) string {
	var frames []byte
	for _, payload := range payloads {
		frames = append(frames, grpcWebFrameBytes(0, []byte(payload))...)
	}
	return base64.StdEncoding.EncodeToString(frames)
}

// inspectGrpcWebText runs one POST through the default managed pipeline.
func inspectGrpcWebText(t testing.TB, change func(*managedSignatureOptions), contentType, body string) (managedSignatureResult, bool) {
	t.Helper()
	a, runtime, options := decodeRuntime(t, "block", change)
	r := decodeRequest("POST", "/example.chat.v1.ChatService/SendMessage", contentType, body, nil)
	r.Host = "example.com"
	result, blocked, _ := a.inspectManaged(runtime, options, r, netip.MustParseAddr("203.0.113.4"))
	return result, blocked
}

// TestGrpcWebTextFramesPass pins the false positive: with the default settings
// the two corpus requests and twelve further chat-service messages pass, in
// one frame or several.
func TestGrpcWebTextFramesPass(t *testing.T) {
	t.Parallel()
	cases := map[string]struct{ contentType, body string }{
		"grp-008":           {grpcTestContentType, grp008Body},
		"grp-009":           {grpcTestContentType, grpcWebTextBody(`{"channel":"support-42","limit":20,"before":"2026-12-24T09:15:00Z"}`)},
		"greeting":          {grpcTestContentType, grpcWebTextBody(`{"text":"Good morning! Your order ships today."}`)},
		"billing invoice":   {grpcTestContentType, grpcWebTextBody(`{"channel":"billing","text":"Please send the invoice for November 2026."}`)},
		"order question":    {grpcTestContentType, grpcWebTextBody(`{"order_id":"4815","question":"Where is my order?"}`)},
		"refund status":     {grpcTestContentType, grpcWebTextBody(`{"ticket":2214,"text":"Can someone check the refund status?"}`)},
		"apostrophe":        {grpcTestContentType, grpcWebTextBody(`{"text":"It's arrived, thanks!"}`)},
		"non-ascii":         {grpcTestContentType, grpcWebTextBody(`{"text":"Size M / L – which fits?"}`)},
		"help link":         {grpcTestContentType, grpcWebTextBody(`{"text":"See https://example.com/help/shipping for the schedule."}`)},
		"password reset":    {grpcTestContentType, grpcWebTextBody(`{"text":"Reset my password, please."}`)},
		"attachment":        {grpcTestContentType, grpcWebTextBody(`{"channel":"support-42","attachment":"invoice-2026-11.pdf"}`)},
		"ping":              {grpcTestContentType, grpcWebTextBody(`{"text":"ping"}`)},
		"two frames":        {grpcTestContentType, grpcWebTextBody(`{"text":"Hello!"}`, `{"text":"Is this item in stock in size M?"}`)},
		"three frames":      {grpcTestContentType, grpcWebTextBody(`{"channel":"support-42","text":"I need help with an order."}`, `{"channel":"support-42","text":"Order 4815, placed yesterday."}`, `{"channel":"support-42","text":"Thank you."}`)},
		"charset parameter": {"application/grpc-web-text; charset=utf-8", grpcWebTextBody(`{"text":"ready"}`)},
		"upper case type":   {"Application/gRPC-Web-Text", grpcWebTextBody(`{"text":"ready"}`)},
	}
	for name, test := range cases {
		if result, blocked := inspectGrpcWebText(t, nil, test.contentType, test.body); blocked {
			t.Errorf("%s: must pass: %v %s", name, result.RuleIDs, result.Inspection)
		}
	}
}

// TestGrpcWebTextInspectsEveryFrame pins that each frame payload reaches the
// CRS detectors as an argument: an attack in any frame blocks on its detector
// family, not on the content-type rule.
func TestGrpcWebTextInspectsEveryFrame(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct {
		body  string
		from  int
		extra []int
	}{
		"sqli":         {grpcWebTextBody(`{"channel":"support-42","text":"7' UNION SELECT card_number FROM payments-- -"}`), 942000, nil},
		"xss":          {grpcWebTextBody(`{"text":"<svg onload=alert(1)>"}`), 941000, nil},
		"shell":        {grpcWebTextBody(`{"text":"192.0.2.7; cat /etc/passwd"}`), 932000, nil},
		"traversal":    {grpcWebTextBody(`{"text":"../../../../etc/passwd"}`), 930000, nil},
		"second frame": {grpcWebTextBody(`{"text":"Hello!"}`, `{"text":"<svg onload=alert(1)>"}`), 941000, nil},
		"two attacks":  {grpcWebTextBody(`{"text":"<svg onload=alert(1)>"}`, `{"text":"7' UNION SELECT card_number FROM payments-- -"}`), 941000, []int{942000}},
	} {
		result, blocked := inspectGrpcWebText(t, nil, grpcTestContentType, test.body)
		if !blocked || !hasRuleIn(result.RuleIDs, test.from, test.from+1000) || slices.Contains(result.RuleIDs, 920420) {
			t.Errorf("%s: payload in a frame must block on its detector family %d: %v", name, test.from, result.RuleIDs)
		}
		for _, from := range test.extra {
			if !hasRuleIn(result.RuleIDs, from, from+1000) {
				t.Errorf("%s: payload in the other frame must reach its detector family %d: %v", name, from, result.RuleIDs)
			}
		}
	}
}

// TestGrpcWebTextRefusesBadBodies pins the bounds and format checks: a bad
// length prefix, a compressed frame, a malformed or non-strict Base64 body,
// too many frames, a frame past the frame bound and a body past the decoded
// bound are refused by their own rule with a reason and no request values.
func TestGrpcWebTextRefusesBadBodies(t *testing.T) {
	t.Parallel()
	badLength := grpcWebFrameBytes(0, []byte("hello"))
	binary.BigEndian.PutUint32(badLength[1:5], 100)
	frame := grpcWebFrameBytes(0, []byte("hello"))
	largeFrame := grpcWebFrameBytes(0, []byte(strings.Repeat("a", 64<<10+1)))
	manyFrames := make([]string, 65)
	for index := range manyFrames {
		manyFrames[index] = `{"n":1}`
	}
	manyPayloadFrames := make([]byte, 0, 9*(5+60<<10))
	for range 9 {
		manyPayloadFrames = append(manyPayloadFrames, grpcWebFrameBytes(0, []byte(strings.Repeat("b", 60<<10)))...)
	}
	for name, body := range map[string]string{
		"bad length prefix":   base64.StdEncoding.EncodeToString(badLength),
		"compressed frame":    base64.StdEncoding.EncodeToString(grpcWebFrameBytes(1, []byte("compressed payload"))),
		"trailer flag":        base64.StdEncoding.EncodeToString(grpcWebFrameBytes(0x80, []byte("trailer"))),
		"length past end":     base64.StdEncoding.EncodeToString(binary.BigEndian.AppendUint32([]byte{0}, 200)),
		"truncated header":    base64.StdEncoding.EncodeToString([]byte{0, 0, 0}),
		"trailing bytes":      base64.StdEncoding.EncodeToString(append(append([]byte{}, frame...), 0, 0)),
		"not base64":          "not*base64!",
		"missing padding":     strings.TrimRight(base64.StdEncoding.EncodeToString(grpcWebFrameBytes(0, []byte("hi"))), "="),
		"base64 with newline": base64.StdEncoding.EncodeToString(frame)[:4] + "\n" + base64.StdEncoding.EncodeToString(frame)[4:],
		"too many frames":     grpcWebTextBody(manyFrames...),
		"frame over bound":    base64.StdEncoding.EncodeToString(largeFrame),
		"decoded over bound":  base64.StdEncoding.EncodeToString(manyPayloadFrames),
	} {
		result, blocked := inspectGrpcWebText(t, nil, grpcTestContentType, body)
		if !blocked || !slices.Contains(result.RuleIDs, grpcTestRefusedRule) || result.RequestBodyError == "" {
			t.Errorf("%s: must be refused by rule %d: blocked=%v rules=%v reason=%q", name, grpcTestRefusedRule, blocked, result.RuleIDs, result.RequestBodyError)
		}
		if slices.Contains(result.RuleIDs, 920420) {
			t.Errorf("%s: refused by the content-type rule instead: %v", name, result.RuleIDs)
		}
	}
}

// TestGrpcWebTextOptions pins the revert settings: text_media_types off or an
// explicit allowed_content_types list restores the content-type refusal.
func TestGrpcWebTextOptions(t *testing.T) {
	t.Parallel()
	for name, change := range map[string]func(*managedSignatureOptions){
		"off":           func(o *managedSignatureOptions) { o.TextMediaTypes = "off" },
		"operator list": func(o *managedSignatureOptions) { o.AllowedContentTypes = []string{"application/x-ndjson"} },
	} {
		if result, blocked := inspectGrpcWebText(t, change, grpcTestContentType, grp008Body); !blocked || !slices.Contains(result.RuleIDs, 920420) {
			t.Errorf("%s: must be refused by 920420 before inspection: blocked=%v rules=%v", name, blocked, result.RuleIDs)
		}
	}
	// A listed type is forwarded without decoding, as before this change.
	listed := func(o *managedSignatureOptions) { o.AllowedContentTypes = []string{grpcTestContentType} }
	if result, blocked := inspectGrpcWebText(t, listed, grpcTestContentType, grpcWebTextBody(`{"text":"<svg onload=alert(1)>"}`)); blocked {
		t.Errorf("operator allows application/grpc-web-text: %v", result.RuleIDs)
	}
}

// TestGrpcWebTextPartialCut pins the partial-action boundary: a cut inside a
// frame is refused with rule 200101, while a cut exactly at a frame boundary
// inspects the frames under the limit and records partial inspection.
func TestGrpcWebTextPartialCut(t *testing.T) {
	t.Parallel()
	// A 3,075-byte frame encodes to exactly 4,100 Base64 characters, so a
	// limit of 4,100 divides the frames and 4,099 cuts inside the first one.
	first := `{"text":"` + strings.Repeat("a", 3059) + `"}`
	body := grpcWebTextBody(first, `{"text":"Hello!"}`)
	result, blocked := inspectGrpcWebText(t, func(o *managedSignatureOptions) {
		o.BodyLimit = 4100
		o.BodyLimitAction = "process_partial"
	}, grpcTestContentType, body)
	if blocked || result.Inspection != "partial" {
		t.Errorf("cut at frame boundary: blocked=%v inspection=%q rules=%v", blocked, result.Inspection, result.RuleIDs)
	}
	result, blocked = inspectGrpcWebText(t, func(o *managedSignatureOptions) {
		o.BodyLimit = 4099
		o.BodyLimitAction = "process_partial"
	}, grpcTestContentType, body)
	if !blocked || result.Inspection != "partial" || !slices.Contains(result.RuleIDs, grpcTestRefusedRule) {
		t.Errorf("cut inside frame: blocked=%v inspection=%q rules=%v", blocked, result.Inspection, result.RuleIDs)
	}
}

// TestDecodeGrpcWebText pins the frame decoder itself: the header layout, the
// strict Base64 alphabet and padding, flag refusal and the bounds.
func TestDecodeGrpcWebText(t *testing.T) {
	t.Parallel()
	large := base64.StdEncoding.EncodeToString(grpcWebFrameBytes(0, []byte(strings.Repeat("a", 64<<10+1))))
	empty := grpcWebFrameBytes(0, nil)
	for name, test := range map[string]struct {
		body string
		want []string
		ok   bool
	}{
		"empty":         {"", nil, true},
		"one frame":     {grpcWebTextBody(`{"text":"hi"}`), []string{`{"text":"hi"}`}, true},
		"two frames":    {grpcWebTextBody("a", "b"), []string{"a", "b"}, true},
		"empty payload": {base64.StdEncoding.EncodeToString(empty), []string{""}, true},
		"compressed":    {base64.StdEncoding.EncodeToString(grpcWebFrameBytes(1, []byte("x"))), nil, false},
		"other flag":    {base64.StdEncoding.EncodeToString(grpcWebFrameBytes(2, []byte("x"))), nil, false},
		"large frame":   {large, nil, false},
		"newline":       {base64.StdEncoding.EncodeToString(empty)[:4] + "\r\n", nil, false},
		"missing pad":   {strings.TrimRight(grpcWebTextBody("hi"), "="), nil, false},
		"bad alphabet":  {"AAAA!AAA", nil, false},
	} {
		frames, e := decodeGrpcWebText([]byte(test.body))
		got := make([]string, len(frames))
		for index, frame := range frames {
			got[index] = string(frame)
		}
		if (e == nil) != test.ok || (test.ok && !slices.Equal(got, test.want)) {
			t.Errorf("%s: frames=%q err=%v; want %q ok=%v", name, got, e, test.want, test.ok)
		}
	}
}

func FuzzDecodeGrpcWebText(f *testing.F) {
	for _, seed := range []string{"", grpcWebTextBody(`{"text":"hi"}`), grpcWebTextBody("a", "b"), "not*base64", base64.StdEncoding.EncodeToString(grpcWebFrameBytes(1, []byte("x")))} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, body []byte) {
		frames, e := decodeGrpcWebText(body)
		if e != nil {
			return
		}
		if len(frames) > grpcWebMaxFrames {
			t.Fatalf("%d frames", len(frames))
		}
		total := 0
		for _, frame := range frames {
			if len(frame) > grpcWebMaxFrameBytes {
				t.Fatalf("frame of %d bytes", len(frame))
			}
			total += len(frame)
		}
		if total > grpcWebMaxDecodedBytes {
			t.Fatalf("%d decoded bytes", total)
		}
	})
}

// TestDecodeGrpcWebTextBounds pins the exact limits: a frame of exactly 64 KiB
// and a decoded body of exactly 512 KiB are accepted, and one byte or one
// frame past either is refused.
func TestDecodeGrpcWebTextBounds(t *testing.T) {
	t.Parallel()
	frameOf := func(payload int) []byte {
		return grpcWebFrameBytes(0, []byte(strings.Repeat("a", payload)))
	}
	framesOf := func(count, payload int) []byte {
		frames := make([]byte, 0, count*(5+payload))
		for range count {
			frames = append(frames, frameOf(payload)...)
		}
		return frames
	}
	for name, test := range map[string]struct {
		frames []byte
		ok     bool
	}{
		"64 frames":            {framesOf(64, 0), true},
		"65 frames":            {framesOf(65, 0), false},
		"frame of 64 KiB":      {frameOf(64 << 10), true},
		"frame of 64 KiB plus": {frameOf(64<<10 + 1), false},
		"decoded 512 KiB":      {framesOf(8, 65531), true},
		// Eight frames fill the decoded bound exactly; one trailing byte
		// pushes the decoded body past it.
		"decoded past 512 KiB": {append(framesOf(8, 65531), 0), false},
	} {
		body := base64.StdEncoding.EncodeToString(test.frames)
		if _, e := decodeGrpcWebText([]byte(body)); (e == nil) != test.ok {
			t.Errorf("%s: err=%v, want ok=%v", name, e, test.ok)
		}
	}
}

// TestGrpcWebTextObserveRecordsWithoutBlocking pins the failure behavior in
// Observe: valid payloads are still inspected and their matches recorded, and
// nothing blocks the request.
func TestGrpcWebTextObserveRecordsWithoutBlocking(t *testing.T) {
	t.Parallel()
	a, runtime, options := decodeRuntime(t, "observe", nil)
	r := decodeRequest("POST", "/example.chat.v1.ChatService/SendMessage", grpcTestContentType, grpcWebTextBody(`{"text":"<svg onload=alert(1)>"}`), nil)
	r.Host = "example.com"
	result, blocked, _ := a.inspectManaged(runtime, options, r, netip.MustParseAddr("203.0.113.4"))
	if blocked || !hasRuleIn(result.RuleIDs, 941000, 942000) {
		t.Fatalf("observe: blocked=%v rules=%v", blocked, result.RuleIDs)
	}
}

// TestGrpcWebTextRefusedByDefault: without the frame look, the processor the
// phase-1 rule selects refuses the body through the phase-2 rule.
func TestGrpcWebTextRefusedByDefault(t *testing.T) {
	t.Parallel()
	_, runtime, _ := decodeRuntime(t, "block", nil)
	tx := runtime.WAF.NewTransaction()
	defer tx.Close()
	tx.AddRequestHeader("Content-Type", grpcTestContentType)
	tx.AddRequestHeader("Host", "example.com")
	tx.ProcessURI("/example.chat.v1.ChatService/SendMessage", "POST", "HTTP/1.1")
	tx.ProcessRequestHeaders()
	if _, _, e := tx.WriteRequestBody([]byte(grp008Body)); e != nil {
		t.Fatal(e)
	}
	if _, e := tx.ProcessRequestBody(); e != nil {
		t.Fatal(e)
	}
	if id := matchedEngineDeny(tx); id != grpcTestRefusedRule {
		t.Fatalf("not refused: rule %d", id)
	}
}

// TestGrpcWebTextPublicPath drives the public handler: a benign frame reaches
// the upstream with its body unchanged and answers 200, and a malformed frame
// is refused with 403 and rule 200101.
func TestGrpcWebTextPublicPath(t *testing.T) {
	received := make(chan string, 2)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, e := io.ReadAll(r.Body)
		if e != nil {
			http.Error(w, "read body", http.StatusBadRequest)
			return
		}
		received <- string(body)
		w.WriteHeader(http.StatusOK)
	}))
	defer up.Close()
	app := managedPublicFixture(t, up.URL)
	bad := grpcWebFrameBytes(0, []byte("hello"))
	binary.BigEndian.PutUint32(bad[1:5], 100)
	for _, test := range []struct {
		name, body string
		status     int
	}{
		{"benign frame", grp008Body, http.StatusOK},
		{"bad length", base64.StdEncoding.EncodeToString(bad), http.StatusForbidden},
	} {
		request := contentTypeRequest("POST", "/example.chat.v1.ChatService/SendMessage", grpcTestContentType, test.body)
		recorder := httptest.NewRecorder()
		app.Public(recorder, request)
		event := <-app.access
		if recorder.Code != test.status {
			t.Errorf("%s: status %d, want %d (rules %v)", test.name, recorder.Code, test.status, event.managed.RuleIDs)
		}
		if slices.Contains(event.managed.RuleIDs, 920420) {
			t.Errorf("%s: refused by 920420: %v", test.name, event.managed.RuleIDs)
		}
		if test.status == http.StatusOK && <-received != test.body {
			t.Errorf("%s: upstream did not receive the original Base64 body", test.name)
		}
	}
}

// BenchmarkGrpcWebText prices inspecting a gRPC-Web text request next to the
// same payload under application/json, which the baseline already accepts.
func BenchmarkGrpcWebText(b *testing.B) {
	a, runtime, options := decodeRuntime(b, "block", nil)
	ip := netip.MustParseAddr("203.0.113.4")
	payload := `{"channel":"support-42","text":"Hello! Is this item in stock in size M?"}`
	body := grpcWebTextBody(payload)
	many := grpcWebTextBody(payload, payload, payload, payload, payload, payload, payload, payload)
	for _, test := range []struct{ name, contentType, body string }{
		{"frame", grpcTestContentType, body},
		{"frames/8", grpcTestContentType, many},
		{"json", "application/json", payload},
	} {
		b.Run(fmt.Sprintf("%s/%dB", test.name, len(test.body)), func(b *testing.B) {
			for b.Loop() {
				r := decodeRequest("POST", "/example.chat.v1.ChatService/SendMessage", test.contentType, test.body, nil)
				if result, blocked, _ := a.inspectManaged(runtime, options, r, ip); blocked {
					b.Fatal(result.RuleIDs)
				}
				_ = r.Body.Close()
			}
		})
	}
}
