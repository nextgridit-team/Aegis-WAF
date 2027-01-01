package app

import "testing"

// TestWebsocketPlainFoldedImage pins the folded image the first check
// judges: ASCII text folds to its lower-case self, fullwidth and
// compatibility forms fold onto ASCII, a run of letters outside ASCII is
// read through the homoglyph mapping only when every letter of it maps, and
// marks, symbols and control bytes refuse the text.
func TestWebsocketPlainFoldedImage(t *testing.T) {
	for _, test := range []struct {
		text      string
		wantImage string
		wantPlain bool
	}{
		{text: "Hello, World!", wantImage: "hello, world!", wantPlain: true},
		{text: "Ｕｎｉｏｎ ＳＥＬＥＣＴ", wantImage: "union select", wantPlain: true},
		{text: "①②③", wantImage: "123", wantPlain: true},
		{text: "meeting at 10:30", wantImage: "meeting at 10:30", wantPlain: true},
		{text: "what time is it", wantImage: "what time is it", wantPlain: true},
		{text: "1' or '1'='1", wantPlain: false},
		{text: "nice one 🎉", wantPlain: false},
		{text: "tab\there", wantImage: "tab here", wantPlain: true},
	} {
		image, plain := websocketFoldedImage(test.text)
		if plain != test.wantPlain {
			t.Errorf("websocketFoldedImage(%q) plain = %v, want %v", test.text, plain, test.wantPlain)
			continue
		}
		if plain && string(image) != test.wantImage {
			t.Errorf("websocketFoldedImage(%q) image = %q, want %q", test.text, image, test.wantImage)
		}
	}
}

// TestWebsocketPlainScriptRuns pins how runs of letters outside ASCII are
// read: a run whose letters all map through the homoglyph data is read in
// its image and separated from the words beside it, the way the engine
// separates such letters; a run with a letter that maps to nothing is not
// read at all, so ordinary text of that script stays plain and a fragment
// of it cannot spell a rule-data word.
func TestWebsocketPlainScriptRuns(t *testing.T) {
	for _, test := range []struct {
		text        string
		plain       bool
		noteEnglish string
	}{
		{text: "こんにちは、みなさん", plain: true},
		{text: "今日は良い天気ですね", plain: true},
		{text: "请查看这个页面", plain: true},
		{text: "السلام عليكم", plain: true},
		{text: "안녕하세요 반갑습니다", plain: true},
		{text: "netstat\u5fa1", plain: false}, // CJK letter beside a name: separator, name read
		{text: "netstat\u0627", plain: false}, // homoglyph letter beside a name: separated, name read
		{text: "gg\u0628", plain: true},       // an unread homoglyph word beside ordinary words
	} {
		if got := websocketMessagePlain([]byte(test.text)); got != test.plain {
			t.Errorf("websocketMessagePlain(%q) = %v, want %v", test.text, got, test.plain)
		}
	}
}

// TestWebsocketPlainAddressShapes pins the address shapes that refuse text
// — a URL scheme, a named host with a port, a dotted host with a port and a
// doubled colon — and the ordinary shapes that stay plain: a time of day
// and a bare dotted number with no port or path.
func TestWebsocketPlainAddressShapes(t *testing.T) {
	notPlain := []string{
		"http:169.254.169.254", "https:example.com", "localhost:8080",
		"127.0.0.1:6379", "fe80::1", "http://example.com/x",
	}
	for _, text := range notPlain {
		if websocketMessagePlain([]byte(text)) {
			t.Errorf("%q unexpectedly plain", text)
		}
	}
	plain := []string{"12:30", "meeting 10:30", "169.254.169.254", "127.0.0.1", "1.2.3"}
	for _, text := range plain {
		if !websocketMessagePlain([]byte(text)) {
			t.Errorf("%q not plain", text)
		}
	}
}

// TestWebsocketPlainJSONJudgement pins the per-leaf judgement: member names
// and nested string values are judged like any text, numbers and booleans
// are plain as they stand, and a message that only looks like JSON is
// judged as the raw text it is.
func TestWebsocketPlainJSONJudgement(t *testing.T) {
	notPlain := []string{
		`{"msg":"netstat -ant"}`,
		`{"netstat -ant":"x"}`,
		`{"a":{"b":["printenv"]}}`,
		`{"a":"see you at lunch"}`,
		`{"msg":"busy"box"}`,
	}
	for _, message := range notPlain {
		if websocketMessagePlain([]byte(message)) {
			t.Errorf("%q unexpectedly plain", message)
		}
	}
	plain := []string{
		`{"temp":21.5,"humidity":60,"ok":true}`,
		`[1,2,3]`,
		`{"a":{"b":["see you soon"]}}`,
	}
	for _, message := range plain {
		if !websocketMessagePlain([]byte(message)) {
			t.Errorf("%q not plain", message)
		}
	}
}
