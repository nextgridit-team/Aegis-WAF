package app

import (
	"bytes"
	"compress/flate"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"slices"
	"strconv"
	"strings"
)

// Per-message permessage-deflate decoding (issue #900, stage 2). A compressed
// client message is inflated with the previous 32 KiB of decoded text as the
// sliding-window dictionary unless the handshake selected
// client_no_context_takeover; the policy's message-size limit is a hard bound
// on the unpacked output as well as on the wire bytes.
const (
	websocketDeflateWindowSize = 32768
	websocketInspectMaxBytes   = 256 << 10
)

type wsDeflateOutcome uint8

const (
	wsDeflateOK wsDeflateOutcome = iota + 1
	wsDeflateTooLarge
	wsDeflateCorrupt
)

// parseWebsocketExtensions reads the upstream 101 response's
// Sec-WebSocket-Extensions value and reports whether permessage-deflate was
// accepted and whether client context takeover was disabled.
func parseWebsocketExtensions(header string) (enabled bool, clientNoContext bool) {
	for _, extension := range strings.Split(header, ",") {
		parts := strings.Split(extension, ";")
		if !strings.EqualFold(strings.TrimSpace(parts[0]), "permessage-deflate") {
			continue
		}
		enabled = true
		for _, parameter := range parts[1:] {
			if strings.EqualFold(strings.TrimSpace(parameter), "client_no_context_takeover") {
				clientNoContext = true
			}
		}
		return enabled, clientNoContext
	}
	return false, false
}

// websocketInflateMessage decodes one permessage-deflate message payload. The
// four-byte Z_SYNC_FLUSH trailer is restored before inflating; the returned
// output is capped at limit bytes and the decoder stops one byte past it.
func websocketInflateMessage(payload, dict []byte, limit int) ([]byte, wsDeflateOutcome) {
	src := make([]byte, len(payload)+4)
	copy(src, payload)
	copy(src[len(payload):], []byte{0x00, 0x00, 0xff, 0xff})
	var reader io.ReadCloser
	if len(dict) > 0 {
		reader = flate.NewReaderDict(bytes.NewReader(src), dict)
	} else {
		reader = flate.NewReader(bytes.NewReader(src))
	}
	defer closeInflateReader(reader)
	out, err := io.ReadAll(io.LimitReader(reader, int64(limit)+1))
	if len(out) > limit {
		return nil, wsDeflateTooLarge
	}
	if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) {
		return nil, wsDeflateCorrupt
	}
	return out, wsDeflateOK
}

func closeInflateReader(reader io.ReadCloser) {
	if err := reader.Close(); err != nil && !errors.Is(err, io.EOF) {
		slog.Debug("websocket inflate reader close", "error", err)
	}
}

// decodeCompressedMessage inflates one client text message and keeps the last
// 32 KiB of plaintext as the context-takeover dictionary when negotiated.
func (c *websocketConn) decodeCompressedMessage(payload []byte, limit int) ([]byte, wsDeflateOutcome) {
	noContext := c.session.compressionSettings().clientNoContext
	var dict []byte
	if !noContext {
		dict = c.deflateWindow
	}
	out, outcome := websocketInflateMessage(payload, dict, limit)
	if outcome != wsDeflateOK {
		return nil, outcome
	}
	if !noContext {
		c.deflateWindow = websocketNextDeflateWindow(c.deflateWindow, out)
	}
	return out, outcome
}

// websocketNextDeflateWindow appends decoded text to the sliding dictionary
// and keeps only its last 32 KiB, without growing the backing array without
// bound.
func websocketNextDeflateWindow(window, out []byte) []byte {
	if len(out) >= websocketDeflateWindowSize {
		window = append(window[:0], out[len(out)-websocketDeflateWindowSize:]...)
		return window
	}
	window = append(window, out...)
	if len(window) > websocketDeflateWindowSize {
		copy(window, window[len(window)-websocketDeflateWindowSize:])
		window = window[:websocketDeflateWindowSize]
	}
	return window
}

// websocketSuspiciousWords are the ASCII words the cheap first check treats as
// worth a full engine pass. The list is deliberately broad: a false suspicion
// spends a bounded full-check slot, while a missed suspicion passes unchecked.
var websocketSuspiciousWords = map[string]bool{
	"alert": true, "alter": true, "benchmark": true, "cmd": true, "cookie": true,
	"create": true, "delete": true, "document": true, "drop": true, "embed": true,
	"eval": true, "exec": true, "execute": true, "from": true, "function": true,
	"having": true, "iframe": true, "information_schema": true, "insert": true,
	"javascript": true, "object": true, "onerror": true, "onload": true,
	"passwd": true, "powershell": true, "script": true, "select": true,
	"shadow": true, "sleep": true, "svg": true, "system": true, "truncate": true,
	"union": true, "update": true, "waitfor": true, "where": true, "whoami": true,
	"window": true, "xp_cmdshell": true,
	"awk": true, "base64": true, "bash": true, "chmod": true, "chown": true,
	"curl": true, "dd": true, "kill": true, "mkfs": true, "netcat": true,
	"node": true, "perl": true, "php": true, "pkill": true, "python": true,
	"ruby": true, "sed": true, "sudo": true, "wget": true, "xargs": true,
	"rm": true, "cp": true, "mv": true, "mkdir": true, "ssh": true, "scp": true,
	"cat": true, "head": true, "tail": true, "less": true, "more": true,
	"open": true, "uname": true, "find": true,
}

var websocketSuspiciousSequences = [][]byte{
	[]byte("../"), []byte("..\\"), []byte("--"), []byte("/*"), []byte("{{"),
	[]byte("\\u"), []byte("\\x"), []byte("\\U"), []byte("\\X"),
}

// websocketSuspiciousOSSegments are the OS file path segments the bundled
// engine's OS-file rules key on: the common system directories, the log
// directory and the shell history file. The engine's own list holds many
// more names, so this is the cheap check's share of that vocabulary; a
// message naming a file outside it still reaches the full engine whenever
// another suspicion fires.
var websocketSuspiciousOSSegments = []string{
	"etc/", "proc/", "var/log", "root/", "boot/", "sys/", "tmp/",
	"windows/", "win.ini", ".bash_",
}

const (
	websocketTextMarkBytes = "<>'\"`;%\\|$()[]{}=&"
	websocketJSONMarkBytes = "<>';%\\|$`()=&"
)

// websocketMessageSuspicious is the cheap single-pass text-message check: a
// suspicious mark byte, a suspicious word, an attack-shaped sequence, a
// rule-set command name at a command position, an OS file path segment or a
// non-whitespace control byte sends the message to the full engine. It never
// decides that a message is safe; a clean answer only skips the full pass.
func websocketMessageSuspicious(payload []byte) bool {
	if len(payload) == 0 {
		return false
	}
	if websocketScanMarkBytes(payload) || websocketScanWords(payload) {
		return true
	}
	if websocketScanCommandNames(payload) {
		return true
	}
	return websocketScanSequences(payload) || websocketScanOSSegments(payload)
}

func websocketLooksJSON(payload []byte) bool {
	for _, b := range payload {
		if b == ' ' || b == '\t' || b == '\n' || b == '\r' {
			continue
		}
		return b == '{' || b == '['
	}
	return false
}

func websocketScanMarkBytes(payload []byte) bool {
	marks := websocketTextMarkBytes
	if websocketLooksJSON(payload) {
		marks = websocketJSONMarkBytes
	}
	for _, b := range payload {
		if b < 0x20 && b != '\t' && b != '\n' && b != '\r' {
			return true
		}
		if b < 0x80 && strings.IndexByte(marks, b) >= 0 {
			return true
		}
	}
	return false
}

func websocketWordByte(b byte) bool {
	return b >= 'a' && b <= 'z' || b >= '0' && b <= '9' || b == '_'
}

// websocketScanWords reads ASCII words in one pass and compares each against
// the suspicion list. Words longer than 32 bytes are ignored rather than
// truncated, so a long identifier cannot alias a listed word.
func websocketScanWords(payload []byte) bool {
	word := make([]byte, 0, 32)
	over := false
	for _, raw := range payload {
		b := websocketLowerASCII(raw)
		if websocketWordByte(b) {
			if over {
				continue
			}
			if len(word) == cap(word) {
				over = true
				continue
			}
			word = append(word, b)
			continue
		}
		if !over && websocketSuspiciousWords[string(word)] {
			return true
		}
		word, over = word[:0], false
	}
	return !over && websocketSuspiciousWords[string(word)]
}

func websocketLowerASCII(b byte) byte {
	if b >= 'A' && b <= 'Z' {
		return b + 'a' - 'A'
	}
	return b
}

func websocketScanSequences(payload []byte) bool {
	for _, sequence := range websocketSuspiciousSequences {
		if bytes.Contains(payload, sequence) {
			return true
		}
	}
	return false
}

// websocketScanOSSegments reports whether the message carries one of the OS
// file path segments the bundled engine's OS-file rules match. The engine
// reads those segments without regard to case, so the comparison folds ASCII
// case.
func websocketScanOSSegments(payload []byte) bool {
	for _, segment := range websocketSuspiciousOSSegments {
		if websocketContainsFold(payload, segment) {
			return true
		}
	}
	return false
}

// websocketContainsFold reports whether the lower-case needle occurs in
// haystack with ASCII case folded.
func websocketContainsFold(haystack []byte, needle string) bool {
	if needle == "" || len(haystack) < len(needle) {
		return false
	}
	for start := 0; start+len(needle) <= len(haystack); start++ {
		if websocketLowerASCII(haystack[start]) != needle[0] {
			continue
		}
		match := true
		for index := 1; index < len(needle); index++ {
			if websocketLowerASCII(haystack[start+index]) != needle[index] {
				match = false
				break
			}
		}
		if match {
			return true
		}
	}
	return false
}

// websocketCandidateBuilder collects the JSON message fields as engine
// arguments using the JSON body processor's own naming (json.a.b, json.0).
type websocketCandidateBuilder struct {
	out     []decodeCandidate
	total   int
	limited bool
}

func (b *websocketCandidateBuilder) add(path string, value string) {
	if b.limited || value == "" {
		return
	}
	b.total += len(path) + len(value)
	if b.total > websocketInspectMaxBytes {
		b.limited = true
		return
	}
	b.out = append(b.out, decodeCandidate{name: path, field: "ARGS:" + path, chain: []string{"websocket_json"}, value: value})
}

func (b *websocketCandidateBuilder) walk(value any, path string) {
	switch typed := value.(type) {
	case map[string]any:
		keys := make([]string, 0, len(typed))
		for key := range typed {
			keys = append(keys, key)
		}
		slices.Sort(keys)
		for _, key := range keys {
			b.walk(typed[key], path+"."+key)
		}
	case []any:
		for index, item := range typed {
			b.walk(item, path+"."+strconv.Itoa(index))
		}
	case string:
		b.add(path, typed)
	case json.Number:
		b.add(path, typed.String())
	case bool:
		b.add(path, strconv.FormatBool(typed))
	}
}

// websocketMessageCandidates turns one text message into the engine arguments
// the signature pass inspects: every scalar leaf of a valid JSON document, or
// the whole text under websocket_message. limited reports a bound hit, which
// leaves the message recorded as not fully checked.
func websocketMessageCandidates(payload []byte) (candidates []decodeCandidate, jsonText bool, limited bool) {
	jsonText = websocketLooksJSON(payload)
	if len(payload) > websocketInspectMaxBytes {
		return nil, jsonText, true
	}
	if jsonText {
		if value, ok := parseWebsocketJSON(payload); ok {
			builder := &websocketCandidateBuilder{}
			builder.walk(value, "json")
			return builder.out, true, builder.limited
		}
	}
	return []decodeCandidate{{name: "websocket_message", field: "ARGS:websocket_message", chain: []string{"websocket_message"}, value: string(payload)}}, jsonText, false
}

// parseWebsocketJSON parses one complete JSON document within the shared
// inspection bounds (nesting 16, 512 value tokens, duplicate keys refused).
func parseWebsocketJSON(payload []byte) (any, bool) {
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.UseNumber()
	count := 0
	value, err := decodeInspectionJSON(decoder, 0, &count)
	if err != nil {
		return nil, false
	}
	if _, err = decoder.Token(); !errors.Is(err, io.EOF) {
		return nil, false
	}
	return value, true
}
