package app

import (
	"bytes"
	"encoding/binary"
	"net/http/httptest"
	"net/netip"
	"testing"
)

// Prototype benchmarks for the protocol coverage investigation (issue #241,
// docs/protocol-coverage.md). They measure the two costs an estimate would
// guess at — the per-frame overhead a WebSocket text-frame inspector adds on
// top of the existing detectors, and the schema-less protobuf string
// extraction a binary gRPC inspector would need — using the real managed
// inspection engine. They are prototypes, not product code: nothing here
// parses frames on the proxy path.

// wsFrame builds one masked RFC 6455 client frame of the given opcode.
func wsFrame(opcode byte, payload []byte) []byte {
	header := []byte{0x80 | opcode}
	mask := []byte{0x37, 0xfa, 0x21, 0x3d}
	length := len(payload)
	switch {
	case length < 126:
		header = append(header, byte(0x80|length))
	case length < 65536:
		header = append(header, 0x80|126, byte(length>>8), byte(length))
	default:
		extended := make([]byte, 8)
		binary.BigEndian.PutUint64(extended, uint64(length))
		header = append(header, append([]byte{0x80 | 127}, extended...)...)
	}
	header = append(header, mask...)
	masked := make([]byte, length)
	for i, b := range payload {
		masked[i] = b ^ mask[i%4]
	}
	return append(header, masked...)
}

// wsParseFrame parses one frame, unmasks its payload and reports the
// payload and the opcode. The parse is the minimal per-frame cost a frame
// inspector adds before any detection runs.
func wsParseFrame(frame []byte) (byte, []byte, bool) {
	if len(frame) < 2 {
		return 0, nil, false
	}
	opcode := frame[0] & 0x0f
	length := int(frame[1] & 0x7f)
	offset := 2
	switch length {
	case 126:
		if len(frame) < 4 {
			return 0, nil, false
		}
		length = int(binary.BigEndian.Uint16(frame[2:4]))
		offset = 4
	case 127:
		if len(frame) < 10 {
			return 0, nil, false
		}
		length = int(binary.BigEndian.Uint64(frame[2:10]))
		offset = 10
	}
	if len(frame) < offset+4+length {
		return 0, nil, false
	}
	mask := frame[offset : offset+4]
	payload := make([]byte, length)
	copy(payload, frame[offset+4:offset+4+length])
	for i := range payload {
		payload[i] ^= mask[i%4]
	}
	return opcode, payload, true
}

func BenchmarkWebSocketFrameParseOnly(b *testing.B) {
	frames := make([][]byte, 32)
	for i := range frames {
		frames[i] = wsFrame(0x1, bytes.Repeat([]byte("check the /kb/articles edit for <b>bold</b> and (cat OR dog)"), 3))
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		opcode, payload, ok := wsParseFrame(frames[i%len(frames)])
		if !ok || len(payload) == 0 || opcode != 0x1 {
			b.Fatal("frame did not parse")
		}
	}
}

func BenchmarkWebSocketFrameParseAndInspect(b *testing.B) {
	a, runtime, options := decodeRuntime(b, "block", nil)
	frames := make([][]byte, 32)
	for i := range frames {
		frames[i] = wsFrame(0x1, []byte(`{"message":"check the articles edit before Friday","page":2}`))
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		opcode, payload, ok := wsParseFrame(frames[i%len(frames)])
		if !ok || opcode != 0x1 {
			b.Fatal("frame did not parse")
		}
		r := httptest.NewRequestWithContext(b.Context(), "POST", "https://bench.test/upload", bytes.NewReader(payload))
		r.Header.Set("Content-Type", "application/json")
		result, blocked, _ := a.inspectManaged(runtime, options, r, netip.MustParseAddr("203.0.113.4"), true)
		// The real request path closes the body (or reads it through), which
		// releases the inspection reservation the retained wrapper holds.
		_ = r.Body.Close()
		if blocked {
			b.Fatalf("benign frame blocked: %v", result.RuleIDs)
		}
	}
}

// protoField encodes one length-delimited protobuf field.
func protoField(field int, value []byte) string {
	tag := append(binary.AppendUvarint(nil, uint64(field)<<3|2), byte(len(value)))
	if len(value) >= 128 {
		tag = binary.AppendUvarint(nil, uint64(field)<<3|2)
		tag = binary.AppendUvarint(tag, uint64(len(value)))
	}
	return string(tag) + string(value)
}

// grpcFrame wraps a payload in the gRPC length-prefixed message framing.
func grpcFrame(payload []byte) []byte {
	out := make([]byte, 5+len(payload))
	out[0] = 0
	binary.BigEndian.PutUint32(out[1:5], uint32(len(payload)))
	copy(out[5:], payload)
	return out
}

// protoStrings walks a protobuf message without a schema and returns every
// length-delimited field whose content is plausible text, recursing into
// nested messages with a depth bound. This is what a schema-less gRPC
// inspector would feed the existing detectors.
func protoStrings(message []byte, depth int, out *[][]byte) {
	if depth > 4 {
		return
	}
	for pos := 0; pos < len(message); {
		tag, n := binary.Uvarint(message[pos:])
		if n <= 0 {
			return
		}
		pos += n
		field, wire := tag>>3, tag&7
		switch wire {
		case 0:
			_, n := binary.Uvarint(message[pos:])
			if n <= 0 {
				return
			}
			pos += n
		case 1:
			pos += 8
		case 2:
			length, n := binary.Uvarint(message[pos:])
			if n <= 0 || pos+n+int(length) > len(message) {
				return
			}
			value := message[pos+n : pos+n+int(length)]
			pos += n + int(length)
			if field == 0 || length == 0 || length > 65536 {
				continue
			}
			printable := 0
			for _, c := range value {
				if c == 0x09 || c == 0x0a || c == 0x0d || (c >= 0x20 && c < 0x7f) {
					printable++
				}
			}
			if printable == len(value) {
				*out = append(*out, value)
			} else {
				protoStrings(value, depth+1, out)
			}
		case 5:
			pos += 4
		default:
			return
		}
		if pos > len(message) {
			return
		}
	}
}

func BenchmarkGRPCSchemalessExtractionOnly(b *testing.B) {
	message := protoField(1, []byte("check the articles edit before Friday")) + protoField(2, []byte("page02")) + protoField(3, []byte{0x08, 0x96, 0x01})
	payload := grpcFrame([]byte(message))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		var out [][]byte
		protoStrings(payload[5:], 0, &out)
		if len(out) < 2 {
			b.Fatal("extraction found no strings")
		}
	}
}

func BenchmarkGRPCSchemalessExtractionAndInspect(b *testing.B) {
	a, runtime, options := decodeRuntime(b, "block", nil)
	message := protoField(1, []byte("check the articles edit before Friday")) + protoField(2, []byte("page02"))
	payload := grpcFrame([]byte(message))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		var out [][]byte
		protoStrings(payload[5:], 0, &out)
		if len(out) < 2 {
			b.Fatal("extraction found no strings")
		}
		for _, value := range out {
			r := httptest.NewRequestWithContext(b.Context(), "POST", "https://bench.test/upload", bytes.NewReader(value))
			r.Header.Set("Content-Type", "text/plain")
			result, blocked, _ := a.inspectManaged(runtime, options, r, netip.MustParseAddr("203.0.113.4"), true)
			_ = r.Body.Close()
			if blocked {
				b.Fatalf("benign field blocked: %v", result.RuleIDs)
			}
		}
	}
}
