package app

import (
	"bytes"
	"compress/flate"
	"testing"
)

// compressClientMessage builds one permessage-deflate client message the way
// RFC 7692 does: a raw deflate stream flushed with Z_SYNC_FLUSH and the four
// trailing flush bytes removed.
func compressClientMessage(t *testing.T, payload []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	writer, err := flate.NewWriter(&buf, flate.DefaultCompression)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = writer.Write(payload); err != nil {
		t.Fatal(err)
	}
	if err = writer.Flush(); err != nil {
		t.Fatal(err)
	}
	if err = writer.Close(); err != nil {
		t.Fatal(err)
	}
	out := buf.Bytes()
	if len(out) >= 4 && bytes.Equal(out[len(out)-4:], []byte{0, 0, 0xff, 0xff}) {
		out = out[:len(out)-4]
	}
	return out
}

func TestWebsocketParserReassemblesTextAndUnmasks(t *testing.T) {
	p := newWSFrameParser(100, false)
	data := append(clientFrame(0, 1, []byte("hello ")), clientFrame(0x80, 9, []byte("ping"))...)
	data = append(data, clientFrame(0x80, 0, []byte("world"))...)
	var messages [][]byte
	for _, event := range p.feed(data) {
		if event.kind == wsEventMessage {
			messages = append(messages, event.payload)
		}
	}
	if len(messages) != 1 || string(messages[0]) != "hello world" {
		t.Fatalf("messages = %q", messages)
	}
}

func TestWebsocketParserCompressedMessage(t *testing.T) {
	plain := []byte("the quick brown fox jumps over the lazy dog")
	compressed := compressClientMessage(t, plain)
	p := newWSFrameParser(1024, true)
	first := clientFrame(0, 1, compressed[:len(compressed)/2])
	first[0] |= 0x40
	second := clientFrame(0x80, 0, compressed[len(compressed)/2:])
	data := append(append(first, clientFrame(0x80, 9, []byte("ping"))...), second...)
	var got []byte
	var compressedFlag bool
	for _, event := range p.feed(data) {
		if event.kind == wsEventMessage {
			got, compressedFlag = event.payload, event.compressed
		}
	}
	if !compressedFlag || !bytes.Equal(got, compressed) {
		t.Fatalf("compressed=%v payload bytes=%d want %d", compressedFlag, len(got), len(compressed))
	}
}

func TestWebsocketParserRejectsRSV1WithoutCompression(t *testing.T) {
	p := newWSFrameParser(1024, false)
	frame := clientFrame(0x80, 1, []byte("x"))
	frame[0] |= 0x40
	events := p.feed(frame)
	if len(events) == 0 || events[0].kind != wsEventProtocolError {
		t.Fatalf("RSV1 without negotiation accepted: %+v", events)
	}
}

func TestWebsocketOSSegmentScan(t *testing.T) {
	suspicious := []string{
		"cat /etc/hostname", "od /ETC/hosts", "strings /VAR/LOG/auth.log",
		"type win.ini", "read windows/system.ini", "cat ~x/.bash_history",
		"cat /boot/grub/grub.cfg", "cat /proc/version",
	}
	for _, message := range suspicious {
		if !websocketMessageSuspicious([]byte(message)) {
			t.Fatalf("%q not suspicious", message)
		}
	}
	clean := []string{
		"hello everyone, how are you today", "cd /var/www", "systemctl status nginx",
		"catalogue of records", "concatenate the values",
	}
	for _, message := range clean {
		if websocketMessageSuspicious([]byte(message)) {
			t.Fatalf("%q unexpectedly suspicious", message)
		}
	}
}
