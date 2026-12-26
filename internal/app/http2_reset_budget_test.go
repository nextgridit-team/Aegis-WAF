package app

import (
	"bytes"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"golang.org/x/net/http2/hpack"
)

const h2TestPreface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"

func h2TestFrame(typ, flags byte, stream uint32, payload []byte) []byte {
	out := make([]byte, http2FrameHeaderLen+len(payload))
	out[0] = byte(len(payload) >> 16)
	out[1] = byte(len(payload) >> 8)
	out[2] = byte(len(payload))
	out[3] = typ
	out[4] = flags
	binary.BigEndian.PutUint32(out[5:9], stream&0x7fffffff)
	copy(out[9:], payload)
	return out
}

func h2TestHeaderBlock(t *testing.T, encoder *hpack.Encoder, buf *bytes.Buffer) []byte {
	t.Helper()
	buf.Reset()
	for _, field := range []hpack.HeaderField{
		{Name: ":method", Value: "POST", Sensitive: true},
		{Name: ":scheme", Value: "https", Sensitive: true},
		{Name: ":path", Value: "/", Sensitive: true},
		{Name: ":authority", Value: chainHost, Sensitive: true},
	} {
		if e := encoder.WriteField(field); e != nil {
			t.Fatal(e)
		}
	}
	return append([]byte(nil), buf.Bytes()...)
}

func h2TestResetPair(stream uint32, block []byte) []byte {
	out := h2TestFrame(http2FrameHeaders, 0x4, stream, block)
	return append(out, h2TestFrame(http2FrameRSTStream, 0, stream, []byte{0, 0, 0, 8})...)
}

func dialRawH2(t *testing.T, addr string) *tls.Conn {
	t.Helper()
	conn := dialChainTLS(t, addr, "", chainTLSConfig([]string{"h2"}))
	if got := conn.ConnectionState().NegotiatedProtocol; got != "h2" {
		t.Fatalf("negotiated protocol %q, want h2", got)
	}
	if e := conn.SetDeadline(time.Now().Add(5 * time.Second)); e != nil {
		t.Fatal(e)
	}
	opening := append([]byte(h2TestPreface), h2TestFrame(4, 0, 0, nil)...)
	if _, e := conn.Write(opening); e != nil {
		t.Fatal(e)
	}
	return conn
}

type h2TestServerFrame struct {
	typ     byte
	flags   byte
	stream  uint32
	payload []byte
}

func readH2TestFrame(conn net.Conn) (h2TestServerFrame, error) {
	var head [http2FrameHeaderLen]byte
	if _, e := io.ReadFull(conn, head[:]); e != nil {
		return h2TestServerFrame{}, e
	}
	length := int(head[0])<<16 | int(head[1])<<8 | int(head[2])
	payload := make([]byte, length)
	if _, e := io.ReadFull(conn, payload); e != nil {
		return h2TestServerFrame{}, e
	}
	return h2TestServerFrame{
		typ:     head[3],
		flags:   head[4],
		stream:  binary.BigEndian.Uint32(head[5:9]) & 0x7fffffff,
		payload: payload,
	}, nil
}

func waitH2TestGoAway(t *testing.T, conn net.Conn) (uint32, uint32) {
	t.Helper()
	for range 256 {
		fr, e := readH2TestFrame(conn)
		if e != nil {
			t.Fatalf("read server frame before GOAWAY: %v", e)
		}
		if fr.typ != http2FrameGoAway {
			continue
		}
		if len(fr.payload) < 8 {
			t.Fatalf("GOAWAY payload %d bytes, want at least 8", len(fr.payload))
		}
		return binary.BigEndian.Uint32(fr.payload[0:4]), binary.BigEndian.Uint32(fr.payload[4:8])
	}
	t.Fatal("no GOAWAY frame from server")
	return 0, 0
}

func TestHTTP2ResetGuardBudgetAndWindow(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	var blocks bytes.Buffer
	encoder := hpack.NewEncoder(&blocks)
	block := h2TestHeaderBlock(t, encoder, &blocks)
	wire := []byte(h2TestPreface)
	wire = append(wire, h2TestFrame(4, 0, 0, nil)...)
	wire = append(wire, h2TestResetPair(1, block)...)
	wire = append(wire, h2TestResetPair(3, block)...)
	var refused []uint32
	guard := &http2ResetGuard{
		source:      bytes.NewReader(wire),
		onExceed:    func(last uint32) { refused = append(refused, last) },
		limit:       2,
		window:      http2ResetWindow,
		now:         func() time.Time { return now },
		prefaceLeft: len(http2ClientPreface),
	}
	buf := make([]byte, len(wire))
	if n, e := guard.Read(buf); e != nil || n != len(wire) {
		t.Fatalf("within-budget read = %d, %v; want %d, nil", n, e, len(wire))
	}
	if len(refused) != 0 {
		t.Fatalf("budget refused within limit: %v", refused)
	}
	if guard.lastStreamID != 3 {
		t.Fatalf("last stream %d, want 3", guard.lastStreamID)
	}
	now = now.Add(http2ResetWindow + time.Second)
	reset := h2TestResetPair(5, block)
	guard.source = bytes.NewReader(reset)
	if n, e := guard.Read(buf[:len(reset)]); e != nil || n != len(reset) {
		t.Fatalf("reset after window = %d, %v; want %d, nil", n, e, len(reset))
	}
	over := append(h2TestResetPair(7, block), h2TestResetPair(9, block)...)
	guard.source = bytes.NewReader(over)
	if n, e := guard.Read(buf[:len(over)]); !errors.Is(e, errHTTP2ResetBudget) || n != 0 {
		t.Fatalf("over-budget read = %d, %v; want 0, reset budget error", n, e)
	}
	expected := []uint32{9}
	if len(refused) != 1 || refused[0] != expected[0] {
		t.Fatalf("refused streams %v, want %v", refused, expected)
	}
}

func TestHTTP2RapidResetBudgetRefusesConnection(t *testing.T) {
	f := newChainFixture(t, []string{"127.0.0.1/32"})
	addr := startChainServer(t, f, ServerListenerConfig{Role: RolePublicHTTPS, MaxHeaderBytes: 1 << 20})
	conn := dialRawH2(t, addr)
	var blocks bytes.Buffer
	encoder := hpack.NewEncoder(&blocks)
	block := h2TestHeaderBlock(t, encoder, &blocks)
	var burst []byte
	for index := range http2ResetBudget + 1 {
		burst = append(burst, h2TestResetPair(uint32(2*index+1), block)...)
	}
	if _, e := conn.Write(burst); e != nil {
		t.Fatal(e)
	}
	lastStream, code := waitH2TestGoAway(t, conn)
	if code != http2ErrorEnhanceYourCalm {
		t.Fatalf("GOAWAY code %d, want %d ENHANCE_YOUR_CALM", code, http2ErrorEnhanceYourCalm)
	}
	if lastStream == 0 || lastStream > uint32(2*(http2ResetBudget+1)-1) {
		t.Fatalf("GOAWAY last stream %d outside burst stream range", lastStream)
	}
	var head [http2FrameHeaderLen]byte
	if _, e := io.ReadFull(conn, head[:]); !errors.Is(e, io.EOF) {
		t.Fatalf("read after GOAWAY = %v, want connection closed (EOF)", e)
	}
}
