package app

import (
	"encoding/binary"
	"errors"
	"io"
	"time"
)

// A client can open an HTTP/2 stream and reset it immediately; each cycle is
// cheap for the client and costs the server a stream create, handler
// scheduling and cancellation (CVE-2023-44487, rapid reset). Go's HTTP/2
// server keeps no per-connection reset budget, so this guard counts client
// RST_STREAM frames in a time window and refuses the connection past the
// budget: it writes GOAWAY ENHANCE_YOUR_CALM and closes the socket before the
// offending stream reaches the HTTP/2 implementation.
const (
	http2ResetBudget          = 100
	http2ResetWindow          = 10 * time.Second
	http2FrameHeaderLen       = 9
	http2FrameHeaders         = 0x1
	http2FrameRSTStream       = 0x3
	http2FrameGoAway          = 0x7
	http2ErrorEnhanceYourCalm = 0xb
	http2GoAwayDebug          = "stream reset budget exceeded"
	http2GoAwayPayloadLen     = 8 + len(http2GoAwayDebug)
	http2GoAwayWriteTimeout   = 2 * time.Second
)

var errHTTP2ResetBudget = errors.New("http/2 per-connection stream reset budget exceeded")

// http2ResetGuard observes the client-to-server HTTP/2 byte stream as the
// HTTP/2 server reads it. It parses frame headers, records the highest client
// stream seen in a HEADERS frame and counts client RST_STREAM frames; the
// first reset past the budget calls onExceed once and fails the read so the
// offending bytes never reach the HTTP/2 server.
type http2ResetGuard struct {
	source       io.Reader
	onExceed     func(lastStream uint32)
	limit        int
	window       time.Duration
	now          func() time.Time
	prefaceLeft  int
	headerFill   int
	header       [http2FrameHeaderLen]byte
	payloadLeft  uint32
	lastStreamID uint32
	resets       int
	windowStart  time.Time
	exceeded     bool
}

func newHTTP2ResetGuard(source io.Reader, onExceed func(lastStream uint32)) *http2ResetGuard {
	return &http2ResetGuard{
		source:      source,
		onExceed:    onExceed,
		limit:       http2ResetBudget,
		window:      http2ResetWindow,
		now:         time.Now,
		prefaceLeft: len(http2ClientPreface),
	}
}

// Read passes the client's HTTP/2 bytes through while scanning them. When the
// reset budget is exceeded it refuses the connection and returns the error
// without handing the scanned bytes to the caller.
func (g *http2ResetGuard) Read(p []byte) (int, error) {
	n, err := g.source.Read(p)
	if n > 0 {
		if scanErr := g.scan(p[:n]); scanErr != nil {
			return 0, scanErr
		}
	}
	return n, err
}

func (g *http2ResetGuard) scan(data []byte) error {
	for _, b := range data {
		if g.prefaceLeft > 0 {
			g.prefaceLeft--
			continue
		}
		if g.payloadLeft > 0 {
			g.payloadLeft--
			continue
		}
		g.header[g.headerFill] = b
		g.headerFill++
		if g.headerFill < http2FrameHeaderLen {
			continue
		}
		g.headerFill = 0
		if e := g.startFrame(); e != nil {
			return e
		}
	}
	return nil
}

func (g *http2ResetGuard) startFrame() error {
	length := uint32(g.header[0])<<16 | uint32(g.header[1])<<8 | uint32(g.header[2])
	frameType := g.header[3]
	streamID := binary.BigEndian.Uint32(g.header[5:9]) & 0x7fffffff
	g.payloadLeft = length
	if frameType == http2FrameHeaders && streamID > g.lastStreamID {
		g.lastStreamID = streamID
	}
	if frameType != http2FrameRSTStream || !g.resetExceeded() {
		return nil
	}
	g.refuse()
	return errHTTP2ResetBudget
}

func (g *http2ResetGuard) resetExceeded() bool {
	now := g.now()
	if g.windowStart.IsZero() || now.Sub(g.windowStart) >= g.window {
		g.windowStart = now
		g.resets = 0
	}
	g.resets++
	return g.resets > g.limit
}

func (g *http2ResetGuard) refuse() {
	if g.exceeded {
		return
	}
	g.exceeded = true
	if g.onExceed != nil {
		g.onExceed(g.lastStreamID)
	}
}

// http2GoAwayFrame encodes a GOAWAY frame carrying ENHANCE_YOUR_CALM and the
// fixed debug text for the reset budget.
func http2GoAwayFrame(lastStream uint32) []byte {
	out := make([]byte, http2FrameHeaderLen+http2GoAwayPayloadLen)
	out[0] = byte(http2GoAwayPayloadLen >> 16)
	out[1] = byte(http2GoAwayPayloadLen >> 8)
	out[2] = byte(http2GoAwayPayloadLen)
	out[3] = http2FrameGoAway
	binary.BigEndian.PutUint32(out[9:13], lastStream&0x7fffffff)
	binary.BigEndian.PutUint32(out[13:17], http2ErrorEnhanceYourCalm)
	copy(out[17:], http2GoAwayDebug)
	return out
}
