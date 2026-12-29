package app

import (
	"encoding/binary"
	"errors"
	"io"
	"log/slog"
	"net"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"
)

// Bounded client-to-server WebSocket frame scanner (issue #900). It parses
// frame boundaries, masking, fragments and control frames, counts messages and
// bytes, enforces the per-message and per-second limits, and reassembles text
// messages in memory up to the message-size limit for inspection. Message
// content is never logged or retained after its inspection.
type wsEventKind uint8

const (
	wsEventMessageStart wsEventKind = iota + 1
	wsEventData
	wsEventClientClose
	wsEventProtocolError
	wsEventTooLarge
	wsEventMessage
)

type wsEvent struct {
	kind       wsEventKind
	bytes      uint64
	payload    []byte
	compressed bool
	binary     bool
}

type wsFrameParser struct {
	header            [14]byte
	headerHave        int
	headerWant        int
	payloadLeft       uint64
	payloadPos        uint64
	mask              [4]byte
	fin               bool
	rsv1              bool
	opcode            byte
	compression       bool
	dataFrame         bool
	frameEndsMsg      bool
	inFragment        bool
	messageBytes      uint64
	messageOver       bool
	messageText       bool
	messageCompressed bool
	messageBuf        []byte
	stopped           bool
	maxMessage        uint64
	events            []wsEvent
	closeSeen         bool
	consumed          int
	boundary          int
}

func newWSFrameParser(maxMessage int, compression bool) wsFrameParser {
	return wsFrameParser{maxMessage: uint64(maxMessage), compression: compression} //nolint:gosec // G115: message limit is validated positive by policy normalization
}

func (p *wsFrameParser) feed(data []byte) []wsEvent {
	p.events = p.events[:0]
	for i := 0; i < len(data) && !p.stopped; {
		if p.payloadLeft > 0 {
			before := i
			i, p.payloadLeft = p.consumePayload(data, i)
			p.consumed += i - before
			if p.payloadLeft == 0 {
				p.finishFrame()
			}
			continue
		}
		i = p.readHeaderBytes(data, i)
	}
	return p.events
}

func (p *wsFrameParser) consumePayload(data []byte, i int) (int, uint64) {
	n := uint64(len(data) - i) //nolint:gosec // G115: len result is non-negative
	if n > p.payloadLeft {
		n = p.payloadLeft
	}
	if p.dataFrame {
		p.events = append(p.events, wsEvent{kind: wsEventData, bytes: n})
		p.appendMessagePayload(data[i : i+int(n)]) //nolint:gosec // G115: n is bounded by len(data)-i
	}
	return i + int(n), p.payloadLeft - n //nolint:gosec // G115: n is bounded by len(data)-i
}

// appendMessagePayload copies unmasked text-message bytes into the bounded
// reassembly buffer. The caller's read buffer is never modified, so the
// forwarded client bytes stay unchanged.
func (p *wsFrameParser) appendMessagePayload(chunk []byte) {
	if !p.messageText || p.messageOver {
		return
	}
	pos := p.payloadPos
	for _, b := range chunk {
		p.messageBuf = append(p.messageBuf, b^p.mask[pos%4])
		pos++
		if uint64(len(p.messageBuf)) > p.maxMessage {
			p.messageOver = true
			p.clearMessage()
			p.payloadPos = pos
			return
		}
	}
	p.payloadPos = pos
}

func (p *wsFrameParser) readHeaderBytes(data []byte, i int) int {
	for i < len(data) && p.payloadLeft == 0 && !p.stopped {
		p.header[p.headerHave] = data[i]
		p.headerHave++
		p.consumed++
		i++
		if p.headerHave == 2 {
			p.headerWant = wsHeaderSize(p.header[1])
			if p.headerWant == 2 {
				p.parseHeader()
			}
			continue
		}
		if p.headerHave > 2 && p.headerHave == p.headerWant {
			p.parseHeader()
		}
	}
	return i
}

func wsHeaderSize(second byte) int {
	size := 2
	switch second & 0x7f {
	case 126:
		size += 2
	case 127:
		size += 8
	}
	if second&0x80 != 0 {
		size += 4
	}
	return size
}

func (p *wsFrameParser) parseHeader() {
	first, second := p.header[0], p.header[1]
	want := p.headerWant
	length, ok := wsPayloadLength(p.header[:want])
	p.headerHave, p.headerWant = 0, 0
	p.fin = first&0x80 != 0
	p.rsv1 = first&0x40 != 0
	p.opcode = first & 0x0f
	if !ok || p.protocolFault(first, second) {
		p.protocolError()
		return
	}
	if second&0x80 != 0 {
		copy(p.mask[:], p.header[want-4:want])
	}
	p.payloadPos = 0
	p.handleFrameHeader(length)
}

func wsPayloadLength(header []byte) (uint64, bool) {
	length := uint64(header[1] & 0x7f)
	switch header[1] & 0x7f {
	case 126:
		return uint64(binary.BigEndian.Uint16(header[2:4])), true
	case 127:
		if header[2]&0x80 != 0 {
			return 0, false
		}
		return binary.BigEndian.Uint64(header[2:10]), true
	}
	return length, true
}

func (p *wsFrameParser) protocolFault(first, second byte) bool {
	rsv := first & 0x70
	if rsv&0x30 != 0 {
		return true
	}
	if rsv&0x40 != 0 && !p.compression {
		return true
	}
	if rsv&0x40 != 0 && (p.opcode == 0 || p.opcode >= 8) {
		return true
	}
	if second&0x80 == 0 {
		return true
	}
	switch p.opcode {
	case 0, 1, 2:
		return false
	case 8, 9, 10:
		return !p.fin
	default:
		return true
	}
}

func (p *wsFrameParser) protocolError() {
	p.stopped = true
	p.events = append(p.events, wsEvent{kind: wsEventProtocolError})
}

func (p *wsFrameParser) handleFrameHeader(length uint64) {
	if p.opcode >= 8 {
		if length > 125 {
			p.protocolError()
			return
		}
		if p.opcode == 8 && !p.closeSeen {
			p.closeSeen = true
			p.events = append(p.events, wsEvent{kind: wsEventClientClose})
		}
		p.payloadLeft = length
		return
	}
	if !p.startOrContinueMessage(length) {
		p.protocolError()
		return
	}
	p.payloadLeft = length
	if length == 0 {
		p.finishFrame()
	}
}

func (p *wsFrameParser) startOrContinueMessage(length uint64) bool {
	if p.opcode == 0 {
		if !p.inFragment {
			return false
		}
		p.frameEndsMsg = p.fin
	} else {
		if p.inFragment || p.opcode != 1 && p.opcode != 2 {
			return false
		}
		p.inFragment = !p.fin
		p.startMessage()
		p.events = append(p.events, wsEvent{kind: wsEventMessageStart})
	}
	p.dataFrame = true
	if p.messageBytes+length > p.maxMessage && !p.messageOver {
		p.messageOver = true
		p.clearMessage()
		p.events = append(p.events, wsEvent{kind: wsEventTooLarge})
	}
	p.messageBytes += length
	return true
}

func (p *wsFrameParser) startMessage() {
	p.clearMessage()
	p.messageBytes = 0
	p.messageOver = false
	p.frameEndsMsg = p.fin
	p.messageText = p.opcode == 1
	p.messageCompressed = p.rsv1
}

// clearMessage drops the reassembled text bytes and their capacity contents so
// one message's content never outlives its inspection.
func (p *wsFrameParser) clearMessage() {
	clear(p.messageBuf)
	p.messageBuf = p.messageBuf[:0]
}

func (p *wsFrameParser) finishFrame() {
	if p.dataFrame && p.frameEndsMsg {
		p.emitMessage()
		p.inFragment = false
		p.messageBytes = 0
		p.messageOver = false
		p.frameEndsMsg = false
		p.messageText = false
		p.messageCompressed = false
	}
	p.dataFrame = false
	if !p.inFragment && p.headerHave == 0 && p.payloadLeft == 0 {
		p.boundary = p.consumed
	}
}

func (p *wsFrameParser) emitMessage() {
	if p.messageOver {
		p.clearMessage()
		return
	}
	if !p.messageText {
		p.events = append(p.events, wsEvent{kind: wsEventMessage, binary: true})
		return
	}
	payload := append([]byte(nil), p.messageBuf...)
	p.events = append(p.events, wsEvent{kind: wsEventMessage, payload: payload, compressed: p.messageCompressed})
	p.clearMessage()
}

var errWebsocketViolation = errors.New("websocket connection closed by policy")

type wsViolation struct {
	signal string
	code   uint16
	reason string
}

type websocketConn struct {
	conn          net.Conn
	session       *websocketSession
	parser        wsFrameParser
	deflateWindow []byte
	writeMu       sync.Mutex
	closeOnce     sync.Once
	closed        atomic.Bool
	outHeader     [10]byte
	outHave       int
	outNeed       int
	outRemain     uint64
	holdLimit     time.Duration
	pending       []byte
	scratch       []byte
	delivered     int
	pendingErr    error
	holdMu        sync.Mutex
	holding       bool
	holdTimer     *time.Timer
}

const (
	websocketBlockHoldLimit = 5 * time.Second
	websocketBlockHoldExtra = 4096
	websocketBlockReadSize  = 32 * 1024
)

func newWebsocketConn(conn net.Conn, session *websocketSession) *websocketConn {
	compression := session.compressionSettings()
	return &websocketConn{conn: conn, session: session, parser: newWSFrameParser(session.settings.MaxMessageBytes, compression.enabled), holdLimit: websocketBlockHoldLimit}
}

func (c *websocketConn) LocalAddr() net.Addr                { return c.conn.LocalAddr() }
func (c *websocketConn) RemoteAddr() net.Addr               { return c.conn.RemoteAddr() }
func (c *websocketConn) SetDeadline(t time.Time) error      { return c.conn.SetDeadline(t) }
func (c *websocketConn) SetReadDeadline(t time.Time) error  { return c.conn.SetReadDeadline(t) }
func (c *websocketConn) SetWriteDeadline(t time.Time) error { return c.conn.SetWriteDeadline(t) }
func (c *websocketConn) Close() error                       { return c.conn.Close() }

func (c *websocketConn) Read(p []byte) (int, error) {
	if c.session.settings.Mode == "block" {
		return c.readBlocked(p)
	}
	return c.readRelay(p)
}

func (c *websocketConn) readRelay(p []byte) (int, error) {
	n, err := c.conn.Read(p)
	if n > 0 {
		if violation := c.inspect(p[:n]); violation != nil {
			c.closeWith(violation.code, violation.reason)
			return 0, errWebsocketViolation
		}
	}
	if err != nil && errors.Is(err, io.EOF) {
		c.session.setReason("client_disconnected")
	}
	return n, err
}

// readBlocked holds every client message until its inspection has finished so
// no part of a harmful message is delivered upstream. Complete message bytes
// are released at the parser's last completed-message boundary; a message that
// cannot complete within the hold limit, or whose frame bytes exceed the hold
// bound, closes the socket.
func (c *websocketConn) readBlocked(p []byte) (int, error) {
	if c.scratch == nil {
		c.scratch = make([]byte, websocketBlockReadSize)
	}
	for {
		if n, done, err := c.drainBlocked(p); done {
			return n, err
		}
		n, err := c.conn.Read(c.scratch)
		if n > 0 {
			if done, readErr := c.handleBlockedChunk(c.scratch[:n]); done {
				return 0, readErr
			}
		}
		if err != nil {
			if c.deferBlockedError(err, n) {
				continue
			}
			return 0, err
		}
	}
}

func (c *websocketConn) drainBlocked(p []byte) (int, bool, error) {
	if n := c.drainPending(p); n > 0 {
		return n, true, nil
	}
	if c.pendingErr == nil {
		return 0, false, nil
	}
	err := c.pendingErr
	c.pendingErr = nil
	c.dropPending()
	c.stopHold()
	return 0, true, err
}

func (c *websocketConn) handleBlockedChunk(data []byte) (bool, error) {
	violation := c.consumeBlockedBytes(data)
	if violation == nil {
		return false, nil
	}
	c.dropPending()
	c.stopHold()
	c.session.markBlocked()
	c.closeWith(violation.code, violation.reason)
	return true, errWebsocketViolation
}

// deferBlockedError stores a terminal read error behind bytes that are ready
// to deliver. It reports false when the read ends now.
func (c *websocketConn) deferBlockedError(err error, n int) bool {
	if n > 0 && c.releasable() > 0 {
		if errors.Is(err, io.EOF) {
			c.session.setReason("client_disconnected")
		}
		c.pendingErr = err
		return true
	}
	if errors.Is(err, io.EOF) {
		c.session.setReason("client_disconnected")
	}
	c.dropPending()
	c.stopHold()
	return false
}

func (c *websocketConn) consumeBlockedBytes(data []byte) *wsViolation {
	c.pending = append(c.pending, data...)
	if violation := c.handleEvents(c.parser.feed(data)); violation != nil {
		return violation
	}
	if c.heldBytes() > websocketBlockHoldBytes(c.session.settings.MaxMessageBytes) {
		c.session.signal("websocket_hold_limit_exceeded")
		return &wsViolation{code: 1008, reason: "message hold limit exceeded"}
	}
	c.updateHold()
	return nil
}

func websocketBlockHoldBytes(maxMessage int) int {
	return 2*maxMessage + websocketBlockHoldExtra
}

func (c *websocketConn) releasable() int {
	available := c.parser.boundary - c.delivered
	if available < 0 {
		return 0
	}
	if available > len(c.pending) {
		available = len(c.pending)
	}
	return available
}

func (c *websocketConn) heldBytes() int { return len(c.pending) - c.releasable() }

func (c *websocketConn) drainPending(p []byte) int {
	available := c.releasable()
	if available == 0 {
		return 0
	}
	n := available
	if n > len(p) {
		n = len(p)
	}
	copy(p, c.pending[:n])
	c.dropPendingPrefix(n)
	c.delivered += n
	c.updateHold()
	return n
}

func (c *websocketConn) dropPendingPrefix(n int) {
	if n >= len(c.pending) {
		c.dropPending()
		return
	}
	copy(c.pending, c.pending[n:])
	clear(c.pending[len(c.pending)-n:])
	c.pending = c.pending[:len(c.pending)-n]
}

func (c *websocketConn) dropPending() {
	clear(c.pending)
	c.pending = c.pending[:0]
	c.parser.clearMessage()
}

func (c *websocketConn) updateHold() {
	held := c.heldBytes() > 0
	c.holdMu.Lock()
	defer c.holdMu.Unlock()
	if !held {
		c.holding = false
		if c.holdTimer != nil {
			c.holdTimer.Stop()
			c.holdTimer = nil
		}
		return
	}
	if c.holding {
		return
	}
	c.holding = true
	c.holdTimer = time.AfterFunc(c.holdLimit, c.expireHold)
}

func (c *websocketConn) stopHold() {
	c.holdMu.Lock()
	defer c.holdMu.Unlock()
	c.holding = false
	if c.holdTimer != nil {
		c.holdTimer.Stop()
		c.holdTimer = nil
	}
}

func (c *websocketConn) expireHold() {
	c.holdMu.Lock()
	if !c.holding || c.closed.Load() {
		c.holdMu.Unlock()
		return
	}
	c.holding = false
	c.holdMu.Unlock()
	c.session.signal("websocket_message_hold_timeout")
	c.session.markBlocked()
	c.closeWith(1008, "message hold timeout")
}

func (c *websocketConn) Write(p []byte) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.closed.Load() {
		return 0, net.ErrClosed
	}
	n, err := c.conn.Write(p)
	if n > 0 {
		c.session.addBytesOut(n)
		c.trackOutbound(p[:n])
	}
	if err != nil {
		c.session.setReason("client_write_error")
	}
	return n, err
}

// trackOutbound follows server-to-client frame boundaries so a policy close
// frame is never injected into the middle of a frame the upstream is still
// writing. It runs under writeMu.
func (c *websocketConn) trackOutbound(data []byte) {
	for i := 0; i < len(data); {
		if c.outRemain > 0 {
			take := uint64(len(data) - i) //nolint:gosec // G115: len result is non-negative
			if take > c.outRemain {
				take = c.outRemain
			}
			c.outRemain -= take
			i += int(take) //nolint:gosec // G115: take is bounded by len(data)-i
			continue
		}
		c.outHeader[c.outHave] = data[i]
		c.outHave++
		i++
		if c.outHave == 2 {
			c.outNeed = outboundHeaderSize(c.outHeader[1])
			if c.outNeed == 2 {
				c.finishOutboundHeader()
			}
		} else if c.outHave > 2 && c.outHave == c.outNeed {
			c.finishOutboundHeader()
		}
	}
}

func outboundHeaderSize(second byte) int {
	size := 2
	switch second & 0x7f {
	case 126:
		size += 2
	case 127:
		size += 8
	}
	if second&0x80 != 0 {
		size += 4
	}
	return size
}

func (c *websocketConn) finishOutboundHeader() {
	length, ok := wsPayloadLength(c.outHeader[:c.outNeed])
	c.outHave, c.outNeed = 0, 0
	if !ok {
		c.outRemain = 0
		return
	}
	c.outRemain = length
}

func (c *websocketConn) outboundIdle() bool { return c.outHave == 0 && c.outRemain == 0 }

func (c *websocketConn) inspect(data []byte) *wsViolation {
	return c.handleEvents(c.parser.feed(data))
}

func (c *websocketConn) handleEvents(events []wsEvent) *wsViolation {
	for _, event := range events {
		if violation := c.handleEvent(event); violation != nil {
			return violation
		}
	}
	return nil
}

func (c *websocketConn) handleEvent(event wsEvent) *wsViolation {
	switch event.kind {
	case wsEventMessageStart:
		return c.handleMessageStart()
	case wsEventData:
		c.session.addBytesIn(int(event.bytes)) //nolint:gosec // G115: parser emits bytes read from one slice
	case wsEventClientClose:
		c.session.setReason("client_close")
	case wsEventProtocolError:
		c.session.signal("websocket_protocol_error")
		if c.session.settings.Mode == "block" {
			return &wsViolation{signal: "websocket_protocol_error", code: 1002, reason: "protocol error"}
		}
	case wsEventTooLarge:
		return c.handleTooLarge()
	case wsEventMessage:
		if event.binary {
			c.session.noteBinary()
			return nil
		}
		return c.handleTextMessage(event)
	}
	return nil
}

// handleTextMessage decodes a compressed message within the unpacked-size
// bound, validates UTF-8, and hands the text to the socket's message
// inspection. A decode error or malformed frame is record-only in Observe and
// closes the socket in Block; a message match closes in Block.
func (c *websocketConn) handleTextMessage(event wsEvent) *wsViolation {
	payload := event.payload
	if event.compressed {
		out, outcome := c.decodeCompressedMessage(payload, c.session.settings.MaxMessageBytes)
		switch outcome {
		case wsDeflateOK:
			payload = out
		case wsDeflateTooLarge:
			return c.handleUnpackedTooLarge()
		default:
			return c.handleInvalidMessage("protocol error", 1002)
		}
	}
	if !utf8.Valid(payload) {
		return c.handleInvalidMessage("invalid payload", 1007)
	}
	return c.session.inspectTextMessage(payload)
}

func (c *websocketConn) handleUnpackedTooLarge() *wsViolation {
	signal := c.session.limitSignal("websocket_message_unpacked_too_large", "websocket_message_unpacked_would_close")
	c.session.signal(signal)
	c.session.noteUnchecked()
	if c.session.settings.Mode == "block" {
		return &wsViolation{signal: signal, code: 1009, reason: "message too large"}
	}
	return nil
}

func (c *websocketConn) handleInvalidMessage(reason string, code uint16) *wsViolation {
	c.session.signal("websocket_protocol_error")
	c.session.noteUnchecked()
	if c.session.settings.Mode == "block" {
		return &wsViolation{signal: "websocket_protocol_error", code: code, reason: reason}
	}
	return nil
}

func (c *websocketConn) handleMessageStart() *wsViolation {
	signal := c.session.beginMessage(time.Now())
	if signal == "" {
		return nil
	}
	c.session.signal(signal)
	if c.session.settings.Mode == "block" {
		return &wsViolation{signal: signal, code: 1008, reason: "message rate exceeded"}
	}
	return nil
}

func (c *websocketConn) handleTooLarge() *wsViolation {
	signal := c.session.limitSignal("websocket_message_too_large", "websocket_message_size_would_close")
	c.session.signal(signal)
	c.session.noteUnchecked()
	if c.session.settings.Mode == "block" {
		return &wsViolation{signal: signal, code: 1009, reason: "message too large"}
	}
	return nil
}

func (c *websocketConn) closeWith(code uint16, reason string) {
	c.closeOnce.Do(func() {
		c.session.setReason(reason)
		frame := websocketCloseFrame(code, reason)
		for attempt := 0; attempt < 50; attempt++ {
			c.writeMu.Lock()
			if !c.outboundIdle() {
				c.writeMu.Unlock()
				time.Sleep(2 * time.Millisecond)
				continue
			}
			c.closed.Store(true)
			// Best-effort close frame: the connection is being torn down anyway.
			if err := c.conn.SetWriteDeadline(time.Now().Add(time.Second)); err == nil {
				if _, writeErr := c.conn.Write(frame); writeErr != nil && !errors.Is(writeErr, net.ErrClosed) {
					slog.Debug("websocket close frame write failed", "error", writeErr)
				}
			}
			if closeErr := c.conn.Close(); closeErr != nil && !errors.Is(closeErr, net.ErrClosed) {
				slog.Debug("websocket close failed", "error", closeErr)
			}
			c.writeMu.Unlock()
			return
		}
		c.closed.Store(true)
		if closeErr := c.conn.Close(); closeErr != nil && !errors.Is(closeErr, net.ErrClosed) {
			slog.Debug("websocket close failed", "error", closeErr)
		}
	})
}

func websocketCloseFrame(code uint16, reason string) []byte {
	if len(reason) > 123 {
		reason = reason[:123]
	}
	frame := make([]byte, 2+2+len(reason))
	frame[0] = 0x88
	frame[1] = byte(2 + len(reason)) //nolint:gosec // G115: reason is capped at 123 bytes
	binary.BigEndian.PutUint16(frame[2:4], code)
	copy(frame[4:], reason)
	return frame
}
