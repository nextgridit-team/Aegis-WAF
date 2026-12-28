package app

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// The request framing guard rejects requests whose message boundaries are
// ambiguous before net/http resolves them. Go's HTTP/1.1 server silently drops
// Content-Length when Transfer-Encoding is present and accepts a repeated,
// identical Content-Length; both readings are a classic request-smuggling
// differential when any other hop reads the message differently. The guard
// parses only the framing lines of each request on the connection, forwards
// the exact bytes it received, and answers 400 without forwarding when a
// request carries both headers or more than one Content-Length.
const (
	framingDefaultMaxHeaderBytes = 1 << 20
	// net/http accepts a header block up to MaxHeaderBytes plus its 4096-byte
	// bufio slop before answering 431. The guard's limit sits above that and
	// adds its own margin so no request net/http would accept passes unguarded.
	framingServerReadSlop     = 4096
	framingGuardHeaderMargin  = 4096
	framingDefaultHeaderLimit = framingDefaultMaxHeaderBytes + framingServerReadSlop + framingGuardHeaderMargin
	framingChunkLineMax       = 4096
	framingReadBuffer         = 32 << 10
	framingDenialBody         = "ambiguous request framing declined\n"
	http2ClientPreface        = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
)

var errFramingRejected = errors.New("ambiguous request framing")
var errFramingPassthrough = errors.New("framing delegated to net/http")
var errFramingLineTooLong = errors.New("request framing line too long")

func framingRejection() []byte {
	head := "HTTP/1.1 400 Bad Request\r\nContent-Type: text/plain; charset=utf-8\r\nConnection: close\r\nContent-Length: " + strconv.Itoa(len(framingDenialBody)) + "\r\n\r\n"
	return []byte(head + framingDenialBody)
}

// FramingOption adjusts the request framing guard for one listener.
type FramingOption func(*framingConfig)

type framingConfig struct {
	headerLimit      int
	observeRejection func(*framingConn, framingRefusal)
}

// framingRefusal describes one request the guard refused. It carries only the
// parsed method and a verified Host value; raw request bytes, header values
// and bodies never leave the guard.
type framingRefusal struct {
	at      time.Time
	started time.Time
	method  string
	host    string
}

// withFramingRejectionObserver installs a callback for every refused request.
// The callback runs on the connection pump goroutine and must not block.
func withFramingRejectionObserver(observe func(*framingConn, framingRefusal)) FramingOption {
	return func(cfg *framingConfig) { cfg.observeRejection = observe }
}

// WithFramingMaxHeaderBytes sets the guard's header-block limit from the HTTP
// server's configured MaxHeaderBytes. A value of zero or less uses the net/http
// default of 1 MiB.
func WithFramingMaxHeaderBytes(maxHeaderBytes int) FramingOption {
	return func(cfg *framingConfig) {
		if maxHeaderBytes <= 0 {
			maxHeaderBytes = framingDefaultMaxHeaderBytes
		}
		cfg.headerLimit = maxHeaderBytes + framingServerReadSlop + framingGuardHeaderMargin
	}
}

func framingConfigWith(options []FramingOption) framingConfig {
	cfg := framingConfig{headerLimit: framingDefaultHeaderLimit}
	for _, option := range options {
		if option != nil {
			option(&cfg)
		}
	}
	return cfg
}

// NewRequestFramingListener wraps a plaintext HTTP listener so every accepted
// connection passes through the request framing guard before net/http parses
// it. Other malformed framing stays with net/http and its normal error
// responses; only ambiguous Content-Length and Transfer-Encoding combinations
// are refused here.
func NewRequestFramingListener(l net.Listener, options ...FramingOption) net.Listener {
	cfg := framingConfigWith(options)
	return &framingListener{Listener: l, headerLimit: cfg.headerLimit, observeRejection: cfg.observeRejection}
}

type framingListener struct {
	net.Listener
	headerLimit      int
	observeRejection func(*framingConn, framingRefusal)
}

func (l *framingListener) Accept() (net.Conn, error) {
	c, e := l.Listener.Accept()
	if e != nil {
		return nil, e
	}
	conn := newFramingConn(c, nil, l.headerLimit)
	conn.observeRejection = l.observeRejection
	return conn, nil
}

// NewTLSRequestFramingListener terminates TLS above l with config and applies
// the request framing guard to the decrypted HTTP/1.1 stream. A connection
// that negotiates h2 through ALPN passes through unchanged only while it sends
// the HTTP/2 client preface; an HTTP/1.1 fallback still goes through the
// guard. HTTP/2 header framing is validated by the HTTP/2 implementation. The
// returned connection reports its TLS state and performs the handshake for
// http.Server, so the listener can be passed to Server.Serve in place of
// Server.ServeTLS.
func NewTLSRequestFramingListener(l net.Listener, config *tls.Config, options ...FramingOption) net.Listener {
	cfg := framingConfigWith(options)
	return &tlsFramingListener{Listener: l, config: config, headerLimit: cfg.headerLimit, observeRejection: cfg.observeRejection}
}

type tlsFramingListener struct {
	net.Listener
	config           *tls.Config
	headerLimit      int
	observeRejection func(*framingConn, framingRefusal)
}

func (l *tlsFramingListener) Accept() (net.Conn, error) {
	c, e := l.Listener.Accept()
	if e != nil {
		return nil, e
	}
	secured := tls.Server(c, l.config)
	framing := newFramingConn(secured, secured, l.headerLimit)
	framing.observeRejection = l.observeRejection
	return &tlsFramingConn{framingConn: framing, secured: secured}, nil
}

// NewAutoTLSRequestFramingListener is NewTLSRequestFramingListener with
// plaintext detection on the same port. A connection whose first byte starts a
// TLS handshake record is terminated as TLS; every other connection is treated
// as plaintext HTTP and still passes through the request framing guard. The
// management handler answers those plaintext requests with an HTTPS redirect,
// so no page is served and no credential is accepted over plaintext.
func NewAutoTLSRequestFramingListener(l net.Listener, config *tls.Config, options ...FramingOption) net.Listener {
	cfg := framingConfigWith(options)
	return &autoTLSFramingListener{Listener: l, config: config, headerLimit: cfg.headerLimit, observeRejection: cfg.observeRejection}
}

type autoTLSFramingListener struct {
	net.Listener
	config           *tls.Config
	headerLimit      int
	observeRejection func(*framingConn, framingRefusal)
}

func (l *autoTLSFramingListener) Accept() (net.Conn, error) {
	c, e := l.Listener.Accept()
	if e != nil {
		return nil, e
	}
	return &autoTLSFramingConn{raw: c, config: l.config, headerLimit: l.headerLimit, observeRejection: l.observeRejection}, nil
}

const tlsHandshakeRecordType = 0x16

// autoTLSFramingConn decides on its first Read whether the connection speaks
// TLS or plaintext HTTP, then delegates to the matching framing connection.
type autoTLSFramingConn struct {
	raw              net.Conn
	config           *tls.Config
	headerLimit      int
	observeRejection func(*framingConn, framingRefusal)

	setupMu                                        sync.Mutex
	mu                                             sync.Mutex
	started                                        bool
	inner                                          net.Conn
	setupErr                                       error
	deadline, readDeadline, writeDeadline          time.Time
	hasDeadline, hasReadDeadline, hasWriteDeadline bool
}

func (c *autoTLSFramingConn) setup() (net.Conn, error) {
	c.setupMu.Lock()
	defer c.setupMu.Unlock()
	c.mu.Lock()
	if c.started {
		inner, err := c.inner, c.setupErr
		c.mu.Unlock()
		return inner, err
	}
	c.mu.Unlock()
	inner, err := c.sniff()
	c.mu.Lock()
	c.inner = inner
	c.setupErr = err
	c.started = true
	if inner != nil {
		if deadlineErr := c.applyDeadlinesLocked(inner); deadlineErr != nil {
			c.setupErr = deadlineErr
			err = deadlineErr
		}
	}
	c.mu.Unlock()
	return inner, err
}

func (c *autoTLSFramingConn) applyDeadlinesLocked(inner net.Conn) error {
	if c.hasDeadline {
		if e := inner.SetDeadline(c.deadline); e != nil {
			return e
		}
	}
	if c.hasReadDeadline {
		if e := inner.SetReadDeadline(c.readDeadline); e != nil {
			return e
		}
	}
	if c.hasWriteDeadline {
		if e := inner.SetWriteDeadline(c.writeDeadline); e != nil {
			return e
		}
	}
	return nil
}

func (c *autoTLSFramingConn) sniff() (net.Conn, error) {
	reader := bufio.NewReaderSize(c.raw, framingReadBuffer)
	first, e := reader.Peek(1)
	if e != nil {
		return nil, e
	}
	buffered := &bufferedReadConn{Conn: c.raw, reader: reader}
	if first[0] == tlsHandshakeRecordType {
		secured := tls.Server(buffered, c.config)
		framing := newFramingConn(secured, secured, c.headerLimit)
		framing.observeRejection = c.observeRejection
		return &tlsFramingConn{framingConn: framing, secured: secured}, nil
	}
	framing := newFramingConn(buffered, nil, c.headerLimit)
	framing.observeRejection = c.observeRejection
	return framing, nil
}

func (c *autoTLSFramingConn) Read(p []byte) (int, error) {
	inner, e := c.setup()
	if e != nil {
		return 0, e
	}
	return inner.Read(p)
}

func (c *autoTLSFramingConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	inner := c.inner
	c.mu.Unlock()
	if inner != nil {
		return inner.Write(p)
	}
	return c.raw.Write(p)
}

func (c *autoTLSFramingConn) Close() error {
	c.mu.Lock()
	inner := c.inner
	c.mu.Unlock()
	if inner != nil {
		return inner.Close()
	}
	return c.raw.Close()
}

func (c *autoTLSFramingConn) SetDeadline(t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.deadline, c.hasDeadline = t, true
	if c.inner != nil {
		return c.inner.SetDeadline(t)
	}
	return c.raw.SetDeadline(t)
}

func (c *autoTLSFramingConn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.readDeadline, c.hasReadDeadline = t, true
	if c.inner != nil {
		return c.inner.SetReadDeadline(t)
	}
	return c.raw.SetReadDeadline(t)
}

func (c *autoTLSFramingConn) SetWriteDeadline(t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.writeDeadline, c.hasWriteDeadline = t, true
	if c.inner != nil {
		return c.inner.SetWriteDeadline(t)
	}
	return c.raw.SetWriteDeadline(t)
}

func (c *autoTLSFramingConn) LocalAddr() net.Addr  { return c.raw.LocalAddr() }
func (c *autoTLSFramingConn) RemoteAddr() net.Addr { return c.raw.RemoteAddr() }
func (c *autoTLSFramingConn) NetConn() net.Conn    { return c.raw }

// FramingTLSState exposes the TLS state only for connections that negotiated
// TLS; plaintext connections report no TLS state so the management handler
// can redirect them.
func (c *autoTLSFramingConn) FramingTLSState() (tls.ConnectionState, bool) {
	c.mu.Lock()
	inner := c.inner
	c.mu.Unlock()
	tlsConn, ok := inner.(*tlsFramingConn)
	if !ok {
		return tls.ConnectionState{}, false
	}
	return tlsConn.FramingTLSState()
}

func (c *autoTLSFramingConn) framingRequestDone() {
	c.mu.Lock()
	inner := c.inner
	c.mu.Unlock()
	if tracker, ok := inner.(interface{ framingRequestDone() }); ok {
		tracker.framingRequestDone()
	}
}

// bufferedReadConn replays bytes already inspected by the TLS/plaintext
// sniffer before reading further from the underlying connection.
type bufferedReadConn struct {
	net.Conn
	reader *bufio.Reader
}

func (c *bufferedReadConn) Read(p []byte) (int, error) { return c.reader.Read(p) }

// framingConn feeds the HTTP server a validated copy of the client's byte
// stream. The pump reads the client connection, validates each request's
// framing, and writes the untouched bytes into a pipe; the server reads from
// the other end of that pipe. Writes and address lookups go straight to the
// client connection.
type framingConn struct {
	raw           net.Conn
	secured       *tls.Conn
	pipeServer    net.Conn
	pipePump      net.Conn
	headerLimit   int
	start         sync.Once
	handshake     sync.Once
	hsErr         error
	sniffMu       sync.Mutex
	sniffReader   *bufio.Reader
	sniffed       bool
	speaksHTTP2   bool
	pendingBytes  []byte
	rejectPending atomic.Bool
	pipeMu        sync.Mutex
	delivered     int
	handled       int
	rejected      bool
	pumpClosed    bool
	writeMu       sync.Mutex
	h2Reset       *http2ResetGuard
	h2Active      atomic.Bool
	outHeader     [http2FrameHeaderLen]byte
	outHeaderFill int
	outPayload    uint32

	observeRejection func(*framingConn, framingRefusal)
}

func newFramingConn(c net.Conn, secured *tls.Conn, headerLimit int) *framingConn {
	if headerLimit <= 0 {
		headerLimit = framingDefaultHeaderLimit
	}
	server, pump := net.Pipe()
	return &framingConn{raw: c, secured: secured, pipeServer: server, pipePump: pump, headerLimit: headerLimit}
}

// tlsFramingConn exposes the wrapped TLS connection for client fingerprint
// lookup. net/http's TLS state arrives through FramingTLSState and the
// WithTLSState middleware rather than the ConnectionState method: Go 1.26 only
// enters its TLS and HTTP/2 paths for a connection whose concrete type is
// *tls.Conn.
type tlsFramingConn struct {
	*framingConn
	secured *tls.Conn
}

func (c *tlsFramingConn) Unwrap() net.Conn { return c.secured }

// NetConn exposes the wrapped connection so the client-address lookup can
// reach the PROXY protocol layer beneath the framing guard.
func (c *framingConn) NetConn() net.Conn { return c.raw }

// connectionTLSKey carries the connection's TLS state provider from
// ConnContext to WithTLSState.
type connectionTLSKey struct{}

type tlsStateProvider interface {
	FramingTLSState() (tls.ConnectionState, bool)
}

// FramingTLSState reports the handshake's connection state once available.
func (c *framingConn) FramingTLSState() (tls.ConnectionState, bool) {
	if c.secured == nil {
		return tls.ConnectionState{}, false
	}
	return c.secured.ConnectionState(), true
}

// WithTLSState fills Request.TLS from the connection state carried in the
// request context. The TLS framing listener performs the handshake on its
// wrapped *tls.Conn, so net/http does not populate Request.TLS itself.
func WithTLSState(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil {
			if provider, ok := r.Context().Value(connectionTLSKey{}).(tlsStateProvider); ok {
				if state, ready := provider.FramingTLSState(); ready {
					r.TLS = &state
				}
			}
		}
		next.ServeHTTP(w, r)
	})
}

func (c *framingConn) Read(p []byte) (int, error) {
	if c.secured != nil {
		if e := c.handshakeTLS(); e != nil {
			return 0, e
		}
		if c.secured.ConnectionState().NegotiatedProtocol == "h2" {
			return c.readHTTP2OrGuard(p)
		}
	}
	c.start.Do(c.startPump)
	return c.pipeServer.Read(p)
}

// readHTTP2OrGuard keeps the raw pass-through only for a connection that
// actually opens with the HTTP/2 client preface. net/http decides between
// unencrypted HTTP/2 and HTTP/1.1 by sniffing that preface, so a client that
// negotiates h2 through ALPN and then sends HTTP/1.1 must still go through the
// framing guard.
func (c *framingConn) readHTTP2OrGuard(p []byte) (int, error) {
	c.sniffMu.Lock()
	if !c.sniffed {
		if e := c.sniffClientPrefaceLocked(); e != nil {
			c.sniffMu.Unlock()
			return 0, e
		}
	}
	if c.speaksHTTP2 {
		if c.h2Reset == nil {
			c.h2Reset = newHTTP2ResetGuard(c.sniffReader, c.refuseHTTP2Resets)
		}
		c.h2Active.Store(true)
		n, e := c.h2Reset.Read(p)
		c.sniffMu.Unlock()
		return n, e
	}
	c.sniffMu.Unlock()
	c.start.Do(c.startPump)
	return c.pipeServer.Read(p)
}

func (c *framingConn) sniffClientPrefaceLocked() error {
	if c.sniffReader == nil {
		c.sniffReader = bufio.NewReaderSize(c.raw, framingReadBuffer)
	}
	got, e := c.sniffReader.Peek(len(http2ClientPreface))
	if e != nil {
		var netErr net.Error
		if errors.As(e, &netErr) && netErr.Timeout() {
			return e
		}
	}
	speaksHTTP2 := e == nil && string(got) == http2ClientPreface
	if !speaksHTTP2 {
		buffered := c.sniffReader.Buffered()
		if buffered > 0 {
			prefix := make([]byte, buffered)
			if _, readErr := io.ReadFull(c.sniffReader, prefix); readErr != nil {
				return readErr
			}
			c.pendingBytes = prefix
		}
	}
	c.speaksHTTP2 = speaksHTTP2
	c.sniffed = true
	return nil
}

func (c *framingConn) handshakeTLS() error {
	c.handshake.Do(func() {
		// The listener's read deadline bounds the handshake.
		c.hsErr = c.secured.HandshakeContext(context.Background())
	})
	return c.hsErr
}

// withFramingRequestDone notifies the framing connection when a request
// handler returns, so a pending rejection is written only after the accepted
// request's response has been served and the connection can close promptly.
func withFramingRequestDone(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if conn, ok := r.Context().Value(connectionKey{}).(framingRequestTracker); ok {
				conn.framingRequestDone()
			}
		}()
		next.ServeHTTP(w, r)
	})
}

type framingRequestTracker interface {
	framingRequestDone()
}

func (c *framingConn) Write(p []byte) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	n, e := c.raw.Write(p)
	if n > 0 && c.h2Active.Load() {
		c.trackHTTP2Outbound(p[:n])
	}
	return n, e
}

// refuseHTTP2Resets answers the connection that exceeded the HTTP/2 reset
// budget with GOAWAY ENHANCE_YOUR_CALM and closes it. The write shares the
// connection's write lock and happens only between complete server frames, so
// it cannot interleave with a response the HTTP/2 server writes concurrently.
func (c *framingConn) refuseHTTP2Resets(lastStream uint32) {
	c.writeMu.Lock()
	if c.outboundFrameBoundary() {
		if e := c.raw.SetWriteDeadline(time.Now().Add(http2GoAwayWriteTimeout)); e != nil {
			slog.Debug("setting http/2 GOAWAY write deadline failed", "error", e)
		}
		if _, e := c.raw.Write(http2GoAwayFrame(lastStream)); e != nil {
			slog.Debug("writing http/2 reset-budget GOAWAY failed", "error", e)
		}
	}
	c.writeMu.Unlock()
	if e := c.raw.Close(); e != nil && !errors.Is(e, net.ErrClosed) {
		slog.Debug("closing connection after http/2 reset budget failed", "error", e)
	}
}

// trackHTTP2Outbound advances the server-to-client frame boundary tracker.
func (c *framingConn) trackHTTP2Outbound(data []byte) {
	for _, b := range data {
		if c.outPayload > 0 {
			c.outPayload--
			continue
		}
		c.outHeader[c.outHeaderFill] = b
		c.outHeaderFill++
		if c.outHeaderFill < http2FrameHeaderLen {
			continue
		}
		c.outHeaderFill = 0
		c.outPayload = uint32(c.outHeader[0])<<16 | uint32(c.outHeader[1])<<8 | uint32(c.outHeader[2])
	}
}

// outboundFrameBoundary reports whether the server has no frame partly written.
func (c *framingConn) outboundFrameBoundary() bool {
	return c.outHeaderFill == 0 && c.outPayload == 0
}

func (c *framingConn) LocalAddr() net.Addr { return c.raw.LocalAddr() }

func (c *framingConn) RemoteAddr() net.Addr { return c.raw.RemoteAddr() }

func (c *framingConn) Close() error {
	pipeErr := c.pipeServer.Close()
	c.closePumpOnce()
	var rejectErr error
	if c.rejectPending.Swap(false) {
		if _, e := c.raw.Write(framingRejection()); e != nil {
			slog.Debug("writing framing rejection failed", "error", e)
			if !errors.Is(e, net.ErrClosed) && !errors.Is(e, io.ErrClosedPipe) {
				rejectErr = e
			}
		}
	}
	rawErr := c.raw.Close()
	if pipeErr != nil && !errors.Is(pipeErr, io.ErrClosedPipe) {
		return pipeErr
	}
	if rejectErr != nil {
		return rejectErr
	}
	if rawErr != nil && !errors.Is(rawErr, net.ErrClosed) {
		return rawErr
	}
	return nil
}

func (c *framingConn) SetDeadline(t time.Time) error {
	if err := c.pipeServer.SetDeadline(t); err != nil {
		return err
	}
	return c.raw.SetDeadline(t)
}

// SetReadDeadline applies to the server's read from the pipe and to the
// client connection: the pump retries transient read deadlines so the HTTP
// server can abort a background read without ending the connection.
func (c *framingConn) SetReadDeadline(t time.Time) error {
	if err := c.pipeServer.SetReadDeadline(t); err != nil {
		return err
	}
	return c.raw.SetReadDeadline(t)
}

func (c *framingConn) SetWriteDeadline(t time.Time) error {
	return c.raw.SetWriteDeadline(t)
}

func (c *framingConn) startPump() {
	c.sniffMu.Lock()
	prefix := c.pendingBytes
	c.pendingBytes = nil
	c.sniffMu.Unlock()
	go func() {
		var source io.Reader = &retryDeadlineReader{conn: c.raw}
		if len(prefix) > 0 {
			source = io.MultiReader(bytes.NewReader(prefix), source)
		}
		pump := &framingPump{r: bufio.NewReaderSize(source, framingReadBuffer), out: c.pipePump, buf: make([]byte, framingReadBuffer), headerLimit: c.headerLimit, onAccepted: c.noteAcceptedRequest, onRejected: c.noteFramingRejection}
		c.finish(pump.run())
	}()
}

// noteFramingRejection reports one refused request to the listener's observer,
// when one is configured.
func (c *framingConn) noteFramingRejection(rejection framingRefusal) {
	if c.observeRejection != nil {
		c.observeRejection(c, rejection)
	}
}

// noteAcceptedRequest records that the pump delivered an accepted request to
// the server side of the pipe.
func (c *framingConn) noteAcceptedRequest() {
	c.pipeMu.Lock()
	c.delivered++
	c.pipeMu.Unlock()
}

// framingRequestDone is called when a request handler returns. Closing the
// pump side of the pipe then lets the server read EOF after the request
// instead of waiting on an idle read, while the accepted request keeps its
// context until the handler has returned.
func (c *framingConn) framingRequestDone() {
	c.pipeMu.Lock()
	c.handled++
	closeNow := c.rejected && c.handled >= c.delivered
	c.pipeMu.Unlock()
	if closeNow {
		c.closePumpOnce()
	}
}

func (c *framingConn) closePumpOnce() {
	c.pipeMu.Lock()
	if c.pumpClosed {
		c.pipeMu.Unlock()
		return
	}
	c.pumpClosed = true
	c.pipeMu.Unlock()
	if e := c.pipePump.Close(); e != nil && !errors.Is(e, io.ErrClosedPipe) {
		slog.Debug("closing framing pipe failed", "error", e)
	}
}

// retryDeadlineReader keeps the pump reading when net/http moves the
// connection deadline into the past to interrupt its background reader. A
// real close still surfaces as an error and ends the pump.
type retryDeadlineReader struct{ conn net.Conn }

func (r *retryDeadlineReader) Read(p []byte) (int, error) {
	for {
		n, e := r.conn.Read(p)
		if n > 0 {
			return n, nil
		}
		if e == nil {
			continue
		}
		var netErr net.Error
		if errors.As(e, &netErr) && netErr.Timeout() {
			time.Sleep(time.Millisecond)
			continue
		}
		return 0, e
	}
}

// finish signals the server side of the pipe that no more bytes will arrive.
// A rejection pipelined behind accepted requests keeps the pipe open until
// their handlers return, so their contexts stay alive; with nothing in flight
// the pipe closes at once. A rejected request is answered with the fixed 400
// response when the server closes the connection, so a response already being
// served on the same connection is flushed before the rejection is written.
func (c *framingConn) finish(runErr error) {
	rejected := errors.Is(runErr, errFramingRejected)
	c.pipeMu.Lock()
	if rejected {
		c.rejected = true
		c.rejectPending.Store(true)
	}
	closeNow := !rejected || c.handled >= c.delivered
	c.pipeMu.Unlock()
	if closeNow {
		c.closePumpOnce()
	}
}

type framingBodyKind uint8

const (
	framingNoBody framingBodyKind = iota
	framingContentLength
	framingChunked
)

type requestFraming struct {
	method  string
	version string
	kind    framingBodyKind
	length  uint64
	upgrade bool
}

type parsedHeaders struct {
	clCount    int
	teCount    int
	hostCount  int
	clValue    string
	teValue    string
	hostValue  string
	upgrade    string
	connection string
	invalidCL  bool
}

type framingPump struct {
	r           *bufio.Reader
	out         io.Writer
	buf         []byte
	headerLimit int
	onAccepted  func()
	onRejected  func(framingRefusal)
}

func (p *framingPump) run() error {
	previousMethod := ""
	for {
		started := time.Now()
		head, plan, host, e := p.readHead(previousMethod)
		if errors.Is(e, errFramingRejected) {
			if p.onRejected != nil {
				p.onRejected(framingRefusal{at: time.Now(), started: started, method: safeFramingMethod(plan.method), host: host})
			}
			return e
		}
		if len(head) > 0 {
			if werr := p.write(head); werr != nil {
				return werr
			}
		}
		if errors.Is(e, errFramingPassthrough) {
			_, cerr := io.Copy(p.out, p.r)
			return cerr
		}
		if e != nil {
			return e
		}
		p.accepted()
		previousMethod = plan.method
		if plan.upgrade {
			_, cerr := io.Copy(p.out, p.r)
			return cerr
		}
		if e := p.forwardBody(plan); e != nil {
			if errors.Is(e, errFramingPassthrough) {
				_, cerr := io.Copy(p.out, p.r)
				return cerr
			}
			return e
		}
	}
}

func (p *framingPump) accepted() {
	if p.onAccepted != nil {
		p.onAccepted()
	}
}

func (p *framingPump) readHead(previousMethod string) ([]byte, requestFraming, string, error) {
	var head []byte
	var plan requestFraming
	line, e := p.readLine(p.headerLimit)
	head = append(head, line...)
	if e != nil {
		return head, plan, "", headReadError(e)
	}
	// net/http tolerates leading CR/LF bytes on the connection after a POST.
	// Mirror that so the request behind them is still framed and guarded.
	skipped := 0
	for previousMethod == "POST" && isBlankLine(line) && skipped+len(line) <= 4 {
		skipped += len(line)
		line, e = p.readLine(p.headerLimit - len(head))
		head = append(head, line...)
		if e != nil {
			return head, plan, "", headReadError(e)
		}
	}
	if isBlankLine(line) {
		return head, plan, "", errFramingPassthrough
	}
	var ok bool
	plan.method, plan.version, ok = parseRequestLine(line)
	if !ok {
		return head, plan, "", errFramingPassthrough
	}
	headers, complete, e := p.readHeaders(&head)
	host := ""
	if complete {
		host = framingHostValue(headers)
	}
	if e != nil {
		return head, plan, host, e
	}
	plan, e = evaluateRequestFraming(plan, headers)
	return head, plan, host, e
}

func headReadError(e error) error {
	if errors.Is(e, errFramingLineTooLong) {
		return errFramingPassthrough
	}
	return e
}

func (p *framingPump) readHeaders(head *[]byte) (parsedHeaders, bool, error) {
	var parsed parsedHeaders
	for {
		if len(*head) >= p.headerLimit {
			return parsed, false, errFramingPassthrough
		}
		line, e := p.readLine(p.headerLimit - len(*head))
		*head = append(*head, line...)
		if e != nil {
			return parsed, false, headReadError(e)
		}
		if len(*head) > p.headerLimit {
			return parsed, false, errFramingPassthrough
		}
		if isBlankLine(line) {
			return parsed, true, nil
		}
		if foldedHeaderLine(line) {
			return parsed, false, errFramingRejected
		}
		name, value, ok := splitHeaderLine(line)
		if !ok {
			return parsed, false, errFramingPassthrough
		}
		parsed = accumulateHeader(parsed, name, value)
	}
}

func accumulateHeader(parsed parsedHeaders, name, value string) parsedHeaders {
	switch {
	case strings.EqualFold(name, "Host"):
		parsed.hostCount++
		parsed.hostValue = value
	case strings.EqualFold(name, "Content-Length"):
		parsed.clCount++
		parsed.clValue = value
		parsed.invalidCL = !validContentLength(value)
	case strings.EqualFold(name, "Transfer-Encoding"):
		parsed.teCount++
		parsed.teValue = value
	case strings.EqualFold(name, "Upgrade"):
		parsed.upgrade = value
	case strings.EqualFold(name, "Connection"):
		parsed.connection = value
	}
	return parsed
}

func evaluateRequestFraming(plan requestFraming, h parsedHeaders) (requestFraming, error) {
	if (h.clCount > 0 && h.teCount > 0) || h.clCount > 1 {
		return plan, errFramingRejected
	}
	if plan.method == "CONNECT" || hasUpgradeToken(h.upgrade, h.connection) {
		plan.upgrade = true
		return plan, nil
	}
	if h.clCount == 1 {
		return contentLengthFraming(plan, h)
	}
	return transferEncodingFraming(plan, h)
}

func contentLengthFraming(plan requestFraming, h parsedHeaders) (requestFraming, error) {
	if h.invalidCL {
		return plan, errFramingPassthrough
	}
	n, e := strconv.ParseUint(h.clValue, 10, 63)
	if e != nil {
		return plan, errFramingPassthrough
	}
	plan.kind = framingContentLength
	plan.length = n
	return plan, nil
}

// transferEncodingFraming mirrors net/http: Transfer-Encoding is ignored on
// HTTP/1.0, and later versions accept only one "chunked" header value. Every
// other shape is delegated so net/http answers its own 501 and closes the
// connection.
func transferEncodingFraming(plan requestFraming, h parsedHeaders) (requestFraming, error) {
	if h.teCount == 0 || plan.version == "HTTP/1.0" {
		return plan, nil
	}
	if h.teCount == 1 && strings.EqualFold(h.teValue, "chunked") {
		plan.kind = framingChunked
		return plan, nil
	}
	return plan, errFramingPassthrough
}

func parseRequestLine(line []byte) (string, string, bool) {
	text := trimLineEnding(line)
	method, rest, found := strings.Cut(text, " ")
	if !found {
		return "", "", false
	}
	_, version, found := strings.Cut(rest, " ")
	if !found || strings.ContainsAny(version, " \t\r") {
		return "", "", false
	}
	return method, version, true
}

func foldedHeaderLine(line []byte) bool {
	text := trimLineEnding(line)
	return text != "" && (text[0] == ' ' || text[0] == '\t')
}

func splitHeaderLine(line []byte) (string, string, bool) {
	text := trimLineEnding(line)
	if text == "" || strings.ContainsRune(text, '\r') {
		return "", "", false
	}
	name, value, found := strings.Cut(text, ":")
	if !found || name == "" || strings.ContainsAny(name, " \t") {
		return "", "", false
	}
	return name, strings.Trim(value, " \t"), true
}

func trimLineEnding(line []byte) string {
	text := string(line)
	text = strings.TrimSuffix(text, "\n")
	return strings.TrimSuffix(text, "\r")
}

func isBlankLine(line []byte) bool { return trimLineEnding(line) == "" }

func validContentLength(value string) bool {
	if value == "" {
		return false
	}
	for i := 0; i < len(value); i++ {
		if value[i] < '0' || value[i] > '9' {
			return false
		}
	}
	return true
}

func hasUpgradeToken(upgrade, connection string) bool {
	if upgrade == "" {
		return false
	}
	for _, token := range strings.Split(connection, ",") {
		if strings.EqualFold(strings.Trim(token, " \t"), "upgrade") {
			return true
		}
	}
	return false
}

func (p *framingPump) forwardBody(plan requestFraming) error {
	switch plan.kind {
	case framingContentLength:
		return p.copyN(plan.length)
	case framingChunked:
		return p.copyChunked()
	default:
		return nil
	}
}

func (p *framingPump) copyN(n uint64) error {
	for n > 0 {
		want := uint64(len(p.buf))
		if n < want {
			want = n
		}
		nr, e := p.r.Read(p.buf[:want])
		if nr > 0 {
			if werr := p.write(p.buf[:nr]); werr != nil {
				return werr
			}
			n -= uint64(nr)
		}
		if e != nil {
			if errors.Is(e, io.EOF) && n > 0 {
				return io.ErrUnexpectedEOF
			}
			return e
		}
	}
	return nil
}

func (p *framingPump) copyChunked() error {
	for {
		line, e := p.readLine(framingChunkLineMax)
		if len(line) > 0 {
			if werr := p.write(line); werr != nil {
				return werr
			}
		}
		if e != nil {
			return headReadError(e)
		}
		size, ok := chunkSize(line)
		if !ok {
			return errFramingPassthrough
		}
		if size == 0 {
			return p.copyTrailers()
		}
		if e := p.copyN(size); e != nil {
			return e
		}
		if e := p.copyChunkEnd(); e != nil {
			return e
		}
	}
}

func (p *framingPump) copyChunkEnd() error {
	if _, e := io.ReadFull(p.r, p.buf[:2]); e != nil {
		return e
	}
	if werr := p.write(p.buf[:2]); werr != nil {
		return werr
	}
	if p.buf[0] != '\r' || p.buf[1] != '\n' {
		return errFramingPassthrough
	}
	return nil
}

func (p *framingPump) copyTrailers() error {
	remaining := p.headerLimit
	for {
		line, e := p.readLine(framingChunkLineMax)
		if len(line) > 0 {
			remaining -= len(line)
			if werr := p.write(line); werr != nil {
				return werr
			}
		}
		if e != nil {
			return headReadError(e)
		}
		if remaining < 0 {
			return errFramingPassthrough
		}
		if isBlankLine(line) {
			return nil
		}
	}
}

func chunkSize(line []byte) (uint64, bool) {
	if len(line) < 2 || line[len(line)-1] != '\n' || line[len(line)-2] != '\r' {
		return 0, false
	}
	content := line[:len(line)-2]
	if bytes.IndexByte(content, '\r') >= 0 {
		return 0, false
	}
	content = bytes.TrimRight(content, " \t")
	if i := bytes.IndexByte(content, ';'); i >= 0 {
		content = content[:i]
	}
	return parseChunkHex(content)
}

func parseChunkHex(content []byte) (uint64, bool) {
	if len(content) == 0 || len(content) > 16 {
		return 0, false
	}
	var n uint64
	for _, c := range content {
		digit, ok := hexDigit(c)
		if !ok {
			return 0, false
		}
		n = n<<4 | uint64(digit)
	}
	return n, true
}

func hexDigit(c byte) (byte, bool) {
	switch {
	case '0' <= c && c <= '9':
		return c - '0', true
	case 'a' <= c && c <= 'f':
		return c - 'a' + 10, true
	case 'A' <= c && c <= 'F':
		return c - 'A' + 10, true
	default:
		return 0, false
	}
}

func (p *framingPump) readLine(limit int) ([]byte, error) {
	var out []byte
	for {
		part, e := p.r.ReadSlice('\n')
		out = append(out, part...)
		if len(out) > limit {
			return out, errFramingLineTooLong
		}
		if e == nil {
			return out, nil
		}
		if !errors.Is(e, bufio.ErrBufferFull) {
			return out, e
		}
	}
}

func (p *framingPump) write(b []byte) error {
	for len(b) > 0 {
		n, e := p.out.Write(b)
		if n > 0 {
			b = b[n:]
		}
		if e != nil {
			return e
		}
		if n == 0 {
			return io.ErrShortWrite
		}
	}
	return nil
}
