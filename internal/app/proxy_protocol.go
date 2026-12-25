package app

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
)

// PROXY protocol (HAProxy protocol) support for a deployment behind a TCP load
// balancer that preserves the client address at the connection level instead
// of an HTTP header. The listener reads the v1 text or v2 binary header before
// any TLS or HTTP byte is processed and records the claimed source address on
// the connection. The claim is honoured only when the transport peer that sent
// the header is in the application's trusted-proxy list (resolveClientIP), so
// enabling the listener never makes a deployment trust an unconfigured source.

const (
	// proxyProtocolV1MaxBytes is the largest v1 header line, CRLF included.
	proxyProtocolV1MaxBytes = 107
	// proxyProtocolV2MaxPayload bounds the address block and TLVs a v2 header
	// may claim; anything larger is refused before it is buffered.
	proxyProtocolV2MaxPayload = 4096
	// proxyProtocolBufferSize holds one complete v1 line (107 bytes plus the
	// byte that trips the line-length check).
	proxyProtocolBufferSize = 128
	// proxyProtocolUnwrapLimit bounds how many wrapping connections the client
	// address lookup unwraps (TLS, fingerprint, then this listener).
	proxyProtocolUnwrapLimit = 8
)

var proxyProtocolV2Signature = []byte{0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A}

// errProxyProtocol marks a connection refused before any HTTP or TLS byte is
// processed because the PROXY protocol header was missing, malformed or over
// its bounds.
var errProxyProtocol = errors.New("proxy protocol header rejected")

func proxyProtocolError(reason string) error {
	return fmt.Errorf("%w: %s", errProxyProtocol, reason)
}

// NewProxyProtocolListener wraps a public listener for deployments behind a
// TCP load balancer that speaks the PROXY protocol. Every accepted connection
// must start with a valid v1 or v2 header: a missing, malformed or oversized
// header closes the connection before TLS or HTTP parsing, because a listener
// that accepts headerless bytes could be desynchronised by them. The parse is
// lazy and runs on the connection's first read, never on the accept loop, and
// it sets no deadlines of its own: the server's read deadline covers the
// header exactly as it covers the rest of the request.
func NewProxyProtocolListener(l net.Listener) net.Listener {
	return &proxyProtocolListener{Listener: l}
}

type proxyProtocolListener struct{ net.Listener }

func (l *proxyProtocolListener) Accept() (net.Conn, error) {
	c, e := l.Listener.Accept()
	if e != nil {
		return nil, e
	}
	return &proxyProtocolConn{Conn: c, reader: bufio.NewReaderSize(c, proxyProtocolBufferSize)}, nil
}

// proxyProtocolConn is a net.Conn that consumes the PROXY protocol header on
// its first read and replays every byte after it unchanged. RemoteAddr stays
// the transport peer: the claimed source is separate and becomes the client
// only after the trusted-proxy policy accepts the peer that sent it.
type proxyProtocolConn struct {
	net.Conn
	reader  *bufio.Reader
	once    sync.Once
	parsed  bool
	claimed netip.Addr
	err     error
}

// proxyProtocolClaim is what a connection's PROXY protocol header said about
// the client. parsed tells apart a connection that carried a header from one
// the listener never wrapped: both leave addr invalid, but a header that named
// no address (v1 UNKNOWN, v2 LOCAL, v2 AF_UNSPEC) still proves the connection
// arrived through the TCP load balancer, which forwards HTTP bytes untouched
// and so cannot have written any client-address header on the request.
type proxyProtocolClaim struct {
	parsed bool
	addr   netip.Addr
}

// ProxyProtocolClaim reports what the connection's PROXY protocol header
// said. parsed is true only for a header that validated cleanly, including
// one that named no address; a malformed header or an unparsed connection
// reports no header.
func (c *proxyProtocolConn) ProxyProtocolClaim() proxyProtocolClaim {
	if c.err != nil || !c.parsed {
		return proxyProtocolClaim{}
	}
	return proxyProtocolClaim{parsed: true, addr: c.claimed}
}

func (c *proxyProtocolConn) Read(p []byte) (int, error) {
	c.once.Do(c.parse)
	if c.err != nil {
		return 0, c.err
	}
	return c.reader.Read(p)
}

// parse reads the header prefix and dispatches on the v1 or v2 signature. It
// never sets or clears a deadline: the connection's existing deadlines (the
// server's TLS handshake and header read timeouts) stay in force.
func (c *proxyProtocolConn) parse() {
	head, e := c.reader.Peek(len(proxyProtocolV2Signature))
	if e != nil {
		c.err = fmt.Errorf("%w: %w", errProxyProtocol, e)
		return
	}
	switch {
	case bytes.Equal(head, proxyProtocolV2Signature):
		c.err = c.parseV2()
	case bytes.HasPrefix(head, []byte("PROXY ")):
		c.err = c.parseV1()
	default:
		c.err = proxyProtocolError("missing signature")
	}
	c.parsed = c.err == nil
}

// parseV1 parses the human-readable v1 header: "PROXY" followed by the
// transport family, source and destination addresses and ports, ending CRLF.
func (c *proxyProtocolConn) parseV1() error {
	line, e := c.reader.ReadSlice('\n')
	if e != nil || len(line) > proxyProtocolV1MaxBytes || !bytes.HasSuffix(line, []byte("\r\n")) {
		return proxyProtocolError("invalid v1 line")
	}
	fields := strings.Split(strings.TrimSuffix(string(line), "\r\n"), " ")
	if len(fields) < 2 || fields[0] != "PROXY" {
		return proxyProtocolError("invalid v1 prefix")
	}
	if fields[1] == "UNKNOWN" {
		return nil
	}
	src, e := parseProxyProtocolV1Claim(fields)
	if e != nil {
		return e
	}
	c.claimed = src.Unmap()
	return nil
}

// parseProxyProtocolV1Claim validates the TCP4/TCP6 address block and returns
// the claimed source address.
func parseProxyProtocolV1Claim(fields []string) (netip.Addr, error) {
	if len(fields) != 6 {
		return netip.Addr{}, proxyProtocolError("invalid v1 field count")
	}
	wantV4 := fields[1] == "TCP4"
	if !wantV4 && fields[1] != "TCP6" {
		return netip.Addr{}, proxyProtocolError("unsupported v1 family")
	}
	src, e := parseProxyProtocolV1Addr(fields[2])
	if e != nil {
		return netip.Addr{}, e
	}
	dst, e := parseProxyProtocolV1Addr(fields[3])
	if e != nil {
		return netip.Addr{}, e
	}
	if src.Is4() != wantV4 || dst.Is4() != wantV4 {
		return netip.Addr{}, proxyProtocolError("v1 address family mismatch")
	}
	if e = validateProxyProtocolV1Ports(fields[4:]); e != nil {
		return netip.Addr{}, e
	}
	return src, nil
}

func parseProxyProtocolV1Addr(raw string) (netip.Addr, error) {
	ip, e := netip.ParseAddr(raw)
	if e != nil || ip.Zone() != "" {
		return netip.Addr{}, proxyProtocolError("invalid v1 address")
	}
	return ip, nil
}

func validateProxyProtocolV1Ports(ports []string) error {
	for _, port := range ports {
		if _, e := strconv.ParseUint(port, 10, 16); e != nil {
			return proxyProtocolError("invalid v1 port")
		}
	}
	return nil
}

// parseV2 parses the binary v2 header: the 12-byte signature, version and
// command, address family and protocol, a 16-bit payload length and then the
// address block followed by any TLVs. Only the address block is interpreted;
// TLVs are discarded after the length bound is checked.
func (c *proxyProtocolConn) parseV2() error {
	var head [16]byte
	if _, e := io.ReadFull(c.reader, head[:]); e != nil {
		return proxyProtocolError("truncated v2 header")
	}
	command := head[12] & 0x0F
	if head[12]>>4 != 2 {
		return proxyProtocolError("unsupported v2 version")
	}
	length := int(binary.BigEndian.Uint16(head[14:16]))
	if length > proxyProtocolV2MaxPayload {
		return proxyProtocolError("v2 payload over bound")
	}
	if command == 0 {
		// LOCAL marks a connection the load balancer itself originated (health
		// checks, direct probes): no client address is claimed.
		return c.discardV2(length)
	}
	if command != 1 {
		return proxyProtocolError("unsupported v2 command")
	}
	return c.parseV2Address(head[13], length)
}

func (c *proxyProtocolConn) discardV2(remaining int) error {
	if _, e := io.CopyN(io.Discard, c.reader, int64(remaining)); e != nil {
		return proxyProtocolError("truncated v2 payload")
	}
	return nil
}

func (c *proxyProtocolConn) parseV2Address(family byte, length int) error {
	if family&0x0F != 1 && family>>4 != 0 {
		return proxyProtocolError("unsupported v2 transport protocol")
	}
	switch family >> 4 {
	case 0:
		// AF_UNSPEC: the sender could not determine the client address.
		return c.discardV2(length)
	case 1:
		return c.claimV2IPv4(length)
	case 2:
		return c.claimV2IPv6(length)
	default:
		return proxyProtocolError("unsupported v2 address family")
	}
}

func (c *proxyProtocolConn) claimV2IPv4(length int) error {
	if length < 12 {
		return proxyProtocolError("truncated v2 IPv4 block")
	}
	var block [12]byte
	if _, e := io.ReadFull(c.reader, block[:]); e != nil {
		return proxyProtocolError("truncated v2 IPv4 block")
	}
	c.claimed = netip.AddrFrom4([4]byte(block[:4]))
	return c.discardV2(length - len(block))
}

func (c *proxyProtocolConn) claimV2IPv6(length int) error {
	if length < 36 {
		return proxyProtocolError("truncated v2 IPv6 block")
	}
	var block [36]byte
	if _, e := io.ReadFull(c.reader, block[:]); e != nil {
		return proxyProtocolError("truncated v2 IPv6 block")
	}
	c.claimed = netip.AddrFrom16([16]byte(block[:16])).Unmap()
	return c.discardV2(length - len(block))
}

// proxyProtocolClaimOf reports what a PROXY protocol header said on this
// request's connection. parsed is false when the listener did not parse one;
// the caller decides whether the transport peer may be trusted.
func proxyProtocolClaimOf(r *http.Request) proxyProtocolClaim {
	conn, ok := r.Context().Value(connectionKey{}).(net.Conn)
	if !ok {
		return proxyProtocolClaim{}
	}
	return connProxyProtocolClaim(conn)
}

// connProxyProtocolClaim unwraps the connection layers between the HTTP
// server and the listener (TLS, the TLS fingerprint capture) to find a PROXY
// protocol connection beneath them.
func connProxyProtocolClaim(c net.Conn) proxyProtocolClaim {
	for range proxyProtocolUnwrapLimit {
		if c == nil {
			return proxyProtocolClaim{}
		}
		if claim, ok := c.(interface{ ProxyProtocolClaim() proxyProtocolClaim }); ok {
			return claim.ProxyProtocolClaim()
		}
		wrapper, ok := c.(interface{ NetConn() net.Conn })
		if !ok {
			return proxyProtocolClaim{}
		}
		c = wrapper.NetConn()
	}
	return proxyProtocolClaim{}
}
