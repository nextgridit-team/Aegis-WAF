package app

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const (
	// managementPlaintextProbeLimit bounds the request head read from a
	// plaintext connection before it is refused.
	managementPlaintextProbeLimit = 16 << 10
	managementPlaintextMaxLine    = 2048
	managementPlaintextBody       = "Aegis management serves HTTPS on this port. Open the https:// address instead.\n"
	managementPlaintextTLSByte    = 0x16
	managementPlaintextSSLv2Byte  = 0x80
)

// newManagementPlaintextRedirectListener wraps a raw listener beneath the TLS
// terminator for MANAGEMENT_TLS=auto. A connection whose first byte is not a
// TLS handshake record is answered with a plaintext 308 to the same host and
// port over HTTPS (or a short refusal when the request cannot be read), and
// never reaches the management handler.
func newManagementPlaintextRedirectListener(l net.Listener) net.Listener {
	return &managementPlaintextRedirectListener{Listener: l}
}

type managementPlaintextRedirectListener struct{ net.Listener }

func (l *managementPlaintextRedirectListener) Accept() (net.Conn, error) {
	c, e := l.Listener.Accept()
	if e != nil {
		return nil, e
	}
	return &managementPlaintextRedirectConn{Conn: c}, nil
}

// managementPlaintextRedirectConn inspects the first byte on the first Read,
// which the TLS handshake performs. Non-TLS bytes are consumed by the
// redirect answer and the connection returns io.EOF, so the handshake fails
// without serving any HTTP response from the management handler.
type managementPlaintextRedirectConn struct {
	net.Conn
	reader  *bufio.Reader
	tlsConn bool
	checked bool
}

func (c *managementPlaintextRedirectConn) Read(p []byte) (int, error) {
	if !c.checked {
		c.checked = true
		c.reader = bufio.NewReaderSize(c.Conn, 4096)
		first, e := c.reader.Peek(1)
		if e != nil {
			return 0, e
		}
		c.tlsConn = first[0] == managementPlaintextTLSByte || first[0] == managementPlaintextSSLv2Byte
		if !c.tlsConn {
			if e = c.answerPlaintext(); e != nil {
				return 0, e
			}
			return 0, io.EOF
		}
	}
	if c.tlsConn {
		return c.reader.Read(p)
	}
	return 0, io.EOF
}

func (c *managementPlaintextRedirectConn) answerPlaintext() error {
	head, e := readPlaintextRequestHead(c.reader)
	if e != nil {
		return writePlaintextAnswer(c.Conn, http.StatusBadRequest, "", managementPlaintextBody)
	}
	host, target, ok := plaintextRedirectTarget(head)
	if !ok {
		return writePlaintextAnswer(c.Conn, http.StatusBadRequest, "", managementPlaintextBody)
	}
	location := "https://" + host + target
	return writePlaintextAnswer(c.Conn, http.StatusPermanentRedirect, location, "Redirecting to "+location+"\n")
}

func readPlaintextRequestHead(r *bufio.Reader) ([]byte, error) {
	var head []byte
	for len(head) < managementPlaintextProbeLimit {
		line, e := r.ReadSlice('\n')
		head = append(head, line...)
		if errors.Is(e, bufio.ErrBufferFull) {
			continue
		}
		if e != nil {
			return head, e
		}
		if bytes.HasSuffix(head, []byte("\r\n\r\n")) || bytes.HasSuffix(head, []byte("\n\n")) {
			return head, nil
		}
	}
	return head, errors.New("plaintext request head exceeds limit")
}

// plaintextRedirectTarget extracts the validated Host and an origin-form path
// from a plaintext request head. A target that cannot be read safely keeps the
// request unanswered by HTTP and only gets the short refusal.
func plaintextRedirectTarget(head []byte) (string, string, bool) {
	normalized := bytes.ReplaceAll(head, []byte("\r\n"), []byte("\n"))
	lines := strings.Split(string(normalized), "\n")
	if len(lines) == 0 {
		return "", "", false
	}
	fields := strings.Fields(lines[0])
	if len(fields) < 3 || !strings.HasPrefix(fields[2], "HTTP/") {
		return "", "", false
	}
	host := plaintextHostHeader(lines[1:])
	if !validRedirectHost(host) {
		return "", "", false
	}
	target := fields[1]
	if len(target) > managementPlaintextMaxLine || !strings.HasPrefix(target, "/") || strings.ContainsAny(target, "\\") || hasControlByte(target) {
		target = "/"
	}
	return host, target, true
}

func plaintextHostHeader(lines []string) string {
	for _, line := range lines {
		if line == "" {
			break
		}
		name, value, ok := strings.Cut(line, ":")
		if ok && strings.EqualFold(strings.TrimSpace(name), "host") {
			return strings.TrimSpace(value)
		}
	}
	return ""
}

// validRedirectHost accepts only a host:port authority, so the redirect
// Location cannot be steered to another scheme or authority by a malformed
// Host header.
func validRedirectHost(raw string) bool {
	if !redirectHostSyntax(raw) {
		return false
	}
	host, port, e := net.SplitHostPort(raw)
	if e != nil || host == "" || !validRedirectPort(port) {
		return false
	}
	return net.ParseIP(host) != nil || validRedirectHostname(host)
}

func redirectHostSyntax(raw string) bool {
	return raw != "" && len(raw) <= 255 && !strings.ContainsAny(raw, "/\\@?#% 	\r\n") && !hasControlByte(raw)
}

func validRedirectPort(port string) bool {
	n, e := strconv.Atoi(port)
	return e == nil && n >= 1 && n <= 65535
}

const redirectHostnameChars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-."

func validRedirectHostname(host string) bool {
	if host == "" || len(host) > 253 || host[0] == '.' || host[len(host)-1] == '.' {
		return false
	}
	for i := 0; i < len(host); i++ {
		if !strings.ContainsRune(redirectHostnameChars, rune(host[i])) {
			return false
		}
	}
	return true
}

func hasControlByte(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

func writePlaintextAnswer(conn net.Conn, status int, location, body string) error {
	if e := conn.SetWriteDeadline(time.Now().Add(5 * time.Second)); e != nil {
		return e
	}
	var b strings.Builder
	fmt.Fprintf(&b, "HTTP/1.1 %d %s\r\n", status, http.StatusText(status))
	if location != "" {
		fmt.Fprintf(&b, "Location: %s\r\n", location)
	}
	b.WriteString("Content-Type: text/plain; charset=utf-8\r\nCache-Control: no-store\r\nConnection: close\r\n")
	fmt.Fprintf(&b, "Content-Length: %d\r\n\r\n%s", len(body), body)
	_, e := io.WriteString(conn, b.String())
	return e
}
