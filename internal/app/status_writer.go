package app

import (
	"bufio"
	"net"
	"net/http"
	"sync"
)

type statusWriter struct {
	limits         *connectionRequestState
	responseSource string
	http.ResponseWriter
	status       int
	wrote        bool
	onHijack     func(net.Conn) net.Conn
	beforeHeader func(http.Header)
}

func (w *statusWriter) WriteHeader(n int) {
	if n >= 200 {
		if w.limits != nil {
			w.limits.responseStarted.Store(true)
		}
		w.limits.writeDeadline(w.ResponseWriter, n)
	}
	if !w.wrote && n >= 200 {
		w.status = n
		w.wrote = true
		if w.beforeHeader != nil {
			w.beforeHeader(w.Header())
		}
	}
	w.ResponseWriter.WriteHeader(n)
}
func (w *statusWriter) Write(p []byte) (int, error) {
	w.limits.writeDeadline(w.ResponseWriter, w.status)
	if !w.wrote {
		w.WriteHeader(200)
	}
	n, e := w.ResponseWriter.Write(p)
	if n > 0 {
		w.limits.progress()
	}
	return n, e
}
func (w *statusWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	conn, buffer, e := http.NewResponseController(w.ResponseWriter).Hijack()
	if e == nil {
		w.status = http.StatusSwitchingProtocols
		w.wrote = true
	}
	if e == nil && w.onHijack != nil {
		conn = w.onHijack(conn)
	}
	return conn, buffer, e
}

type trackedConnection struct {
	net.Conn
	once   sync.Once
	closed func()
}

func (c *trackedConnection) Close() error           { err := c.Conn.Close(); c.once.Do(c.closed); return err }
func (w *statusWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }
