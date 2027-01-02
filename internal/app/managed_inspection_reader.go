package app

import (
	"bytes"
	"io"
	"sync"
)

// bufferedSignatureBody releases the bounded inspection reservation as soon as
// its inspected prefix is forwarded, or when the request is closed. WebSocket
// lifetime and response streaming never hold an inspection slot.
type bufferedSignatureBody struct {
	mu     sync.Mutex
	prefix *bytes.Reader
	// raw is the same backing array the prefix reader serves; the canary
	// dual evaluation replays it without consuming the reader.
	raw        []byte
	original   io.ReadCloser
	release    func()
	closeOnce  sync.Once
	closeError error
}

func (b *bufferedSignatureBody) Read(p []byte) (int, error) {
	b.mu.Lock()
	if b.prefix != nil {
		n, e := b.prefix.Read(p)
		empty := b.prefix.Len() == 0
		if empty {
			b.prefix = nil
		}
		b.mu.Unlock()
		if empty {
			b.release()
		}
		if n > 0 {
			return n, nil
		}
		if e != io.EOF {
			return n, e
		}
	} else {
		b.mu.Unlock()
	}
	return b.original.Read(p)
}

func (b *bufferedSignatureBody) Close() error {
	b.closeOnce.Do(func() { b.mu.Lock(); b.prefix = nil; b.mu.Unlock(); b.release(); b.closeError = b.original.Close() })
	return b.closeError
}
