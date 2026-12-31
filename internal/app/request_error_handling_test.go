package app

import "testing"

// TestSignatureIDsSkipOverflowingIDs proves a rule id that strconv.Atoi cannot
// represent is skipped instead of entering the set as a clamped or zero value.
func TestSignatureIDsSkipOverflowingIDs(t *testing.T) {
	t.Parallel()
	files := signatureFS{
		"@owasp_crs/REQUEST-900.conf": []byte("SecRule ARGS \"@rx x\" \"id:999999999999999999999999999999,phase:2\"\nSecRule ARGS \"@rx y\" \"id:942100,phase:2\"\n"),
	}
	ids := signatureIDs(files)
	if !ids[942100] || len(ids) != 1 {
		t.Fatalf("ids=%v", ids)
	}
}

// TestProxyBufferPoolWrongTypeFallsBack proves an unexpected value in the
// shared pool cannot panic the forwarding path; a fresh buffer is returned.
func TestProxyBufferPoolWrongTypeFallsBack(t *testing.T) {
	t.Parallel()
	pool := &proxyBufferPool{}
	pool.buffers.Put(new(int))
	if buffer := pool.Get(); len(buffer) != proxyBufferBytes {
		t.Fatalf("buffer length = %d, want %d", len(buffer), proxyBufferBytes)
	}
}
