package app

import (
	"fmt"
	"testing"
)

// TestSignatureIDsMemoReturnsOwnCopies proves the rule-id memo still hands
// every caller a map it owns, keeps distinct contents apart and still ignores
// commented-out ids.
func TestSignatureIDsMemoReturnsOwnCopies(t *testing.T) {
	t.Parallel()
	files := signatureFS{"@owasp_crs/REQUEST-941.conf": []byte("SecRule ARGS \"@rx x\" \"id:942100,phase:2\"\n# SecRule ARGS \"@rx y\" \"id:942999,phase:2\"\n")}
	first := signatureIDs(files)
	if !first[942100] || first[942999] || len(first) != 1 {
		t.Fatalf("ids=%v", first)
	}
	first[942100] = false
	first[111111] = true
	second := signatureIDs(signatureFS{"@owasp_crs/REQUEST-941.conf": []byte("SecRule ARGS \"@rx x\" \"id:942100,phase:2\"\n# SecRule ARGS \"@rx y\" \"id:942999,phase:2\"\n")})
	if !second[942100] || second[111111] {
		t.Fatalf("a caller's change leaked into the memo: %v", second)
	}
	other := signatureIDs(signatureFS{"@owasp_crs/REQUEST-941.conf": []byte("SecRule ARGS \"@rx z\" \"id:942200,phase:2\"\n")})
	if !other[942200] || other[942100] {
		t.Fatalf("distinct content reused another set's ids: %v", other)
	}
	renamed := signatureIDs(signatureFS{"@owasp_crs/REQUEST-942.conf": []byte("SecRule ARGS \"@rx z\" \"id:942200,phase:2\"\n")})
	if !renamed[942200] || len(renamed) != 1 {
		t.Fatalf("a different file name shared the other file's ids: %v", renamed)
	}
}

// TestSignatureIDsMemoIsBounded proves the memo stays within its entry bound
// and keeps serving the ids after it drops older entries.
func TestSignatureIDsMemoIsBounded(t *testing.T) {
	t.Parallel()
	for n := 0; n < signatureIDMemoSize*2; n++ {
		files := signatureFS{"@owasp_crs/REQUEST-900.conf": []byte(fmt.Sprintf("SecRule ARGS \"@rx x\" \"id:%d,phase:2\"\n", 960000+n))}
		if ids := signatureIDs(files); !ids[960000+n] || len(ids) != 1 {
			t.Fatalf("set %d ids=%v", n, ids)
		}
	}
	signatureIDCache.mu.Lock()
	entries := len(signatureIDCache.ids)
	signatureIDCache.mu.Unlock()
	if entries > signatureIDMemoSize {
		t.Fatalf("memo holds %d entries, bound is %d", entries, signatureIDMemoSize)
	}
	files := signatureFS{"@owasp_crs/REQUEST-900.conf": []byte("SecRule ARGS \"@rx x\" \"id:960001,phase:2\"\n")}
	if ids := signatureIDs(files); !ids[960001] {
		t.Fatalf("ids=%v", ids)
	}
}

// TestSignatureIDsMemoKeySeparatesNULBytes proves the memo key is injective:
// a file whose content holds the old NUL separators must not share another
// set's key or ids.
func TestSignatureIDsMemoKeySeparatesNULBytes(t *testing.T) {
	t.Parallel()
	two := signatureFS{
		"@owasp_crs/a.conf": []byte("#"),
		"@owasp_crs/y.conf": []byte("SecRule ARGS \"@rx z\" \"id:942200,phase:2\"\n"),
	}
	one := signatureFS{
		"@owasp_crs/a.conf": []byte("#\x00@owasp_crs/y.conf\x00SecRule ARGS \"@rx z\" \"id:942200,phase:2\"\n"),
	}
	if signatureFilesKey(two) == signatureFilesKey(one) {
		t.Fatal("two different file sets share a memo key")
	}
	if ids := signatureIDs(two); !ids[942200] {
		t.Fatalf("two-file set ids=%v", ids)
	}
	if ids := signatureIDs(one); ids[942200] {
		t.Fatalf("single file whose content holds the separator reused the other set's ids: %v", ids)
	}
}
