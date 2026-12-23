package app

import (
	"bytes"
	"encoding/base64"
	"strings"
	"testing"
)

func b64key(b byte) string {
	key := bytes.Repeat([]byte{b}, 32)
	return base64.StdEncoding.EncodeToString(key)
}

func TestParsePreviousKeys(t *testing.T) {
	cases := []struct {
		name    string
		raw     string
		primary string
		want    int // expected ring size; -1 expects an error
		errPart string
	}{
		{name: "empty", raw: "", primary: "primary", want: 0},
		{name: "spaces only", raw: "   ", primary: "primary", want: 0},
		{name: "one key", raw: "old:" + b64key(2), primary: "primary", want: 1},
		{name: "two keys", raw: "old:" + b64key(2) + ",older:" + b64key(3), primary: "primary", want: 2},
		{name: "spaces around entry", raw: " old:" + b64key(2) + " , older:" + b64key(3) + " ", primary: "primary", want: 2},
		{name: "missing separator", raw: "old", primary: "primary", want: -1, errPart: "id:base64-key pairs"},
		{name: "empty identifier", raw: ":aGVsbG8=", primary: "primary", want: -1, errPart: "identifier"},
		{name: "identifier with colon", raw: "o:ld:" + b64key(2), primary: "primary", want: -1, errPart: "32-byte key"},
		{name: "identifier with space", raw: "old key:" + b64key(2), primary: "primary", want: -1, errPart: "identifier"},
		{name: "identifier equals primary", raw: "primary:" + b64key(2), primary: "primary", want: -1, errPart: "must differ"},
		{name: "invalid base64", raw: "old:not-base64!!", primary: "primary", want: -1, errPart: "32-byte key"},
		{name: "wrong key length", raw: "old:" + base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{2}, 16)), primary: "primary", want: -1, errPart: "32-byte key"},
		{name: "duplicate identifier", raw: "old:" + b64key(2) + ",old:" + b64key(3), primary: "primary", want: -1, errPart: "twice"},
		{name: "too many keys", raw: "a:" + b64key(1) + ",b:" + b64key(2) + ",c:" + b64key(3) + ",d:" + b64key(4) + ",e:" + b64key(5), primary: "primary", want: -1, errPart: "at most"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ring, e := parsePreviousKeys(tc.raw, tc.primary)
			if tc.want >= 0 {
				if e != nil {
					t.Fatal(e)
				}
				if len(ring) != tc.want {
					t.Fatalf("ring size %d, want %d", len(ring), tc.want)
				}
				return
			}
			if e == nil {
				t.Fatal("expected an error")
			}
			if !strings.Contains(e.Error(), tc.errPart) {
				t.Fatalf("error %q lacks %q", e.Error(), tc.errPart)
			}
		})
	}
}

func TestKeyForResolvesRing(t *testing.T) {
	primary := bytes.Repeat([]byte{1}, 32)
	old := bytes.Repeat([]byte{2}, 32)
	ring, e := parsePreviousKeys("old:"+base64.StdEncoding.EncodeToString(old), "new")
	if e != nil {
		t.Fatal(e)
	}
	c := Config{Key: primary, KeyID: "new", PreviousKeys: ring}
	if k, e := c.keyFor("new"); e != nil || !bytes.Equal(k, primary) {
		t.Fatalf("primary lookup: %v", e)
	}
	if k, e := c.keyFor("old"); e != nil || !bytes.Equal(k, old) {
		t.Fatalf("ring lookup: %v", e)
	}
	if _, e := c.keyFor("missing"); e == nil || !strings.Contains(e.Error(), "unknown encryption key identifier") {
		t.Fatalf("unknown lookup error: %v", e)
	}
}

// TestRingOpenSealedMaterial proves a row sealed under a ring key opens
// through keyFor after the primary changed: the exact read-path transition the
// rotation depends on.
func TestRingOpenSealedMaterial(t *testing.T) {
	old := bytes.Repeat([]byte{2}, 32)
	ring, e := parsePreviousKeys("old:"+base64.StdEncoding.EncodeToString(old), "new")
	if e != nil {
		t.Fatal(e)
	}
	cipher, e := seal(old, "old:dns-credential", []byte("token-value"))
	if e != nil {
		t.Fatal(e)
	}
	c := Config{Key: bytes.Repeat([]byte{1}, 32), KeyID: "new", PreviousKeys: ring}
	key, e := c.keyFor("old")
	if e != nil {
		t.Fatal(e)
	}
	plain, e := open(key, "old:dns-credential", cipher)
	if e != nil {
		t.Fatal(e)
	}
	if string(plain) != "token-value" {
		t.Fatalf("roundtrip got %q", plain)
	}
	if _, e := open(c.Key, "old:dns-credential", cipher); e == nil {
		t.Fatal("primary key must not open material sealed by a ring key")
	}
}
