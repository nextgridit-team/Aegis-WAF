package app

import (
	"encoding/base64"
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// maxPreviousKeys bounds the read-only ring so a misconfigured deployment
// fails loudly at startup instead of quietly accepting an unbounded list.
const maxPreviousKeys = 4

// previousKeyIDShape constrains ring identifiers: they prefix sealed-material
// AADs (kid + ":" + purpose) and the ENCRYPTION_KEY_PREVIOUS list uses ":"
// and "," as separators, so identifiers must exclude both and stay short.
var previousKeyIDShape = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// parsePreviousKeys parses ENCRYPTION_KEY_PREVIOUS, a comma-separated list of
// id:base64 pairs naming keys that older sealed rows may still reference.
// Ring entries only decrypt: new material always seals with the primary key,
// so removing an entry strands rows that still use it (initialize refuses).
func parsePreviousKeys(raw, primaryKeyID string) (map[string][]byte, error) {
	ring := map[string][]byte{}
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ring, nil
	}
	entries := strings.Split(raw, ",")
	if len(entries) > maxPreviousKeys {
		return nil, fmt.Errorf("ENCRYPTION_KEY_PREVIOUS lists %d keys; at most %d are supported", len(entries), maxPreviousKeys)
	}
	for _, entry := range entries {
		entry = strings.TrimSpace(entry)
		id, encoded, ok := strings.Cut(entry, ":")
		if !ok {
			return nil, fmt.Errorf("ENCRYPTION_KEY_PREVIOUS entries must be id:base64-key pairs, got %q", entry)
		}
		if !previousKeyIDShape.MatchString(id) {
			return nil, fmt.Errorf("ENCRYPTION_KEY_PREVIOUS identifier %q must match %s", id, previousKeyIDShape.String())
		}
		if id == primaryKeyID {
			return nil, fmt.Errorf("ENCRYPTION_KEY_PREVIOUS identifier %q must differ from ENCRYPTION_KEY_ID", id)
		}
		key, e := base64.StdEncoding.DecodeString(encoded)
		if e != nil || len(key) != 32 {
			return nil, fmt.Errorf("ENCRYPTION_KEY_PREVIOUS entry %q must carry a base64-encoded 32-byte key", id)
		}
		if _, dup := ring[id]; dup {
			return nil, fmt.Errorf("ENCRYPTION_KEY_PREVIOUS lists identifier %q twice", id)
		}
		ring[id] = key
	}
	return ring, nil
}

// keyFor returns the key that sealed material stored under keyID. The primary
// key answers first; ring entries cover rows sealed before a rotation. Reads
// call this before open; the write path always seals with the primary key.
func (c Config) keyFor(keyID string) ([]byte, error) {
	if keyID == c.KeyID {
		return c.Key, nil
	}
	if key, ok := c.PreviousKeys[keyID]; ok {
		return key, nil
	}
	return nil, errors.New("unknown encryption key identifier")
}
