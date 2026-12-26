package app

import (
	"context"
	"log/slog"
	"strings"
	"sync"

	"github.com/jackc/pgx/v5"
)

// Access rows record the signature set they were inspected with. A policy
// with the detection pack records a derived identifier <set>+pack:<digest>
// (see mergedDetectionSet), while the signature_sets table stores only the
// curated set, so request details resolve the two parts separately.
const detectionPackSetSuffix = "+pack:"

// States reported in managed_pack_metadata for the detection pack part of a
// recorded set identifier.
const (
	packMetadataNotRecorded = "not_recorded"
	packMetadataAvailable   = "available"
	packMetadataUnavailable = "unavailable"
)

// recordedSignatureSet is the metadata resolved for one recorded set
// identifier: the set identity, the inventory entries a match can be
// attributed with, and the state of the detection pack part.
type recordedSignatureSet struct {
	set       signatureSet
	entries   []signatureEntry
	packState string
}

// parseRecordedSignatureSet splits a detection-pack derived identifier into
// the stored set ID and the pack digest it was derived with.
func parseRecordedSignatureSet(id string) (base string, packDigest string, derived bool) {
	base, packDigest, found := strings.Cut(id, detectionPackSetSuffix)
	if !found || base == "" || packDigest == "" {
		return id, "", false
	}
	return base, packDigest, true
}

// resolveRecordedSignatureSet loads the metadata for the set identifier an
// access row records. Curated rules resolve from the stored set; detection
// pack rules resolve only while the recorded pack revision is loaded, so an
// older revision still resolves the curated rules with pack metadata reported
// unavailable.
func resolveRecordedSignatureSet(ctx context.Context, tx pgx.Tx, id string) (recordedSignatureSet, error) {
	baseID, packDigest, derived := parseRecordedSignatureSet(id)
	resolved := recordedSignatureSet{packState: packMetadataNotRecorded}
	if derived {
		resolved.packState = packMetadataUnavailable
	}
	set, e := readSignatureSet(ctx, tx, baseID)
	if e != nil {
		return resolved, e
	}
	entries, e := inventoryForSignatures(set)
	if e != nil {
		return resolved, e
	}
	resolved.set = set
	resolved.entries = entries
	if !derived {
		return resolved, nil
	}
	return resolveDetectionPackInventory(ctx, tx, resolved, packDigest), nil
}

// resolveDetectionPackInventory appends the loaded detection pack's inventory
// when the recorded pack digest names the loaded revision. A missing or
// unreadable pack leaves the curated entries in place and pack metadata
// unavailable: request details degrade, they do not fail.
func resolveDetectionPackInventory(ctx context.Context, tx pgx.Tx, resolved recordedSignatureSet, packDigest string) recordedSignatureSet {
	pack, e := loadDetectionPack(ctx, tx)
	if e != nil {
		slog.Warn("detection pack metadata unavailable", "error", e)
		return resolved
	}
	if len(pack.Files) == 0 || pack.Digest != packDigest {
		return resolved
	}
	entries, e := appendPackInventory(resolved.entries, pack)
	if e != nil {
		slog.Warn("detection pack inventory unavailable", "error", e)
		return resolved
	}
	merged, e := mergedDetectionSet(resolved.set, pack)
	if e != nil {
		slog.Warn("detection pack set unavailable", "error", e)
		return resolved
	}
	resolved.set = merged
	resolved.entries = entries
	resolved.packState = packMetadataAvailable
	return resolved
}

// appendPackInventory returns the curated entries followed by the detection
// pack's entries in a fresh slice, so neither cached inventory is mutated.
func appendPackInventory(curated []signatureEntry, pack detectionPack) ([]signatureEntry, error) {
	packEntries, e := cachedDetectionPackInventory(pack)
	if e != nil {
		return nil, e
	}
	entries := make([]signatureEntry, 0, len(curated)+len(packEntries))
	entries = append(entries, curated...)
	entries = append(entries, packEntries...)
	return entries, nil
}

// detectionPackInventories caches the pack's static inventory by pack digest,
// bounded like the curated set inventory cache.
var detectionPackInventories = struct {
	sync.Mutex
	entries map[string][]signatureEntry
	order   []string
}{entries: map[string][]signatureEntry{}}

// cachedDetectionPackInventory returns the detection pack inventory for pack,
// compiling it once per loaded pack digest.
func cachedDetectionPackInventory(pack detectionPack) ([]signatureEntry, error) {
	detectionPackInventories.Lock()
	defer detectionPackInventories.Unlock()
	if entries, ok := detectionPackInventories.entries[pack.Digest]; ok {
		return entries, nil
	}
	entries, e := detectionPackInventory(pack)
	if e != nil {
		return nil, e
	}
	if len(detectionPackInventories.order) >= 8 {
		delete(detectionPackInventories.entries, detectionPackInventories.order[0])
		detectionPackInventories.order = detectionPackInventories.order[1:]
	}
	detectionPackInventories.order = append(detectionPackInventories.order, pack.Digest)
	detectionPackInventories.entries[pack.Digest] = entries
	return entries, nil
}
