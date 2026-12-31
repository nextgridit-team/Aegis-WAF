package app

import (
	"context"
	"errors"
	"net/http"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/corazawaf/coraza/v3"
	"github.com/corazawaf/coraza/v3/debuglog"
	"github.com/corazawaf/coraza/v3/experimental"
	"github.com/corazawaf/coraza/v3/types"
	"github.com/jackc/pgx/v5"
)

type signatureEntry struct {
	ID         int      `json:"id"`
	Name       string   `json:"name"`
	HasMessage bool     `json:"has_message"`
	Category   string   `json:"category"`
	Severity   string   `json:"severity"`
	Phase      int      `json:"phase"`
	Paranoia   int      `json:"paranoia_level"`
	Tags       []string `json:"tags"`
	Source     string   `json:"source"`
	Scope      string   `json:"scope"`
	Selectable bool     `json:"selectable"`
}

// Only static corpus metadata is retained. Raw directives, request data and WAF
// instances are not retained by the management inventory cache.
var signatureInventories = struct {
	sync.Mutex
	entries map[string][]signatureEntry
	order   []string
}{entries: map[string][]signatureEntry{}}
var signatureMessage = regexp.MustCompile(`(?i)(?:^|[,\s])msg\s*:\s*'((?:\\.|[^'\\])*)'`)

func signatureCategory(file string) string {
	name := strings.TrimSuffix(path.Base(file), ".conf")
	parts := strings.SplitN(name, "-", 3)
	if len(parts) == 3 {
		name = parts[2]
	}
	return strings.ReplaceAll(name, "-", " ")
}
func inventoryForSignatures(set signatureSet) ([]signatureEntry, error) {
	signatureInventories.Lock()
	defer signatureInventories.Unlock()
	if entries, ok := signatureInventories.entries[set.Digest]; ok {
		return entries, nil
	}
	entries := []signatureEntry{}
	seen := map[int]bool{}
	known := signatureIDs(set.Files)
	configuration := coraza.NewWAFConfig().WithRootFS(set.Files).WithDebugLogger(debuglog.Noop()).WithErrorCallback(func(types.MatchedRule) {}).
		WithDirectivesFromFile("@coraza.conf-recommended").WithDirectivesFromFile("@crs-setup.conf.example").
		WithDirectives("SecRuleEngine DetectionOnly\nSecAuditEngine Off\nSecDebugLogLevel 0\nSecResponseBodyAccess Off").WithDirectivesFromFile("@owasp_crs/*.conf")
	configuration = experimental.WAFConfigWithRuleObserver(configuration, func(rule types.RuleMetadata) {
		id := rule.ID()
		if !known[id] || seen[id] {
			return
		}
		seen[id] = true
		name := "CRS support rule"
		if match := signatureMessage.FindStringSubmatch(rule.Raw()); len(match) > 1 {
			name = strings.ReplaceAll(strings.ReplaceAll(match[1], `\'`, `'`), `\\`, `\`)
		}
		tags := append([]string{}, rule.Tags()...)
		paranoia := 0
		for _, tag := range tags {
			if strings.HasPrefix(tag, "paranoia-level/") {
				if level, err := strconv.Atoi(strings.TrimPrefix(tag, "paranoia-level/")); err == nil {
					paranoia = level
				}
			}
		}
		phase := int(rule.Phase())
		scope := "request"
		if id < 910000 {
			scope = "setup"
		} else if phase > 2 {
			scope = "response"
		}
		entries = append(entries, signatureEntry{ID: id, Name: name, HasMessage: signatureMessage.MatchString(rule.Raw()), Category: signatureCategory(rule.File()), Severity: rule.Severity().String(), Phase: phase, Paranoia: paranoia, Tags: tags, Source: path.Base(rule.File()), Scope: scope})
	})
	waf, e := coraza.NewWAF(configuration)
	if e != nil {
		return nil, errors.New("could not read managed signature inventory")
	}
	if closer, ok := waf.(experimental.WAFCloser); ok {
		defer closer.Close()
	}
	if len(entries) == 0 || len(entries) > 4096 {
		return nil, errors.New("managed signature inventory exceeds supported bounds")
	}
	for index := range entries {
		entries[index].Selectable = selectableSignature(entries[index])
	}
	if set.Curation != nil {
		chosen := map[int]bool{}
		for _, id := range set.Curation.Selected {
			chosen[id] = true
		}
		kept := entries[:0]
		for _, entry := range entries {
			if !entry.Selectable || chosen[entry.ID] {
				kept = append(kept, entry)
			}
		}
		entries = kept
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].ID < entries[j].ID })
	if len(signatureInventories.order) >= 8 {
		delete(signatureInventories.entries, signatureInventories.order[0])
		signatureInventories.order = signatureInventories.order[1:]
	}
	signatureInventories.order = append(signatureInventories.order, set.Digest)
	signatureInventories.entries[set.Digest] = entries
	return entries, nil
}

type signatureInventorySource struct {
	set       signatureSet
	loaded    bool
	pack      detectionPack
	packState string
}

// loadSignatureInventorySource reads the set an inventory identifier names: a
// stored set, the bundled set, or a detection-pack derived identifier. The
// curated set resolves before the pack part, so a derived identifier whose
// pack revision is no longer loaded still resolves the curated inventory with
// pack metadata reported unavailable.
func (a *App) loadSignatureInventorySource(ctx context.Context, tx pgx.Tx, id string) (signatureInventorySource, error) {
	source := signatureInventorySource{packState: packMetadataNotRecorded}
	baseID, packDigest, derived := parseRecordedSignatureSet(id)
	if e := tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM signature_sets WHERE id=$1)", baseID).Scan(&source.loaded); e != nil {
		return source, e
	}
	var e error
	if source.loaded {
		source.set, e = readSignatureSet(ctx, tx, baseID)
	} else {
		var bundled signatureSet
		bundled, e = bundledSignatureSet()
		if e == nil && bundled.ID != baseID {
			return source, apiError{404, "signature set not found"}
		}
		source.set = bundled
	}
	if e != nil || !derived {
		return source, e
	}
	source.packState = packMetadataUnavailable
	pack, e := loadDetectionPack(ctx, tx)
	if e != nil {
		return source, e
	}
	if len(pack.Files) > 0 && pack.Digest == packDigest {
		source.pack = pack
		source.packState = packMetadataAvailable
	}
	return source, nil
}

func (a *App) signatureInventory(w http.ResponseWriter, r *http.Request, _ identity) error {
	id := r.PathValue("id")
	if len(id) > 128 {
		return invalid("invalid signature set identifier")
	}
	tx, e := a.db.BeginTx(r.Context(), pgx.TxOptions{AccessMode: pgx.ReadOnly})
	if e != nil {
		return e
	}
	defer rollbackTx(context.Background(), tx, "signature inventory") //nolint:contextcheck // read-only transaction cleanup must outlive a cancelled request context
	source, e := a.loadSignatureInventorySource(r.Context(), tx, id)
	if e != nil {
		return e
	}
	if e = tx.Commit(r.Context()); e != nil {
		return e
	}
	entries, e := inventoryForSignatures(source.set)
	if e != nil {
		return e
	}
	set := source.set
	if source.packState == packMetadataAvailable {
		if entries, e = appendPackInventory(entries, source.pack); e != nil {
			return e
		}
		if set, e = mergedDetectionSet(source.set, source.pack); e != nil {
			return e
		}
	}
	set.Files = nil
	// JSON is immutable corpus metadata, never live matched data or directives.
	result := struct {
		Set                 signatureSet     `json:"set"`
		Loaded              bool             `json:"loaded"`
		Rules               []signatureEntry `json:"rules"`
		ManagedPackMetadata string           `json:"managed_pack_metadata"`
	}{set, source.loaded, entries, source.packState}
	respond(w, 200, result)
	return nil
}
