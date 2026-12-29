package app

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"

	"github.com/jackc/pgx/v5"
)

type policyFeedRule struct {
	CVEs     []string `json:"cves"`
	FeedID   int64    `json:"feed_id"`
	EntryID  string   `json:"entry_id"`
	Revision int      `json:"revision"`
	Digest   string   `json:"digest"`
	Pack     string   `json:"pack"`
	// Technology describes the application stack a guard targets; a
	// technology-scoped guard enforces only on policies selecting it.
	Technology       []string `json:"technology,omitempty"`
	TechnologyScoped bool     `json:"technology_scoped,omitempty"`
}

func (a *App) readPolicyLibraryRule(ctx context.Context, tx pgx.Tx, id int64) (policyRule, error) {
	record, e := readRule(ctx, tx, id, false)
	if e == nil {
		record.Spec.EvidenceIDs = nil
		return policyRule{RuleID: id, Spec: record.Spec}, nil
	}
	var api apiError
	if !errors.As(e, &api) || api.status != 404 {
		return policyRule{}, e
	}
	var raw, metadata []byte
	var feed policyFeedRule
	e = tx.QueryRow(ctx, "SELECT spec,metadata,feed_id,entry_id,revision,digest FROM rule_catalog WHERE id=$1 AND available", id).Scan(&raw, &metadata, &feed.FeedID, &feed.EntryID, &feed.Revision, &feed.Digest)
	if errors.Is(e, pgx.ErrNoRows) {
		return policyRule{}, invalid("selected rule is missing or no longer available; retain its pinned snapshot or remove it")
	}
	if e != nil {
		return policyRule{}, e
	}
	var spec RuleSpec
	var meta catalogueMetadata
	if e = json.Unmarshal(raw, &spec); e != nil {
		return policyRule{}, e
	}
	if e = json.Unmarshal(metadata, &meta); e != nil {
		return policyRule{}, e
	}
	feed.Pack = meta.Pack
	feed.CVEs = meta.CVEs
	feed.Technology = meta.Technology
	feed.TechnologyScoped = meta.TechnologyScoped
	return policyRule{RuleID: id, Spec: spec, Feed: &feed}, nil
}

// catalogueCommit carries one catalogue import into commitCatalogue so the
// commit path stays within the argument limit.
type catalogueCommit struct {
	ID         int64
	Manifest   ruleManifest
	Items      []catalogueCandidate
	Detections []detectionFile
	Limits     *growthLimits
}

// manifestState is the committed manifest revision a catalogue publish
// moves to, with the digest it replaces.
type manifestState struct {
	Revision  int
	Digest    string
	OldDigest string
	Selection []byte
}

// manifestSelectionJSON encodes the descriptor's curated selection, or an
// empty object for releases that carry none.
func manifestSelectionJSON(manifest ruleManifest) ([]byte, error) {
	if manifest.Selection == nil {
		return []byte("{}"), nil
	}
	return json.Marshal(manifest.Selection)
}

// manifestDigest hashes the descriptor fields that identify a release, leaving
// out the release signature: the signature is verified against the package
// bytes, and signing an already built descriptor keeps the release identity of
// the unsigned copy bundled in the image and stored by existing installations.
func manifestDigest(manifest ruleManifest) (string, error) {
	manifest.Signature = nil
	raw, e := json.Marshal(manifest)
	if e != nil {
		return "", e
	}
	hash := sha256.Sum256(raw)
	return hex.EncodeToString(hash[:]), nil
}

// checkManifestRevision reads the feed's committed manifest state and returns
// the new manifest digest with the previously committed one, rejecting
// rollbacks and same-revision conflicts.
func checkManifestRevision(ctx context.Context, tx pgx.Tx, commit catalogueCommit) (state manifestState, e error) {
	var previous int
	var oldDigest string
	if e = tx.QueryRow(ctx, "SELECT manifest_revision,manifest_digest FROM rule_feeds WHERE id=$1", commit.ID).Scan(&previous, &oldDigest); e != nil {
		return state, e
	}
	if state.Digest, e = manifestDigest(commit.Manifest); e != nil {
		return state, e
	}
	if state.Selection, e = manifestSelectionJSON(commit.Manifest); e != nil {
		return state, e
	}
	state.Revision = commit.Manifest.Revision
	state.OldDigest = oldDigest
	if commit.Manifest.Revision < previous || (commit.Manifest.Revision == previous && oldDigest != "" && oldDigest != state.Digest) {
		return state, invalid("manifest revision rollback or conflicting contents; publisher must increment revision")
	}
	return state, nil
}

// checkRuleRevisions rejects rule rollbacks and same-revision conflicts
// against the committed catalogue.
func checkRuleRevisions(ctx context.Context, tx pgx.Tx, commit catalogueCommit) error {
	for _, item := range commit.Items {
		var oldRevision int
		var priorDigest string
		e := tx.QueryRow(ctx, "SELECT revision,digest FROM rule_catalog WHERE feed_id=$1 AND entry_id=$2", commit.ID, item.File.ID).Scan(&oldRevision, &priorDigest)
		if e != nil && !errors.Is(e, pgx.ErrNoRows) {
			return e
		}
		if e == nil && (item.File.Revision < oldRevision || (item.File.Revision == oldRevision && priorDigest != item.Digest)) {
			return invalid("rule revision rollback or conflicting contents; publisher must increment revision")
		}
	}
	return nil
}

// checkPackRevision rejects detection-pack rollbacks and same-revision
// conflicts against the committed pack row.
func checkPackRevision(ctx context.Context, tx pgx.Tx, commit catalogueCommit, packDigest string) error {
	var packRevision int
	var packContents string
	e := tx.QueryRow(ctx, "SELECT revision,digest FROM detection_packs WHERE feed_id=$1", commit.ID).Scan(&packRevision, &packContents)
	if e != nil && !errors.Is(e, pgx.ErrNoRows) {
		return e
	}
	if e == nil {
		if commit.Manifest.Revision < packRevision || (commit.Manifest.Revision == packRevision && packContents != packDigest) {
			return invalid("detection pack revision rollback or conflicting contents; publisher must increment revision")
		}
	}
	return nil
}

// writeDetectionPack replaces the feed's detection pack row wholesale per
// release; a release without detection files withdraws the feed's pack.
func writeDetectionPack(ctx context.Context, tx pgx.Tx, commit catalogueCommit, packDigest string) error {
	if len(commit.Detections) > 0 {
		files := map[string]string{}
		for _, file := range commit.Detections {
			files[file.Name] = string(file.Content)
		}
		raw, e := json.Marshal(files)
		if e != nil {
			return e
		}
		_, e = tx.Exec(ctx, "INSERT INTO detection_packs(feed_id,revision,digest,files) VALUES($1,$2,$3,$4) ON CONFLICT(feed_id) DO UPDATE SET revision=excluded.revision,digest=excluded.digest,files=excluded.files,updated_at=now()", commit.ID, commit.Manifest.Revision, packDigest, raw)
		return e
	}
	_, e := tx.Exec(ctx, "DELETE FROM detection_packs WHERE feed_id=$1", commit.ID)
	return e
}

// catalogueRuleChange names one catalogue row added or revised by an import.
type catalogueRuleChange struct {
	ID      int64
	EntryID string
}

// catalogueChanges lists the rows a catalogue import added or revised.
type catalogueChanges struct {
	Added   []catalogueRuleChange
	Updated []catalogueRuleChange
}

// catalogueRowState is the committed state of one catalogue row before an
// import, used to classify the import's changes.
type catalogueRowState struct {
	Revision  int
	Digest    string
	Available bool
}

// catalogueRows reads the committed catalogue rows of one source keyed by
// entry id.
func catalogueRows(ctx context.Context, tx pgx.Tx, feedID int64) (map[string]catalogueRowState, error) {
	rows, e := tx.Query(ctx, "SELECT entry_id,revision,digest,available FROM rule_catalog WHERE feed_id=$1", feedID)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := map[string]catalogueRowState{}
	for rows.Next() {
		var entry string
		var state catalogueRowState
		if e = rows.Scan(&entry, &state.Revision, &state.Digest, &state.Available); e != nil {
			return nil, e
		}
		out[entry] = state
	}
	return out, rows.Err()
}

// writeCatalogueItems upserts every rule row, marks it available and records
// which rows were added or revised. A row whose revision, digest, contents and
// availability are unchanged keeps its updated_at, so updated_since reports
// only real catalogue changes.
func writeCatalogueItems(ctx context.Context, tx pgx.Tx, commit catalogueCommit, existing map[string]catalogueRowState) (catalogueChanges, error) {
	changes := catalogueChanges{Added: []catalogueRuleChange{}, Updated: []catalogueRuleChange{}}
	for _, item := range commit.Items {
		spec, e := json.Marshal(item.File.Rule)
		if e != nil {
			return changes, e
		}
		meta, e := json.Marshal(item.File.catalogueMetadata)
		if e != nil {
			return changes, e
		}
		var id int64
		if e = tx.QueryRow(ctx, `INSERT INTO rule_catalog(feed_id,entry_id,revision,digest,spec,metadata) VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT(feed_id,entry_id) DO UPDATE SET revision=excluded.revision,digest=excluded.digest,spec=excluded.spec,metadata=excluded.metadata,available=true,updated_at=CASE WHEN rule_catalog.available AND rule_catalog.revision=excluded.revision AND rule_catalog.digest=excluded.digest AND rule_catalog.spec IS NOT DISTINCT FROM excluded.spec AND rule_catalog.metadata IS NOT DISTINCT FROM excluded.metadata THEN rule_catalog.updated_at ELSE now() END RETURNING id`, commit.ID, item.File.ID, item.File.Revision, item.Digest, spec, meta).Scan(&id); e != nil {
			return changes, e
		}
		old, exists := existing[item.File.ID]
		change := catalogueRuleChange{ID: id, EntryID: item.File.ID}
		switch {
		case !exists:
			changes.Added = append(changes.Added, change)
		case old.Revision != item.File.Revision || old.Digest != item.Digest || !old.Available:
			changes.Updated = append(changes.Updated, change)
		}
	}
	return changes, nil
}

// withdrawCatalogueItems marks rows missing from the new release unavailable,
// touching only rows that were available so an unchanged re-sync leaves every
// updated_at untouched.
func withdrawCatalogueItems(ctx context.Context, tx pgx.Tx, commit catalogueCommit) error {
	entryIDs := make([]string, 0, len(commit.Items))
	for _, item := range commit.Items {
		entryIDs = append(entryIDs, item.File.ID)
	}
	_, e := tx.Exec(ctx, "UPDATE rule_catalog SET available=false,updated_at=now() WHERE feed_id=$1 AND available AND entry_id<>ALL($2::text[])", commit.ID, entryIDs)
	return e
}

// catalogueCounts captures the pre-import counts so the growth caps bound
// growth rather than incumbents: an over-cap source may take same-size
// replacements.
func catalogueCounts(ctx context.Context, tx pgx.Tx, id int64, limits *growthLimits) (int, int, error) {
	var before, totalBefore int
	if limits != nil {
		if e := tx.QueryRow(ctx, "SELECT (SELECT count(*) FROM rule_catalog WHERE feed_id=$1),(SELECT count(*) FROM rule_catalog)", id).Scan(&before, &totalBefore); e != nil {
			return 0, 0, e
		}
	}
	return before, totalBefore, nil
}

// writeCatalogue replaces the detection pack and rule rows and withdraws the
// entries missing from the release.
func writeCatalogue(ctx context.Context, tx pgx.Tx, commit catalogueCommit, existing map[string]catalogueRowState, packDigest string) (catalogueChanges, error) {
	if e := writeDetectionPack(ctx, tx, commit, packDigest); e != nil {
		return catalogueChanges{}, e
	}
	changes, e := writeCatalogueItems(ctx, tx, commit, existing)
	if e != nil {
		return changes, e
	}
	return changes, withdrawCatalogueItems(ctx, tx, commit)
}

// publishCatalogue records the new manifest revision and serializes the
// catalogue change with config writes.
func publishCatalogue(ctx context.Context, tx pgx.Tx, id int64, state manifestState) error {
	if _, e := tx.Exec(ctx, "UPDATE rule_feeds SET manifest_revision=$2,manifest_digest=$3,selection=$4 WHERE id=$1", id, state.Revision, state.Digest, state.Selection); e != nil {
		return e
	}
	// Policy application and MCP receipts depend on catalogue definitions. Serialize
	// with config writes so a sync cannot replace a simulated rule before publish.
	if state.Digest != state.OldDigest {
		_, e := tx.Exec(ctx, "UPDATE config_version SET version=version+1 WHERE id")
		return e
	}
	return nil
}

func commitCatalogue(ctx context.Context, tx pgx.Tx, commit catalogueCommit) (catalogueChanges, error) {
	digest, e := checkManifestRevision(ctx, tx, commit)
	if e != nil {
		return catalogueChanges{}, e
	}
	if e := checkRuleRevisions(ctx, tx, commit); e != nil {
		return catalogueChanges{}, e
	}
	packDigest, e := detectionPackDigest(commit.Detections)
	if e != nil {
		return catalogueChanges{}, e
	}
	if e := checkPackRevision(ctx, tx, commit, packDigest); e != nil {
		return catalogueChanges{}, e
	}
	before, totalBefore, e := catalogueCounts(ctx, tx, commit.ID, commit.Limits)
	if e != nil {
		return catalogueChanges{}, e
	}
	existing, e := catalogueRows(ctx, tx, commit.ID)
	if e != nil {
		return catalogueChanges{}, e
	}
	changes, e := writeCatalogue(ctx, tx, commit, existing, packDigest)
	if e != nil {
		return catalogueChanges{}, e
	}
	if e := checkCatalogueGrowth(ctx, tx, commit.ID, commit.Limits, before, totalBefore); e != nil {
		return catalogueChanges{}, e
	}
	return changes, publishCatalogue(ctx, tx, commit.ID, digest)
}
func catalogueAPI(a *App, m *http.ServeMux) {
	m.HandleFunc("GET /api/rule-catalog", a.wrap(true, a.listRuleCatalogue))
}

func init() { registerRoutes(catalogueAPI) }

func (a *App) listCatalogueItems(w http.ResponseWriter, r *http.Request, id int64) error {
	return a.list(w, r, `SELECT c.id AS catalog_id,c.entry_id,c.revision,c.digest,c.spec,c.metadata,c.available,(coalesce(c.metadata->>'deprecated_by','') <> '') AS retired,coalesce(c.metadata->>'deprecated_by','') AS replaced_by,
 coalesce((SELECT jsonb_agg(DISTINCT jsonb_build_object('id',p.id,'name',p.spec->>'name','revision',r->'feed'->'revision','update_available',(r->'feed'->>'digest') IS DISTINCT FROM c.digest)) FROM policies p CROSS JOIN LATERAL jsonb_array_elements(coalesce(p.spec->'groups','[]') || jsonb_build_array(jsonb_build_object('rules',coalesce(p.spec->'community_mitigations'->'rules','[]')))) g CROSS JOIN LATERAL jsonb_array_elements(g->'rules') r WHERE (r->>'rule_id')::bigint=c.id),'[]') AS policies
 FROM rule_catalog c WHERE c.feed_id=`+strconv.FormatInt(id, 10)+` ORDER BY c.entry_id`)
}
