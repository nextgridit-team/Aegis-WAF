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

// storedWithSignature reports whether digest is the one v1.0.0 stored for this
// descriptor: that version hashed the release signature along with the release.
func storedWithSignature(manifest ruleManifest, digest string) (bool, error) {
	if manifest.Signature == nil {
		return false, nil
	}
	raw, e := json.Marshal(manifest)
	if e != nil {
		return false, e
	}
	hash := sha256.Sum256(raw)
	return hex.EncodeToString(hash[:]) == digest, nil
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
	state.Revision = commit.Manifest.Revision
	state.OldDigest = oldDigest
	same := oldDigest == "" || oldDigest == state.Digest
	if !same {
		if same, e = storedWithSignature(commit.Manifest, oldDigest); e != nil {
			return state, e
		}
	}
	if commit.Manifest.Revision < previous || (commit.Manifest.Revision == previous && !same) {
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

// writeCatalogueItems upserts every rule row and marks it available.
func writeCatalogueItems(ctx context.Context, tx pgx.Tx, commit catalogueCommit) error {
	for _, item := range commit.Items {
		spec, e := json.Marshal(item.File.Rule)
		if e != nil {
			return e
		}
		meta, e := json.Marshal(item.File.catalogueMetadata)
		if e != nil {
			return e
		}
		if _, e = tx.Exec(ctx, "INSERT INTO rule_catalog(feed_id,entry_id,revision,digest,spec,metadata) VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT(feed_id,entry_id) DO UPDATE SET revision=excluded.revision,digest=excluded.digest,spec=excluded.spec,metadata=excluded.metadata,available=true,updated_at=now()", commit.ID, item.File.ID, item.File.Revision, item.Digest, spec, meta); e != nil {
			return e
		}
	}
	return nil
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

// writeCatalogue withdraws the feed's unavailable rows, replaces the
// detection pack and upserts the rule rows.
func writeCatalogue(ctx context.Context, tx pgx.Tx, commit catalogueCommit, packDigest string) error {
	if _, e := tx.Exec(ctx, "UPDATE rule_catalog SET available=false WHERE feed_id=$1", commit.ID); e != nil {
		return e
	}
	if e := writeDetectionPack(ctx, tx, commit, packDigest); e != nil {
		return e
	}
	return writeCatalogueItems(ctx, tx, commit)
}

// publishCatalogue records the new manifest revision and serializes the
// catalogue change with config writes.
func publishCatalogue(ctx context.Context, tx pgx.Tx, id int64, state manifestState) error {
	if _, e := tx.Exec(ctx, "UPDATE rule_feeds SET manifest_revision=$2,manifest_digest=$3 WHERE id=$1", id, state.Revision, state.Digest); e != nil {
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

func commitCatalogue(ctx context.Context, tx pgx.Tx, commit catalogueCommit) error {
	digest, e := checkManifestRevision(ctx, tx, commit)
	if e != nil {
		return e
	}
	if e := checkRuleRevisions(ctx, tx, commit); e != nil {
		return e
	}
	packDigest, e := detectionPackDigest(commit.Detections)
	if e != nil {
		return e
	}
	if e := checkPackRevision(ctx, tx, commit, packDigest); e != nil {
		return e
	}
	before, totalBefore, e := catalogueCounts(ctx, tx, commit.ID, commit.Limits)
	if e != nil {
		return e
	}
	if e := writeCatalogue(ctx, tx, commit, packDigest); e != nil {
		return e
	}
	if e := checkCatalogueGrowth(ctx, tx, commit.ID, commit.Limits, before, totalBefore); e != nil {
		return e
	}
	return publishCatalogue(ctx, tx, commit.ID, digest)
}
func catalogueAPI(a *App, m *http.ServeMux) {
	m.HandleFunc("GET /api/rule-catalog", a.wrap(true, func(w http.ResponseWriter, r *http.Request, _ identity) error {
		return a.list(w, r, `SELECT c.id,c.feed_id,c.entry_id,c.revision,c.digest,c.spec,c.metadata,c.metadata->>'pack' AS pack,c.metadata->'cves' AS cves,f.name AS feed_name,c.available,(f.url='`+communityFeedURL+`' AND EXISTS(SELECT 1 FROM built_in_rule_feeds b WHERE b.key='aegis-community' AND b.feed_id=f.id)) AS official FROM rule_catalog c JOIN rule_feeds f ON f.id=c.feed_id WHERE c.available ORDER BY c.id`)
	}))
}
func (a *App) listCatalogueItems(w http.ResponseWriter, r *http.Request, id int64) error {
	return a.list(w, r, `SELECT c.id AS catalog_id,c.entry_id,c.revision,c.digest,c.spec,c.metadata,c.available,
 coalesce((SELECT jsonb_agg(DISTINCT jsonb_build_object('id',p.id,'name',p.spec->>'name','revision',r->'feed'->'revision','update_available',(r->'feed'->>'digest') IS DISTINCT FROM c.digest)) FROM policies p CROSS JOIN LATERAL jsonb_array_elements(coalesce(p.spec->'groups','[]') || jsonb_build_array(jsonb_build_object('rules',coalesce(p.spec->'community_mitigations'->'rules','[]')))) g CROSS JOIN LATERAL jsonb_array_elements(g->'rules') r WHERE (r->>'rule_id')::bigint=c.id),'[]') AS policies
 FROM rule_catalog c WHERE c.feed_id=`+strconv.FormatInt(id, 10)+` ORDER BY c.entry_id`)
}
