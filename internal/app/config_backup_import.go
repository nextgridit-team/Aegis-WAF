package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5"
)

type configImportInput struct {
	Bundle configBundle `json:"bundle"`
	DryRun bool         `json:"dry_run"`
}

func (a *App) importConfig(w http.ResponseWriter, r *http.Request, i identity) error {
	input, e := decodeConfigImport(w, r)
	if e != nil {
		return e
	}
	tx, e := a.db.Begin(r.Context())
	if e != nil {
		return e
	}
	defer rollbackImport(r.Context(), tx)
	if e = verifyImportSchema(r.Context(), tx, &input.Bundle); e != nil {
		return e
	}
	report, e := a.applyBundle(r.Context(), tx, &input.Bundle, i.Username)
	if e != nil {
		return e
	}
	report.DryRun = input.DryRun
	if input.DryRun {
		// The deferred rollback discards every write above; the report is
		// still the exact plan an apply would run.
		respond(w, 200, report)
		return nil
	}
	if _, e = tx.Exec(r.Context(), "UPDATE config_version SET version=version+1 WHERE id"); e != nil {
		return e
	}
	if e = audit(r.Context(), tx, i.Username, "config.imported", strconv.Itoa(len(report.Changes))); e != nil {
		return e
	}
	if e = tx.Commit(r.Context()); e != nil {
		return e
	}
	respond(w, 200, report)
	return nil
}

// decodeConfigImport reads and validates the request body: one JSON object
// declaring the bundle version and secrets policy this deployment exports.
func decodeConfigImport(w http.ResponseWriter, r *http.Request) (configImportInput, error) {
	if strings.Split(r.Header.Get("Content-Type"), ";")[0] != "application/json" {
		return configImportInput{}, apiError{415, "Content-Type must be application/json"}
	}
	r.Body = http.MaxBytesReader(w, r.Body, configImportBodyLimit)
	d := json.NewDecoder(r.Body)
	d.DisallowUnknownFields()
	var input configImportInput
	if e := d.Decode(&input); e != nil {
		return configImportInput{}, invalid("invalid JSON request: " + decodeFailure(e))
	}
	if e := d.Decode(new(any)); e != io.EOF {
		return configImportInput{}, invalid("provide one JSON object")
	}
	if input.Bundle.BundleVersion < configBundleMinVersion || input.Bundle.BundleVersion > configBundleVersion {
		return configImportInput{}, invalid(fmt.Sprintf("unsupported bundle version %d; this deployment imports bundle versions %d–%d (export again from a matching release)", input.Bundle.BundleVersion, configBundleMinVersion, configBundleVersion))
	}
	if input.Bundle.Secrets != configBundleSecrets {
		return configImportInput{}, invalid("bundle does not declare the expected secrets policy")
	}
	return input, nil
}

// verifyImportSchema takes the config_version write lock — an import must
// not interleave with another import or a settings migration — and rejects
// bundles exported from a newer database schema than this deployment runs.
func verifyImportSchema(ctx context.Context, tx pgx.Tx, bundle *configBundle) error {
	if _, e := tx.Exec(ctx, "SELECT version FROM config_version WHERE id FOR UPDATE"); e != nil {
		return e
	}
	var schema int
	if e := tx.QueryRow(ctx, "SELECT max(version) FROM schema_version").Scan(&schema); e != nil {
		return e
	}
	if bundle.SchemaVersion > schema {
		return invalid(fmt.Sprintf("bundle was exported from database schema version %d but this deployment runs schema version %d; upgrade this deployment before importing", bundle.SchemaVersion, schema))
	}
	return nil
}

// rollbackImport releases the import transaction. A rollback after a
// successful commit reports ErrTxClosed and is expected; any other failure
// leaves the pooled connection unusable, which the pool detects and discards
// on its own.
func rollbackImport(ctx context.Context, tx pgx.Tx) {
	if e := tx.Rollback(ctx); e != nil && !errors.Is(e, pgx.ErrTxClosed) {
		slog.Warn("config import rollback failed", "error", e)
	}
}
