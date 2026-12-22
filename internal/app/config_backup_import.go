package app

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
)

type configImportInput struct {
	Bundle configBundle `json:"bundle"`
	DryRun bool         `json:"dry_run"`
}

func (a *App) importConfig(w http.ResponseWriter, r *http.Request, i identity) error { //nolint:cyclop // legacy code moved as-is from main by this split; tracked in #292
	if strings.Split(r.Header.Get("Content-Type"), ";")[0] != "application/json" {
		return apiError{415, "Content-Type must be application/json"}
	}
	r.Body = http.MaxBytesReader(w, r.Body, configImportBodyLimit)
	d := json.NewDecoder(r.Body)
	d.DisallowUnknownFields()
	var input configImportInput
	if e := d.Decode(&input); e != nil {
		return invalid("invalid JSON request: " + decodeFailure(e))
	}
	if e := d.Decode(new(any)); e != io.EOF {
		return invalid("provide one JSON object")
	}
	if input.Bundle.BundleVersion != configBundleVersion {
		return invalid(fmt.Sprintf("unsupported bundle version %d; this deployment imports bundle version %d (export again from a matching release)", input.Bundle.BundleVersion, configBundleVersion))
	}
	if input.Bundle.Secrets != configBundleSecrets {
		return invalid("bundle does not declare the expected secrets policy")
	}
	tx, e := a.db.Begin(r.Context())
	if e != nil {
		return e
	}
	defer tx.Rollback(r.Context()) //nolint:errcheck // legacy code moved as-is from main by this split; tracked in #292
	if _, e = tx.Exec(r.Context(), "SELECT version FROM config_version WHERE id FOR UPDATE"); e != nil {
		return e
	}
	var schema int
	if e = tx.QueryRow(r.Context(), "SELECT max(version) FROM schema_version").Scan(&schema); e != nil {
		return e
	}
	if input.Bundle.SchemaVersion > schema {
		return invalid(fmt.Sprintf("bundle was exported from database schema version %d but this deployment runs schema version %d; upgrade this deployment before importing", input.Bundle.SchemaVersion, schema))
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
