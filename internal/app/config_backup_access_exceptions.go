package app

import (
	"encoding/json"
	"errors"

	"github.com/jackc/pgx/v5"
)

// restoreSiteAccessExceptions carries exported sign-in exceptions onto a
// restored application without making it more open than the source. A
// version 1 or 2 bundle has no exception list, and a source application
// without required access was public, so in neither case does the import
// touch the target's gate. When the source required access but the target
// has no enabled gate yet, the existing access_gate recovery dependency keeps
// the application disabled and nothing is applied.
func (s *importScope) restoreSiteAccessExceptions(item exportSite, siteID int64) error {
	normalized, e := normalizeApplicationAccessExceptions(item.AccessExceptions)
	if e != nil {
		return e
	}
	for index := range normalized {
		if e = remapSelectionIDs(&normalized[index].Sources, s.objects, s.groups); e != nil {
			return e
		}
	}
	if s.bundle.BundleVersion < 3 || !item.AccessRequired {
		return nil
	}
	satisfied, e := siteAccessGateSatisfied(s.ctx, s.tx, siteID)
	if e != nil || !satisfied {
		return e
	}
	return s.replaceSiteAccessExceptions(siteID, normalized)
}

func (s *importScope) replaceSiteAccessExceptions(siteID int64, exceptions []applicationAccessException) error {
	var raw []byte
	e := s.tx.QueryRow(s.ctx, "SELECT settings FROM application_access WHERE site_id=$1 FOR UPDATE", siteID).Scan(&raw)
	if errors.Is(e, pgx.ErrNoRows) {
		return nil
	}
	if e != nil {
		return e
	}
	var settings applicationAccessSettings
	if e = json.Unmarshal(raw, &settings); e != nil {
		return e
	}
	previous, e := json.Marshal(settings.Exceptions)
	if e != nil {
		return e
	}
	next, e := json.Marshal(exceptions)
	if e != nil {
		return e
	}
	if string(previous) == string(next) {
		return nil
	}
	settings.Exceptions = exceptions
	encoded, e := json.Marshal(settings)
	if e != nil {
		return e
	}
	if _, e = s.tx.Exec(s.ctx, "UPDATE application_access SET settings=$2,revision=revision+1 WHERE site_id=$1", siteID, encoded); e != nil {
		return e
	}
	_, e = s.tx.Exec(s.ctx, "DELETE FROM application_sessions WHERE site_id=$1", siteID)
	return e
}
