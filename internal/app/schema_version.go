package app

import (
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"sync"
)

var schemaVersionMarker = regexp.MustCompile(`INSERT INTO schema_version\s*(?:\(version\))?\s*VALUES\s*\(?\s*(\d+)`)

// parseSchemaVersion returns the highest schema_version marker in schemaSQL.
// The markers need not appear in order. A schema with no marker is an error,
// never an assumed version.
func parseSchemaVersion(schemaSQL string) (int, error) {
	markers := schemaVersionMarker.FindAllStringSubmatch(schemaSQL, -1)
	if len(markers) == 0 {
		return 0, errors.New("schema has no version marker")
	}
	latest := 0
	for _, marker := range markers {
		version, e := strconv.Atoi(marker[1])
		if e != nil {
			return 0, fmt.Errorf("schema version marker %q: %w", marker[0], e)
		}
		if version > latest {
			latest = version
		}
	}
	return latest, nil
}

// embeddedSchemaVersion reads the highest version marker in the embedded
// schema once. A database that already holds every marker up to it skips the
// schema statements, so a replica starting beside a running one takes no table
// locks against that replica's workers; an empty or older database runs them.
// Startup fails when the embedded schema has no marker.
var embeddedSchemaVersion = sync.OnceValues(func() (int, error) {
	version, e := parseSchemaVersion(schema)
	if e != nil {
		return 0, fmt.Errorf("embedded schema: %w", e)
	}
	return version, nil
})
