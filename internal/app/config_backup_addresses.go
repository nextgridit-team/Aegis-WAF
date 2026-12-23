package app

import (
	"errors"
	"strings"

	"github.com/jackc/pgx/v5"
)

// importAddresses imports address objects first, then address groups: groups
// reference objects by name, so objects must have target IDs before a group
// can resolve its members. Both ID maps land on the scope for the site and
// policy sections to remap exported references against.
func (s *importScope) importAddresses() error {
	names := map[string]int64{}
	for _, item := range s.bundle.AddressObjects {
		if e := s.importAddressObject(item, names); e != nil {
			return e
		}
	}
	for _, item := range s.bundle.AddressGroups {
		if e := s.importAddressGroup(item, names); e != nil {
			return e
		}
	}
	return nil
}

// importAddressObject upserts one address object, matching on a
// case-insensitive name like the dashboard API does.
func (s *importScope) importAddressObject(item exportAddressObject, names map[string]int64) error {
	name, value, e := validateImportedObject(item)
	if e != nil {
		return e
	}
	var id int64
	var currentValue string
	var currentLocal bool
	e = s.tx.QueryRow(s.ctx, "SELECT id,value,is_local FROM address_objects WHERE lower(name)=lower($1)", name).Scan(&id, &currentValue, &currentLocal)
	switch {
	case e == nil:
		s.objects[item.ID] = id
		names[name] = id
		if currentValue == value && currentLocal == item.IsLocal {
			s.report.record("address_objects", "skip", name, "")
			return nil
		}
		if _, e = s.tx.Exec(s.ctx, "UPDATE address_objects SET value=$2,is_local=$3,description=$4,updated_at=now() WHERE id=$1", id, value, item.IsLocal, item.Description); e != nil {
			return e
		}
		s.report.record("address_objects", "update", name, "")
	case errors.Is(e, pgx.ErrNoRows):
		if id, e = s.createAddressObject(item, name, value); e != nil {
			return e
		}
		s.objects[item.ID] = id
		names[name] = id
		s.report.record("address_objects", "create", name, "")
	default:
		return e
	}
	return nil
}

// validateImportedObject applies the address-object API's field checks and
// returns the trimmed name and normalized value.
func validateImportedObject(item exportAddressObject) (string, string, error) {
	value, e := normalizeAddressValue(item.Value)
	if e != nil {
		return "", "", e
	}
	name := strings.TrimSpace(item.Name)
	if len(name) < 1 || len(name) > 120 || len(item.Description) > 2000 {
		return "", "", invalid("provide an address object name of 1–120 bytes and description up to 2000 bytes")
	}
	return name, value, nil
}

// createAddressObject inserts a new address object. The dashboard API caps
// the address inventory at 1024 objects (128 groups); a crafted bundle
// cannot exceed those caps either.
func (s *importScope) createAddressObject(item exportAddressObject, name, value string) (int64, error) {
	var count int
	if e := s.tx.QueryRow(s.ctx, "SELECT count(*) FROM address_objects").Scan(&count); e != nil {
		return 0, e
	}
	if count >= 1024 {
		return 0, invalid("address inventory capacity reached")
	}
	var id int64
	if e := s.tx.QueryRow(s.ctx, "INSERT INTO address_objects(name,description,value,is_local) VALUES($1,$2,$3,$4) RETURNING id", name, item.Description, value, item.IsLocal).Scan(&id); e != nil {
		return 0, e
	}
	return id, nil
}

// importAddressGroup upserts one address group, matching on a
// case-insensitive name like the dashboard API does.
func (s *importScope) importAddressGroup(item exportAddressGroup, names map[string]int64) error {
	name, e := validateImportedGroup(item)
	if e != nil {
		return e
	}
	ids, e := resolveGroupMembers(item.Objects, names)
	if e != nil {
		return e
	}
	var groupID int64
	e = s.tx.QueryRow(s.ctx, "SELECT id FROM address_groups WHERE lower(name)=lower($1)", name).Scan(&groupID)
	switch {
	case e == nil:
		s.groups[item.ID] = groupID
		if _, e = s.tx.Exec(s.ctx, "UPDATE address_groups SET description=$2,object_ids=$3,updated_at=now() WHERE id=$1", groupID, item.Description, ids); e != nil {
			return e
		}
		s.report.record("address_groups", "update", name, "")
	case errors.Is(e, pgx.ErrNoRows):
		if groupID, e = s.createAddressGroup(item, name, ids); e != nil {
			return e
		}
		s.groups[item.ID] = groupID
		s.report.record("address_groups", "create", name, "")
	default:
		return e
	}
	return nil
}

// validateImportedGroup applies the address-group API's field checks and
// returns the trimmed name.
func validateImportedGroup(item exportAddressGroup) (string, error) {
	name := strings.TrimSpace(item.Name)
	if len(name) < 1 || len(name) > 120 || len(item.Description) > 2000 {
		return "", invalid("provide an address group name of 1–120 bytes and description up to 2000 bytes")
	}
	if len(item.Objects) < 1 || len(item.Objects) > 128 {
		return "", invalid("groups require 1–128 objects")
	}
	return name, nil
}

// createAddressGroup inserts a new address group under the same 128-group
// inventory cap the dashboard API enforces.
func (s *importScope) createAddressGroup(item exportAddressGroup, name string, ids []int64) (int64, error) {
	var groupCount int
	if e := s.tx.QueryRow(s.ctx, "SELECT count(*) FROM address_groups").Scan(&groupCount); e != nil {
		return 0, e
	}
	if groupCount >= 128 {
		return 0, invalid("address inventory capacity reached")
	}
	var groupID int64
	if e := s.tx.QueryRow(s.ctx, "INSERT INTO address_groups(name,description,object_ids) VALUES($1,$2,$3) RETURNING id", name, item.Description, ids).Scan(&groupID); e != nil {
		return 0, e
	}
	return groupID, nil
}

// resolveGroupMembers maps a group's exported object names to the target IDs
// the object loop created. Unknown names and duplicates fail the import: the
// dashboard selector enforces both.
func resolveGroupMembers(objects []string, names map[string]int64) ([]int64, error) {
	ids := []int64{}
	seen := map[string]bool{}
	for _, object := range objects {
		id, ok := names[object]
		if !ok {
			return nil, invalid("address group references object '" + object + "' that the bundle does not contain")
		}
		if seen[object] {
			return nil, invalid("select each valid address object once")
		}
		seen[object] = true
		ids = append(ids, id)
	}
	return ids, nil
}
