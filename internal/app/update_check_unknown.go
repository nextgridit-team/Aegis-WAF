package app

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"sort"
	"strings"
)

var jsonUnmarshalerType = reflect.TypeOf((*json.Unmarshaler)(nil)).Elem()

type siteSettingsScan struct {
	relation string
	scope    string
	typ      reflect.Type
}

func collectUnknownSettings(ctx context.Context, q updateCheckQuerier, report *UpdateCheckReport) error {
	policies, e := readStoredPolicyRows(ctx, q)
	if e != nil {
		return e
	}
	for _, policy := range policies {
		paths, e := unknownJSONFields(reflect.TypeOf(policySpec{}), policy.Raw)
		if e != nil {
			return fmt.Errorf("policy %d: %w", policy.ID, e)
		}
		if len(paths) > 0 {
			report.UnknownSettings = append(report.UnknownSettings, UnknownSetting{Scope: "Policy", ID: policy.ID, Name: policy.Spec.Name, Paths: paths})
		}
	}
	for _, scan := range []siteSettingsScan{
		{relation: "protection_settings", scope: "Application protection settings", typ: reflect.TypeOf(ProtectionSettings{})},
		{relation: "proxy_headers", scope: "Application header settings", typ: reflect.TypeOf(HeaderSettings{})},
		{relation: "traffic_settings", scope: "Application traffic settings", typ: reflect.TypeOf(TrafficSettings{})},
	} {
		if e = collectSiteUnknownSettings(ctx, q, report, scan); e != nil {
			return e
		}
	}
	return nil
}

func collectSiteUnknownSettings(ctx context.Context, q updateCheckQuerier, report *UpdateCheckReport, scan siteSettingsScan) error {
	query, ok := siteSettingsQuery(scan.relation)
	if !ok {
		return nil
	}
	var present bool
	if e := q.QueryRow(ctx, "SELECT to_regclass($1) IS NOT NULL", scan.relation).Scan(&present); e != nil || !present {
		return e
	}
	rows, e := q.Query(ctx, query)
	if e != nil {
		return e
	}
	defer rows.Close()
	for rows.Next() {
		var siteID int64
		var raw []byte
		if e = rows.Scan(&siteID, &raw); e != nil {
			return e
		}
		paths, e := unknownJSONFields(scan.typ, raw)
		if e != nil {
			return fmt.Errorf("%s %d: %w", scan.relation, siteID, e)
		}
		if len(paths) > 0 {
			report.UnknownSettings = append(report.UnknownSettings, UnknownSetting{Scope: scan.scope, ID: siteID, Paths: paths})
		}
	}
	return rows.Err()
}

func siteSettingsQuery(relation string) (string, bool) {
	switch relation {
	case "protection_settings":
		return "SELECT site_id,settings FROM protection_settings ORDER BY site_id", true
	case "proxy_headers":
		return "SELECT site_id,settings FROM proxy_headers ORDER BY site_id", true
	case "traffic_settings":
		return "SELECT site_id,settings FROM traffic_settings ORDER BY site_id", true
	default:
		return "", false
	}
}

func unknownJSONFields(typ reflect.Type, raw []byte) ([]string, error) {
	var value any
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if e := decoder.Decode(&value); e != nil {
		return nil, e
	}
	paths := []string{}
	collectUnknownValue(typ, value, "", &paths)
	sort.Strings(paths)
	return paths, nil
}

func collectUnknownValue(typ reflect.Type, value any, path string, paths *[]string) {
	if typ == nil || value == nil {
		return
	}
	typ = indirectJSONType(typ)
	if skipJSONType(typ) {
		return
	}
	switch typ.Kind() {
	case reflect.Struct:
		collectUnknownStruct(typ, value, path, paths)
	case reflect.Map:
		collectUnknownMap(typ, value, path, paths)
	case reflect.Slice, reflect.Array:
		collectUnknownList(typ, value, path, paths)
	default:
	}
}

func indirectJSONType(typ reflect.Type) reflect.Type {
	for typ.Kind() == reflect.Pointer {
		typ = typ.Elem()
	}
	return typ
}

func skipJSONType(typ reflect.Type) bool {
	if typ.Implements(jsonUnmarshalerType) {
		return true
	}
	return typ.Kind() != reflect.Interface && reflect.PointerTo(typ).Implements(jsonUnmarshalerType)
}

func collectUnknownStruct(typ reflect.Type, value any, path string, paths *[]string) {
	object, ok := value.(map[string]any)
	if !ok {
		return
	}
	fields := jsonStructFields(typ)
	for key, item := range object {
		child := joinSettingPath(path, key)
		fieldType, ok := fields[key]
		if !ok {
			*paths = append(*paths, child)
			continue
		}
		collectUnknownValue(fieldType, item, child, paths)
	}
}

func collectUnknownMap(typ reflect.Type, value any, path string, paths *[]string) {
	object, ok := value.(map[string]any)
	if !ok {
		return
	}
	for key, item := range object {
		collectUnknownValue(typ.Elem(), item, joinSettingPath(path, key), paths)
	}
}

func collectUnknownList(typ reflect.Type, value any, path string, paths *[]string) {
	list, ok := value.([]any)
	if !ok {
		return
	}
	for index, item := range list {
		collectUnknownValue(typ.Elem(), item, fmt.Sprintf("%s[%d]", path, index), paths)
	}
}

func jsonStructFields(typ reflect.Type) map[string]reflect.Type {
	fields := map[string]reflect.Type{}
	for i := 0; i < typ.NumField(); i++ {
		field := typ.Field(i)
		if field.PkgPath != "" {
			continue
		}
		tag := field.Tag.Get("json")
		if tag == "-" {
			continue
		}
		name, _, _ := strings.Cut(tag, ",")
		if field.Anonymous && name == "" {
			embedded := field.Type
			for embedded.Kind() == reflect.Pointer {
				embedded = embedded.Elem()
			}
			if embedded.Kind() == reflect.Struct {
				for key, value := range jsonStructFields(embedded) {
					fields[key] = value
				}
				continue
			}
		}
		if name == "" {
			name = field.Name
		}
		fields[name] = field.Type
	}
	return fields
}
