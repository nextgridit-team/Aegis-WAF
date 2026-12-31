package app

import (
	"encoding/json"
	"math"
	"net/netip"

	"github.com/oschwald/maxminddb-golang/v2"
)

type liveMapPoint struct {
	Latitude  float64 `json:"latitude"`
	Longitude float64 `json:"longitude"`
}

// Coordinates are management-only hints from the current in-memory City data.
// Keep recorded country/identity and enforcement decisions unchanged.
func livePointFor(db *maxminddb.Reader, country, address string) *liveMapPoint {
	ip, e := netip.ParseAddr(address)
	if e != nil || db == nil || country == "" || ip.IsPrivate() || ip.IsLoopback() || !ip.IsGlobalUnicast() {
		return nil
	}
	var record struct {
		Country struct {
			Code string `maxminddb:"iso_code"`
		} `maxminddb:"country"`
		Location struct {
			Latitude  *float64 `maxminddb:"latitude"`
			Longitude *float64 `maxminddb:"longitude"`
		} `maxminddb:"location"`
	}
	if e = db.Lookup(ip.Unmap()).Decode(&record); e != nil || record.Country.Code != country || record.Location.Latitude == nil || record.Location.Longitude == nil {
		return nil
	}
	lat, lon := *record.Location.Latitude, *record.Location.Longitude
	if math.IsNaN(lat) || math.IsNaN(lon) || math.IsInf(lat, 0) || math.IsInf(lon, 0) || math.Abs(lat) > 90 || math.Abs(lon) > 180 {
		return nil
	}
	return &liveMapPoint{lat, lon}
}
func liveEventPoints(raw []byte, db *maxminddb.Reader) ([]byte, error) {
	if db == nil {
		return raw, nil
	}
	var events []map[string]json.RawMessage
	if e := json.Unmarshal(raw, &events); e != nil {
		return nil, e
	}
	for _, event := range events {
		peer := liveEventString(event, "peer")
		country := liveEventString(event, "country")
		source := liveEventString(event, "location_source")
		reference := liveEventString(event, "location_reference_ip")
		if source == "local_reference" {
			peer = reference
		}
		if point := livePointFor(db, country, peer); point != nil {
			if encoded, e := json.Marshal(point); e == nil {
				event["map_point"] = encoded
			}
		}
	}
	return json.Marshal(events)
}

// liveEventString reads an optional string member from a raw JSON event
// object. A missing or non-string member is absent metadata, not a map failure.
func liveEventString(event map[string]json.RawMessage, key string) string {
	var value string
	if e := json.Unmarshal(event[key], &value); e != nil {
		return ""
	}
	return value
}
