package app

import (
	"net/http"
	"strconv"
)

func localMapFilter(r *http.Request, name string) (bool, error) {
	raw := r.URL.Query().Get(name)
	if raw == "" {
		return false, nil
	}
	value, e := strconv.ParseBool(raw)
	if e != nil {
		return false, invalid("invalid local traffic filter")
	}
	return value, nil
}

var localLogExclusion = " AND NOT (" + liveLANRowSQL("peer", "location_source", "source_network") + ")"
